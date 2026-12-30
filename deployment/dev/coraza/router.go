package main

// Routing table: one immutable snapshot per loaded configuration, swapped atomically.
//
// A reload keeps the handler of every site whose settings did not change, with its
// rate counters, origin health and connections. A changed site that cannot be compiled
// keeps its last good handler. Handlers that are no longer used are closed as soon as
// their last request is done.

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corazawaf/coraza/v3"
)

// ---- One site ----------------------------------------------------------------

type siteHandler struct {
	cfg         site            // the settings this handler was built from; compared on reload
	raw         json.RawMessage // the same as they were written (lastgood.go)
	domain      string
	rules       atomic.Pointer[liveRules] // the attack inspection, see waf() in vpatch.go; nil in mode "off"
	exceptions  compiledExceptions        // rules that are off (exceptions.go)
	proxy       http.Handler              // health-checked balanced reverse proxy (upstream)
	maintenance *maintenance              // nil = the site is open (maintenance.go)
	policy      *compiledPolicy           // pre-WAF layers (access/bot/rate/custom)
	origin      string                    // first upstream addr, for event logging

	geo      geoBlockCfg // countries (geoip.go)
	vpn      vpnBlockCfg // VPN, proxy and Tor (addresslists.go)
	vpnExtra *cidrSet    // the site's own ranges for it

	rateLimit *limiter           // for the whole site (ratelimit.go); nil when off
	rateRules *compiledRateRules // for single pages (raterules.go); nil when off

	uploads    *uploadRules       // content of uploaded files (uploadcheck.go); nil when off
	sockets    *socketRules       // messages in WebSockets (websocket.go); nil when off
	dlp        *dlpRules          // personal data in answers (dlp.go); nil when off
	compress   *compression       // gzip for answers (compress.go); nil when off
	cache      *siteCache         // answers for everybody (cache.go); nil when off
	secHeaders securityHeadersCfg // baseline + per-site response headers (secheaders.go)

	pathRules         *compiledPathRules // per-path block / allow_only_ips (pathrules.go)
	bypass            *compiledBypass    // paths that skip the attack inspection (bypassrules.go)
	apiSec            *apiRules          // what the API accepts (apisec.go); nil = everything
	connLimit         *connLimiter       // per-IP concurrency cap (connlimit.go); nil when off
	bodyLimit         int64              // largest request body in bytes, 0 = any (bodylimit.go)
	mtls              siteMTLS           // client certificates (clientcert.go)
	tlsMin            uint16             // lowest TLS version (tls.go)
	redirect          bool               // HTTP -> HTTPS (redirect.go)
	challenge         bool               // browser check enabled
	dynamicProtection bool               // inject /__aerish/cdp.js into HTML responses

	refs atomic.Int64 // 1 for the routing table plus 1 per open request
}

// acquire registers a request. False means the handler was replaced and already closed:
// look the site up again. Every true needs one release.
func (sh *siteHandler) acquire() bool {
	for {
		n := sh.refs.Load()
		if n <= 0 {
			return false
		}
		if sh.refs.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// release ends one use, by a request or by the routing table itself.
func (sh *siteHandler) release() {
	if sh.refs.Add(-1) == 0 {
		sh.close()
	}
}

// ---- The table ----------------------------------------------------------------

type router struct {
	byHost     map[string]*siteHandler // exact names: domains and aliases
	byWildcard map[string]*siteHandler // "a.test" -> the site with the alias "*.a.test"
	catchAll   *siteHandler            // for every other name; only from the ingress controller
	missing    map[string]missingSite  // configured names, also "*.a.test" and "*", that no site can answer for
	owned      map[string]bool         // every configured domain, and whether it is from the ingress controller
	handlers   []*siteHandler          // every served site once, in file order
	sites      []site                  // their settings, as really in use

	loaded     bool   // false until a configuration was read
	sha256     string // of the exact file content
	loadedAt   time.Time
	configured int // sites in the file, served or not
	problems   []siteError

	// warnings are worked out when somebody asks; nil before the first load (validate.go).
	warnings func() ([]verdictWarning, int)

	count    int // served sites
	unserved int // configured sites that visitors cannot open
	wafCount int // different compiled WAFs
	offCount int // sites without attack inspection
}

// missingSite is a site whose settings do not work, for one of its names.
type missingSite struct {
	domain string
	deep   bool // wildcard_deep
}

// siteFor returns the site that answers for host (as hostOnly returns it), or nil.
func (rt *router) siteFor(host string) *siteHandler {
	sh, _ := rt.lookup(host)
	return sh
}

// lookup returns the site for host. Without one it returns the domain of the site that
// should answer and cannot; empty = nobody configured this name. Such a name never falls to
// a wider site: that is another application.
func (rt *router) lookup(host string) (sh *siteHandler, missing string) {
	if rt == nil {
		return nil, ""
	}
	if sh := rt.byHost[host]; sh != nil {
		return sh, ""
	}
	if m, ok := rt.missing[host]; ok {
		return nil, m.domain
	}
	// The closest wildcard counts. One label below it is always covered, more only when the
	// site says so.
	for depth, rest := 1, host; ; depth++ {
		_, parent, ok := strings.Cut(rest, ".")
		if !ok {
			return rt.catchAll, rt.missing[anyHost].domain
		}
		if sh := rt.byWildcard[parent]; sh != nil && (depth == 1 || sh.cfg.WildcardDeep) {
			return sh, ""
		}
		if len(rt.missing) > 0 {
			if m, ok := rt.missing["*."+parent]; ok && (depth == 1 || m.deep) {
				return nil, m.domain
			}
		}
		rest = parent
	}
}

// own returns the site whose domain (not alias) is name, or nil.
func (rt *router) own(name string) *siteHandler {
	if rt == nil {
		return nil
	}
	sh := rt.byHost[name]
	if name == anyHost {
		sh = rt.catchAll
	} else if parent, ok := strings.CutPrefix(name, "*."); ok {
		sh = rt.byWildcard[parent]
	}
	if sh != nil && sh.domain == name {
		return sh
	}
	return nil
}

// releaseUnless gives up the handlers of rt that keep does not use.
func (rt *router) releaseUnless(keep *router) {
	inUse := map[*siteHandler]bool{}
	if keep != nil {
		for _, sh := range keep.handlers {
			inUse[sh] = true
		}
	}
	for _, sh := range rt.handlers {
		if !inUse[sh] {
			sh.release()
		}
	}
}

// ---- Building -----------------------------------------------------------------

type routerBuilder struct {
	defaultPolicy  string
	engineOverride string
	rates          sharedRateStore // nil = counters per process
	globalBody     int64
	wafs           *wafCache
	lastGood       *lastGood // nil = nothing is kept
	answers        *answerCache
}

func newRouterBuilder(defaultPolicy, engineOverride string, rates sharedRateStore) *routerBuilder {
	return &routerBuilder{
		defaultPolicy: defaultPolicy, engineOverride: engineOverride, rates: rates,
		globalBody: globalBodyLimit(), wafs: &wafCache{builds: map[[sha256.Size]byte]*wafBuild{}},
		answers: newAnswerCache(responseCacheBytes()),
	}
}

var (
	errNoDomain        = errors.New("the site has no domain")
	errDuplicateDomain = errors.New("another site already has this domain; only the first one is used")
	errWildcardDomain  = errors.New("a wildcard can only be an alias, not the domain of a site")
	errTakenDomain     = errors.New("a site in the Console already has this name, so the Ingress does not get it")
)

// domainErrors finds the entries that cannot be used because of their name alone.
func domainErrors(entries []siteEntry) []error {
	errs := make([]error, len(entries))
	seen := make(map[string]bool, len(entries))
	for i, entry := range entries {
		name := entry.domain()
		switch {
		case name == "":
			errs[i] = errNoDomain
			if entry.err != nil {
				errs[i] = entry.err
			}
		case entry.taken:
			errs[i] = errTakenDomain
			continue
		case strings.Contains(name, "*") && !(entry.ingress && wildcardHost(name)):
			errs[i] = errWildcardDomain
		case seen[name]:
			errs[i] = errDuplicateDomain
		}
		seen[name] = true
	}
	return errs
}

// build compiles entries into the table that replaces prev (nil at start). It does not
// touch prev, so traffic continues on it meanwhile.
func (b *routerBuilder) build(prev *router, entries []siteEntry) *router {
	b.wafs.nextBuild()
	if prev != nil {
		b.wafs.adopt(prev.handlers)
	}
	nameErrs := domainErrors(entries)
	handlers := make([]*siteHandler, len(entries))
	errs := make([]error, len(entries))
	inParallel(len(entries), func(i int) {
		if nameErrs[i] == nil {
			handlers[i], errs[i] = b.next(prev.own(entries[i].domain()), entries[i])
		}
	})

	rt := &router{
		byHost: map[string]*siteHandler{}, byWildcard: map[string]*siteHandler{}, missing: map[string]missingSite{}, owned: make(map[string]bool, len(entries)),
		configured: len(entries), problems: []siteError{},
	}
	for i, entry := range entries {
		if _, before := rt.owned[entry.domain()]; !entry.taken && !before {
			rt.owned[entry.domain()] = entry.ingress
		}
		err, serving := errs[i], "none"
		if nameErrs[i] != nil {
			err = nameErrs[i]
		} else if handlers[i] != nil {
			serving = "last_good"
			rt.add(handlers[i])
		} else {
			rt.unserved++
			rt.missing[entry.domain()] = missingSite{entry.domain(), entry.site.WildcardDeep}
		}
		if err != nil {
			rt.problems = append(rt.problems, siteError{Domain: entry.domain(), Error: err.Error(), Serving: serving, Ingress: entry.ingress})
		}
	}
	for _, sh := range rt.handlers {
		rt.addAliases(sh)
	}
	for i, entry := range entries {
		if nameErrs[i] == nil && handlers[i] == nil {
			rt.missAliases(entry.site)
		}
	}
	return rt
}

// missAliases notes the further names of a site that cannot be served, as far as no other
// site has them.
func (rt *router) missAliases(s site) {
	for _, raw := range s.Aliases {
		name := hostOnly(raw)
		parent, wildcard := strings.CutPrefix(name, "*.")
		if aliasError(raw) != nil || rt.byHost[name] != nil || wildcard && rt.byWildcard[parent] != nil {
			continue
		}
		if _, known := rt.missing[name]; !known {
			rt.missing[name] = missingSite{hostOnly(s.Domain), s.WildcardDeep}
		}
	}
}

// next returns the handler to use for entry from now on. old is the current one, or nil.
// An error with a handler means: the new settings do not work, the old ones stay.
func (b *routerBuilder) next(old *siteHandler, entry siteEntry) (*siteHandler, error) {
	err := entry.err
	if err == nil {
		if old != nil && reflect.DeepEqual(old.cfg, entry.site) {
			return old, nil
		}
		var sh *siteHandler
		if sh, err = b.compile(entry.site); err == nil {
			sh.raw = entry.raw
			sh.keepCounters(old)
			sh.keepAnswers(old)
			return sh, nil
		}
	}
	if old == nil {
		// This process never served the site, but an earlier one may have.
		if s, raw, ok := b.lastGood.site(entry); ok {
			if sh, oldErr := b.compile(s); oldErr == nil {
				sh.raw = raw
				return sh, err
			}
		}
	}
	return old, err
}

// compile builds everything one site needs. A panic in a parser counts as an error of
// this site, so a strange setting cannot stop the engine.
func (b *routerBuilder) compile(s site) (sh *siteHandler, err error) {
	defer func() {
		if p := recover(); p != nil {
			sh, err = nil, fmt.Errorf("the settings could not be compiled: %v", p)
		}
	}()
	proxy, err := buildReverseProxy(s)
	if err != nil {
		return nil, err
	}
	var rules *liveRules // nil = no attack inspection; every other layer still applies
	if !strings.EqualFold(resolvedSiteEngine(s, b.engineOverride), "Off") {
		directives := siteWAFDirectives(s, b.defaultPolicy, b.engineOverride)
		rules = &liveRules{key: sha256.Sum256([]byte(directives))}
		if rules.waf, err = b.wafs.get(rules.key, directives); err != nil {
			return nil, fmt.Errorf("WAF compile failed: %w", err)
		}
	}
	sh = &siteHandler{
		cfg:         s,
		domain:      hostOnly(s.Domain),
		exceptions:  compileExceptions(s, ignoreReport),
		proxy:       proxy,
		policy:      compilePolicy(s),
		maintenance: compileMaintenance(s.Maintenance, ignoreReport),
		origin:      firstOrigin(s),
		geo:         s.GeoBlock,
		vpn:         s.VpnBlock,
		vpnExtra:    buildCIDRSet(s.VpnBlock.ExtraCIDRs),
		rateLimit:   newLimiter(s, b.rates, ignoreReport),
		rateRules:   compileRateRules(s, b.rates, ignoreReport),
		dlp:         compileDLP(s.Dlp, resolvedSiteEngine(s, b.engineOverride), ignoreReport),
		uploads:     compileUploadCheck(s.UploadCheck, resolvedSiteEngine(s, b.engineOverride), ignoreReport),
		sockets:     compileWebSocket(s.WebSocket, resolvedSiteEngine(s, b.engineOverride), ignoreReport),
		secHeaders:  s.SecurityHeaders,

		pathRules:         compilePathRules(s.PathRules),
		bypass:            compileBypass(s.BypassRules),
		apiSec:            compileAPISecurity(s.ApiSecurity, ignoreReport),
		connLimit:         newConnLimiter(s.ConnLimit),
		bodyLimit:         compileBodyLimit(s.BodyLimit, b.globalBody, ignoreReport),
		mtls:              s.Mtls,
		tlsMin:            tlsMinVersion(s.TLSMin),
		redirect:          s.Redirect,
		challenge:         s.Challenge.Enabled,
		dynamicProtection: s.Dynamic.Enabled,
	}
	if sh.compress = compileCompression(s.Compression); sh.compress != nil && sh.dlp != nil {
		sh.dlp.leavesPacking = true
	}
	sh.cache = compileCache(s, b.answers, ignoreReport)
	sh.cache.attach(proxy)
	sh.rules.Store(rules)
	sh.refs.Store(1)
	return sh, nil
}

func (rt *router) add(sh *siteHandler) {
	if parent, ok := strings.CutPrefix(sh.domain, "*."); ok {
		rt.byWildcard[parent] = sh
	} else if sh.domain == anyHost {
		rt.catchAll = sh
	} else {
		rt.byHost[sh.domain] = sh
	}
	rt.handlers = append(rt.handlers, sh)
	rt.sites = append(rt.sites, sh.cfg)
	rt.count++
	if sh.waf() == nil {
		rt.offCount++
		return
	}
	for _, other := range rt.handlers[:len(rt.handlers)-1] {
		if other.waf() == sh.waf() {
			return
		}
	}
	rt.wafCount++
}

// addAliases adds the further names of a site. Configured domains beat aliases even while
// their own site cannot be served.
func (rt *router) addAliases(sh *siteHandler) {
	for _, raw := range sh.cfg.Aliases {
		names, name := rt.byHost, hostOnly(raw)
		if parent, ok := strings.CutPrefix(name, "*."); ok {
			names, name = rt.byWildcard, parent
		}
		err := aliasError(raw)
		_, owned := rt.owned[hostOnly(raw)]
		if err == nil && (names[name] != nil && names[name] != sh || owned && hostOnly(raw) != sh.domain) {
			err = fmt.Errorf("the alias %q already belongs to another site", raw)
		}
		if err != nil {
			rt.problems = append(rt.problems, siteError{Domain: sh.domain, Error: err.Error(), Serving: "current"})
			continue
		}
		names[name] = sh
	}
}

func aliasError(alias string) error {
	name := strings.TrimPrefix(hostOnly(alias), "*.")
	if net.ParseIP(name) != nil {
		return nil
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || strings.Trim(label, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return fmt.Errorf("the alias %q is not a valid host name", alias)
		}
	}
	return nil
}

func firstOrigin(s site) string {
	if len(s.Origins) == 0 {
		return ""
	}
	if s.Origins[0].Addr != "" {
		return s.Origins[0].Addr
	}
	return s.Origins[0].Host
}

// inParallel runs fn(0..n-1) on at most four and at most half of the CPUs, so that a
// reload leaves room for traffic.
func inParallel(n int, fn func(i int)) {
	workers := min(4, max(1, runtime.GOMAXPROCS(0)/2))
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(workers, n) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n {
					return
				}
				fn(i)
			}
		}()
	}
	wg.Wait()
}

// wafCache shares one compiled WAF between all sites with the same directives. That is
// safe because a WAF never changes and every request gets its own transaction; it keeps
// memory proportional to different policies instead of to sites.
type wafCache struct {
	mu     sync.Mutex
	builds map[[sha256.Size]byte]*wafBuild
	build  int // number of the current build
}

type wafBuild struct {
	once sync.Once
	waf  coraza.WAF
	err  error
	used int // number of the last build that asked for it
}

// nextBuild forgets the WAFs that neither the running table nor the build before this one
// used. Keeping the latter makes a save fast: the validation compiles, the reload reuses.
func (c *wafCache) nextBuild() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.build++
	for key, entry := range c.builds {
		if entry.used < c.build-1 {
			delete(c.builds, key)
		}
	}
}

// adopt puts the WAF of a running site back, so that an unchanged policy is not compiled
// again for another site.
func (c *wafCache) adopt(handlers []*siteHandler) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, sh := range handlers {
		if rules := sh.rules.Load(); rules != nil && c.builds[rules.key] == nil {
			done := &wafBuild{waf: rules.waf, used: c.build}
			done.once.Do(func() {})
			c.builds[rules.key] = done
		}
	}
}

func (c *wafCache) get(key [sha256.Size]byte, directives string) (coraza.WAF, error) {
	c.mu.Lock()
	entry := c.builds[key]
	if entry == nil {
		entry = &wafBuild{}
		c.builds[key] = entry
	}
	entry.used = c.build
	c.mu.Unlock()
	entry.once.Do(func() {
		// After a panic other sites with the same policy must see an error, not a nil WAF.
		entry.err = errors.New("the rules could not be compiled")
		entry.waf, entry.err = compileSiteWAF(directives)
	})
	return entry.waf, entry.err
}

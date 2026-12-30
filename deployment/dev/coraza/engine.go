package main

// The engine: everything one data-plane process shares between requests, and the
// watcher that swaps in a new routing table when the Console writes sites.json.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type engine struct {
	sitesPath      string
	defaultPolicy  string
	engineOverride string
	startedAt      time.Time
	timeouts       timeouts
	builder        *routerBuilder
	jwks           jwksStore // keys for tokens, by address (jwks.go)

	rates      sharedRateStore // nil = in-memory limiter per process
	events     *emitter        // ClickHouse + security log (events.go)
	trusted    trustedProxies  // whose word about the visitor's address is taken (clientaddr.go)
	lists      *addressLists   // countries, VPN networks, blocklists (addresslists.go)
	bans       *banList        // temporary bans (bans.go)
	sharedBans *sharedBans     // tells the other engines about them; nil without a Redis (bans_shared.go)
	check      *browserCheck   // browser check and client script (challenge.go)
	certs      *certStore      // certificates and TLS settings by server name (tls.go)
	settings   *settingsStore  // engine-settings.json (settings.go)

	current  atomic.Pointer[router]
	draining atomic.Bool // shutdown started: health says so, traffic is still served
	upgrades *upgradedConns
	capacity *capacity    // how much is taken on at the same time (overload.go)
	conns    *connections // of visitors (connections.go)
	sockets  socketCounts // messages in WebSockets (websocket.go)

	validating chan struct{} // holds one entry while a candidate is compiled (control.go)

	loadMu    sync.Mutex // one load at a time
	stamp     fileStamp  // of the last sites.json that was looked at
	content   []byte     // of the sites.json in use
	entries   []siteEntry
	ingress   *ingressSites // nil = no ingress controller (ingress.go)
	loadError atomic.Pointer[string]
	standIn   string // what is served because sites.json could not be read since the start; "" = nothing
}

// policyEnv reads the process-wide policy defaults.
func policyEnv() (defaultPolicy, engineOverride string) {
	defaultPolicy = strings.ToLower(strings.TrimSpace(env("DEFAULT_POLICY", "standard")))
	if _, ok := policyParanoia[defaultPolicy]; !ok {
		log.Printf("[aerish-coraza] DEFAULT_POLICY is %q, not basic, standard or strict. standard is used.", defaultPolicy)
		defaultPolicy = "standard"
	}
	override, unknown := overrideEnv()
	if unknown != "" {
		// With an unknown word no site could be loaded.
		log.Printf("[aerish-coraza] ENGINE_OVERRIDE is %q, not On, DetectionOnly or Off. Every site keeps its own mode.", unknown)
	}
	return defaultPolicy, override
}

// overrideEnv reads ENGINE_OVERRIDE, one mode for all sites in an emergency. A word that is none
// counts for nothing and is returned as unknown.
func overrideEnv() (override, unknown string) {
	word := strings.TrimSpace(os.Getenv("ENGINE_OVERRIDE"))
	for _, known := range append([]string{""}, overrides...) {
		if strings.EqualFold(word, known) {
			return known, ""
		}
	}
	return "", word
}

// overrides are the modes ENGINE_OVERRIDE can force.
var overrides = []string{"On", "DetectionOnly", "Off"}

func newEngine(sitesPath, defaultPolicy, engineOverride string) *engine {
	e := &engine{
		sitesPath: sitesPath, defaultPolicy: defaultPolicy, engineOverride: engineOverride,
		startedAt:  time.Now(),
		timeouts:   timeoutsFromEnv(),
		rates:      sharedRateStoreFromEnv(),
		events:     newEmitter(),
		trusted:    trustedProxiesFromEnv(),
		lists:      newAddressLists(sitesPath),
		settings:   newSettingsStore(sitesPath),
		upgrades:   newUpgradedConns(),
		capacity:   capacityFromEnv(),
		validating: make(chan struct{}, 1),
	}
	e.conns = connectionsFromEnv(e.trusted)
	e.upgrades.gone, e.upgrades.buffers = e.conns.gone, e.capacity.relays
	e.bans, e.check = newBanList(e.trusted), newBrowserCheck(e.settings)
	e.certs = newCertStore(env("CERTS_DIR", "/etc/aerish/certs"), e.siteFor)
	e.certs.missing = func(host string) string { _, domain := e.current.Load().lookup(host); return domain }
	e.builder = newRouterBuilder(defaultPolicy, engineOverride, e.rates)
	e.ingress = ingressSitesFromEnv()
	e.builder.lastGood = lastGoodFromEnv()
	e.loadError.Store(new(string))
	e.current.Store(&router{problems: []siteError{}})
	e.load(true)
	e.events.run()
	e.sharedBans = shareBans(e.rates, e.bans, e.settings.get)
	return e
}

// watch polls the files the Console writes. POST /reload does the same at once.
func (e *engine) watch(every time.Duration) {
	for range time.Tick(every) {
		e.settings.refresh()
		e.lists.refresh()
		e.load(false)
	}
}

// load brings the engine up to date with sites.json. Without force it returns early
// when the file did not change, except that a failed load is tried again every time.
//
// While nothing was loaded yet, a damaged or missing file is replaced by what was served last
// (LAST_GOOD_FILE), or else by the Console's previous good version (sites.json.bak), which is
// older. Later on, the running configuration stays.
func (e *engine) load(force bool) {
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	// Other virtual patches are in the running sites already. What remains is a site that did not
	// work before, and the warnings about exceptions.
	changed := e.refreshPatches(force)
	if e.ingress.refresh() {
		changed = true
	}
	stamp, statErr := stampOf(e.sitesPath) // before reading: see fileStamp
	cur := e.current.Load()
	if !force && !changed && statErr == nil && stamp == e.stamp && *e.loadError.Load() == "" {
		return
	}
	e.stamp = stamp
	content, entries, err := readSites(e.sitesPath)
	if err == nil {
		e.standIn = ""
		e.setLoadError("")
		e.publish(content, entries)
		return
	}
	if errors.Is(err, fs.ErrNotExist) && !cur.loaded {
		if _, bakErr := os.Stat(e.sitesPath + ".bak"); bakErr != nil {
			e.setLoadError("") // a new installation: the Console has not written sites yet
			return
		}
	}
	problem := "sites.json could not be read: " + err.Error()
	if cur.loaded {
		e.setLoadError(problem + e.standIn)
		if changed {
			e.publish(e.content, e.entries)
		}
		return
	}
	if content, entries = e.builder.lastGood.all(); len(entries) > 0 {
		e.standIn = ". The sites that were served last are in use (LAST_GOOD_FILE)"
	} else if content, entries, err = readSites(e.sitesPath + ".bak"); err == nil {
		e.standIn = ". The previous good version is in use (sites.json.bak)"
	} else {
		e.setLoadError(problem)
		return
	}
	e.setLoadError(problem + e.standIn)
	e.publish(content, entries)
}

// setLoadError keeps the reason for /status and logs it when it is new.
func (e *engine) setLoadError(message string) {
	if old := e.loadError.Swap(&message); *old != message && message != "" {
		log.Printf("[aerish-coraza] %s", message)
	}
}

// publish compiles a configuration and makes it live for new requests and handshakes.
// Requests already running finish on the settings they started with.
func (e *engine) publish(content []byte, entries []siteEntry) {
	e.content, e.entries = content, entries
	prev := e.current.Load()
	all := e.ingress.addTo(entries)
	rt := e.builder.build(prev, all)
	rt.warnings = sync.OnceValues(func() ([]verdictWarning, int) { return warningsOf(all) })
	for _, sh := range rt.handlers {
		e.jwks.attach(sh)
	}
	rt.loaded, rt.loadedAt, rt.sha256 = true, time.Now(), fmt.Sprintf("%x", sha256.Sum256(content))
	e.current.Store(rt)

	prev.releaseUnless(rt)
	e.builder.lastGood.save(rt, e.ingress.ready())
	log.Printf("[aerish-coraza] loaded %d of %d site(s), %d unique WAF(s), %d without inspection from %s", rt.count, rt.configured, rt.wafCount, rt.offCount, e.sitesPath)
	for _, p := range rt.problems {
		log.Printf("[aerish-coraza] site %q (serving: %s): %s", p.Domain, p.Serving, p.Error)
	}
}

// notReady says why this engine should get no traffic; empty = ready. The text is
// public, details are in /status.
func (e *engine) notReady() string {
	rt := e.current.Load()
	switch {
	case !e.ingress.ready():
		return "waiting for the ingress controller"
	case !rt.loaded && *e.loadError.Load() != "":
		return "sites.json could not be loaded"
	case rt.configured > 0 && rt.count == 0:
		return "none of the configured sites can be served"
	}
	return ""
}

func (e *engine) siteCount() int { return e.current.Load().count }

// siteFor returns the live site that answers for host, or nil.
func (e *engine) siteFor(host string) *siteHandler { return e.current.Load().siteFor(host) }

// close runs once, after the last request.
func (e *engine) close() {
	e.closeTelemetry()
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	for _, sh := range e.current.Swap(&router{}).handlers {
		sh.release()
	}
	e.sharedBans.close()
	if c, ok := e.rates.(interface{ Close() error }); ok {
		_ = c.Close()
	}
}

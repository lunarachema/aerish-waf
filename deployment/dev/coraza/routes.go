package main

// routes[]: one site, several applications. Every path can have its own origins, as a
// Kubernetes Ingress describes it ("/" -> web, "/api" -> api). The first route that matches
// wins, so whoever writes the list puts the most specific one first. Without a match the
// request goes to the origins of the site, or gets 404 when the site has none. A route without
// origins of its own has those of the site: a path of the same application that needs a sign-in.
//
// Routing comes after every protection layer: those see the path the visitor asked for,
// not a rewritten one.

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"strings"
)

type siteRoute struct {
	Match         string            `json:"match"` // exact | prefix | regex; missing = prefix
	Path          string            `json:"path"`  // upper and lower case count
	Origins       []origin          `json:"origins"`
	OriginOptions originOptions     `json:"origin_options"`
	HealthCheck   originHealthCheck `json:"health_check"`
	Sticky        *stickyCfg        `json:"sticky"` // missing = as the site
	// ReplacePrefix takes the place of the matched prefix: "/" turns /api/users into /users.
	ReplacePrefix *string `json:"replace_prefix"`
	// Rewrite is the whole new path of a regex route; $1, $2 ... stand for its groups.
	Rewrite string `json:"rewrite"`
	// AllowIPs: only these addresses may open the route. A list without one usable entry
	// closes it. BlockIPs may not, whatever AllowIPs says.
	AllowIPs []string `json:"allow_ips"`
	BlockIPs []string `json:"block_ips"`

	When            routeCondition `json:"when"`             // route_match.go
	RewritePath     *string        `json:"rewrite_path"`     // the whole new path, for exact and prefix routes
	RewriteHost     string         `json:"rewrite_host"`     // the Host the application is told
	Redirect        *routeRedirect `json:"redirect"`         // route_change.go; there are no origins then
	RequestHeaders  *headerChanges `json:"request_headers"`  // route_change.go
	ResponseHeaders *headerChanges `json:"response_headers"` // route_change.go
	CORS            *routeCORS     `json:"cors"`             // route_cors.go
	Auth            *routeAuth     `json:"auth"`             // route_auth.go
	Backends        []routeBackend `json:"backends"`         // route_split.go; in place of origins
	GRPC            bool           `json:"grpc"`             // grpc.go
}

type compiledRoute struct {
	path   pathMatcher
	loose  pathMatcher        // the same in small letters, for routeRefusal
	change pathChange         // of the path the application gets
	when   *compiledCondition // nil = every request
	split  *splitter          // nil only with a redirect
	grpc   bool

	redirect *compiledRedirect
	request  *compiledChanges
	response *compiledChanges
	cors     *compiledCORS
	auth     *compiledAuth

	limits bool // allow_ips has entries
	allow  *cidrSet
	block  *cidrSet

	signIn *routeAuth // the settings of auth, to compare two routes
}

// routedProxy sends each request of a site to the origins of its path.
type routedProxy struct {
	routes   []compiledRoute
	fallback *siteProxy // nil = 404
	guarded  bool       // some route has a sign-in or an address list
}

func buildRoutedProxy(s site) (*routedProxy, error) {
	rp := &routedProxy{}
	if len(s.Origins) > 0 {
		var err error
		if rp.fallback, err = newSiteProxy(s); err != nil {
			return nil, err
		}
	}
	for i, r := range s.Routes {
		cr, err := compileRoute(s, r, rp.fallback)
		if err != nil {
			return nil, fmt.Errorf("routes[%d]: %w", i, err)
		}
		rp.routes = append(rp.routes, cr)
		rp.guarded = rp.guarded || cr.auth != nil || cr.limits || hasText(r.BlockIPs)
	}
	return rp, nil
}

// compileRoute: ofSite is the proxy of the site, nil when it has no origins (Kubernetes).
func compileRoute(s site, r siteRoute, ofSite *siteProxy) (cr compiledRoute, err error) {
	path := strings.TrimSpace(r.Path)
	kind := strings.ToLower(strings.TrimSpace(r.Match))
	if kind == "" || kind == "prefix" {
		if path = strings.TrimRight(path, "/"); path == "" {
			path = "/" // "/api/" covers "/api" too
		}
	}
	m, problem := newPathMatcher(kind, path, false)
	if problem != "" {
		return cr, errors.New(problem)
	}
	cr = compiledRoute{
		path: m, loose: m.inSmallLetters(), grpc: r.GRPC, signIn: r.Auth,
		limits: hasText(r.AllowIPs), allow: buildCIDRSet(r.AllowIPs), block: buildCIDRSet(r.BlockIPs),
	}
	if cr.change, err = newPathChange(m, r.RewritePath, r.ReplacePrefix, r.Rewrite); err != nil {
		return cr, err
	}
	if full := cr.change.full; full != nil && (full.RawQuery != "" || full.ForceQuery || full.Fragment != "") {
		return cr, errors.New("rewrite_path is only a path, without ? and #")
	}
	host, err := rewrittenHost(r.RewriteHost)
	if err != nil {
		return cr, err
	}
	if cr.when, err = r.When.compile(); err != nil {
		return cr, fmt.Errorf("when: %w", err)
	}
	if cr.request, err = r.RequestHeaders.compileRequest(); err != nil {
		return cr, fmt.Errorf("request_headers: %w", err)
	}
	if cr.response, err = r.ResponseHeaders.compileResponse(); err != nil {
		return cr, fmt.Errorf("response_headers: %w", err)
	}
	if cr.cors, err = r.CORS.compile(); err != nil {
		return cr, fmt.Errorf("cors: %w", err)
	}
	if cr.auth, err = r.Auth.compile(); err != nil {
		return cr, fmt.Errorf("auth: %w", err)
	}
	if r.Redirect != nil {
		if cr.redirect, err = r.Redirect.compile(&cr); err != nil {
			return cr, fmt.Errorf("redirect: %w", err)
		}
		return cr, nil
	}
	if r.Sticky != nil {
		s.Sticky = *r.Sticky
	}
	backends := r.Backends
	switch {
	case len(backends) == 0 && len(r.Origins) == 0 && ofSite != nil:
		// The same servers are known once, with one state. What changes their pool needs its own.
		own := ofSite.pool.proxy()
		if r.Sticky != nil || host != "" {
			if own, err = newSiteProxy(s); err != nil {
				return cr, err
			}
		}
		cr.split = &splitter{total: 1, backends: []compiledBackend{{weight: 1, origin: firstOrigin(s), proxy: own}}}
	case len(backends) == 0:
		backends = []routeBackend{{Weight: 1, Origins: r.Origins, OriginOptions: r.OriginOptions, HealthCheck: r.HealthCheck}}
		fallthrough
	default:
		if cr.split, err = compileSplit(s, backends); err != nil {
			return cr, err
		}
	}
	for i := range cr.split.backends {
		if err = cr.split.backends[i].adapt(host, cr.response); err != nil {
			return cr, err
		}
	}
	return cr, nil
}

// routeWarnings lists what is accepted in routes[] but does not do what it seems to say.
func routeWarnings(routes []siteRoute, report reportFunc) {
	for i, r := range routes {
		at := func(field, message string) { report("routes["+itoa(i)+"]."+field, message) }
		if len(parseNetsWith(r.AllowIPs, "routes["+itoa(i)+"].allow_ips", report)) == 0 && hasText(r.AllowIPs) {
			at("allow_ips", "No usable address: this route is closed for everybody.")
		}
		parseNetsWith(r.BlockIPs, "routes["+itoa(i)+"].block_ips", report)
		unchecked := func(field string, o originOptions) {
			if o.TLSVerify != nil && !*o.TLSVerify {
				at(field, "The certificate of the origin is not checked. Anyone between the WAF and the origin can read the traffic.")
			}
		}
		if r.Sticky != nil {
			r.Sticky.check(func(message string) { at("sticky.mode", message) })
		}
		unchecked("origin_options.tls_verify", r.OriginOptions)
		visitors := false
		for n, b := range r.Backends {
			unchecked("backends["+itoa(n)+"].origin_options.tls_verify", b.OriginOptions)
			visitors = visitors || b.Weight > 0
		}
		if len(r.Backends) > 0 && !visitors && r.Redirect == nil {
			at("backends", "Every weight is 0, so this route answers 500.")
		}
		for _, note := range r.Auth.warnings() {
			at("auth", note)
		}
		for _, note := range r.CORS.warnings() {
			at("cors", note)
		}
	}
}

func (rp *routedProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// "/open/../admin" is one page for us and maybe another for the application behind the
	// route, so nobody can say which route it belongs to. Browsers never send it.
	if hasDotSegment(r.URL.Path) {
		writeGatewayError(w, r, http.StatusBadRequest)
		return
	}
	cr := rp.find(r)
	switch {
	case cr == nil && rp.fallback == nil:
		writeNoRoute(w, r)
	case cr == nil:
		rp.fallback.ServeHTTP(w, r)
	default:
		cr.serve(w, r)
	}
}

// serve is the place that decides the order of what a route does. A redirect comes before
// the sign-in, so that nobody sends a password over plain HTTP first. A browser sends no
// password with a preflight request, so those are answered before the sign-in too.
func (cr *compiledRoute) serve(w http.ResponseWriter, r *http.Request) {
	noteOrigin(r, "")
	r = withoutNamedHeaders(r)
	if cr.redirect != nil {
		cr.redirect.serve(w, r)
		return
	}
	if cr.cors != nil {
		var done bool
		if w, done = cr.cors.handle(w, r); done {
			return
		}
	}
	if cr.auth != nil {
		var in bool
		if r, in = cr.auth.check(w, r); !in {
			return
		}
	}
	if cr.response != nil {
		w = cr.response.answer(w, r)
	}
	b := cr.split.pick(r)
	if b == nil {
		writeGatewayError(w, r, http.StatusInternalServerError)
		return
	}
	if b.proxy == nil {
		if b.failStatus == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", "5")
		}
		writeGatewayError(w, r, b.failStatus)
		return
	}
	noteOrigin(r, b.origin)
	out, ok := cr.rewritten(r)
	if !ok {
		writeGatewayError(w, r, http.StatusBadRequest)
		return
	}
	for _, c := range []*compiledChanges{cr.request, b.request} {
		if c != nil {
			out = c.request(out)
		}
	}
	if b.response != nil {
		w = b.response.answer(w, r) // called before the one of the route, which has the last word
	}
	b.proxy.ServeHTTP(w, out)
}

// routeRefusal is the gate of the address lists of a route. It looks at the same path as the
// routing itself, so what it lets through is what the route gets.
//
// The application may read a path in another way than we do ("/open/..;/admin", "/%2561dmin",
// "/ADMIN", requestpath.go). Such a request must not get to a page past the protection that the
// route of this page has.
func (sh *siteHandler) routeRefusal(r *http.Request, ip net.IP) *refusal {
	rp, ok := sh.proxy.(*routedProxy)
	if !ok || !rp.guarded {
		return nil
	}
	cr := rp.find(r)
	if no := cr.addressRefusal(ip); no != nil {
		return no
	}
	if cr == nil && rp.fallback == nil || cr != nil && cr.redirect != nil {
		return nil // no application gets it
	}
	past := func(other *compiledRoute) *refusal {
		if other == nil || other == cr || other.redirect != nil {
			return nil
		}
		if no := other.addressRefusal(ip); no != nil {
			return no
		}
		if other.auth != nil && (cr == nil || !reflect.DeepEqual(cr.signIn, other.signIn)) {
			return refuse("path_rule", "the path can also be read as one of the route "+other.path.String()+", which has a sign-in")
		}
		return nil
	}
	for i, path := range withoutScript(pathReadings(r)) {
		if i > 0 {
			if no := past(rp.searchPath(r, path)); no != nil {
				return no
			}
		}
		if no := past(rp.searchLoose(r, path, cr)); no != nil {
			return no
		}
	}
	return nil
}

// searchLoose is searchPath for applications that take "/Admin" and "/admin/" for "/admin".
// chosen is the route that gets the request: when it is written for just this spelling, the
// owner tells the two apart, and so do we.
func (rp *routedProxy) searchLoose(r *http.Request, path string, chosen *compiledRoute) *compiledRoute {
	path = strings.ToLower(mergeSlashes(path))
	bare := func(s string) string { return strings.ToLower(strings.TrimRight(s, "/")) }
	for i := range rp.routes {
		cr := &rp.routes[i]
		if !cr.loose.matches(path) && (cr.path.kind != "exact" || bare(cr.path.literal) != bare(path)) || !cr.fits(r) {
			continue
		}
		if chosen != nil && chosen.path.kind == cr.path.kind && bare(chosen.path.literal) == bare(cr.path.literal) {
			return nil
		}
		return cr
	}
	return nil
}

func (cr *compiledRoute) addressRefusal(ip net.IP) *refusal {
	switch {
	case cr == nil:
		return nil
	case cr.block.contains(ip):
		return refuse("ip_block", "on the block list of the route "+cr.path.String())
	case cr.limits && !cr.allow.contains(ip):
		return refuse("ip_block", "not in the allow list of the route "+cr.path.String())
	}
	return nil
}

// noteOrigin puts the origin of the route into the event of the request.
func noteOrigin(r *http.Request, origin string) {
	if q := reqFrom(r.Context()); q != nil {
		q.routeOrigin = &origin
	}
}

// rewritten returns the request with the path the origin gets. False: the result is not a
// path that can be sent. The host of rewrite_host is set by the proxy (route_split.go).
func (cr *compiledRoute) rewritten(r *http.Request) (*http.Request, bool) {
	if cr.change.none() {
		return r, true
	}
	path, escaped, ok := cr.change.apply(r.URL)
	if !ok {
		return nil, false
	}
	u := *r.URL
	u.Path, u.RawPath = path, escaped
	out := *r
	out.URL = &u
	return &out, true
}

// hasDotSegment reports "." or ".." between slashes of a decoded path. A backslash counts
// as a slash, because some applications read it that way.
func hasDotSegment(path string) bool {
	if !strings.Contains(path, "/.") && !strings.Contains(path, `\`) {
		return false
	}
	for _, seg := range strings.Split(strings.ReplaceAll(path, `\`, "/"), "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// sitePools lists the origin pools behind the proxy of a site, each of them once.
func sitePools(h http.Handler) []*originPool {
	switch p := h.(type) {
	case *siteProxy:
		return []*originPool{p.pool}
	case *routedProxy:
		var out []*originPool
		for i := range p.routes {
			if p.routes[i].split == nil {
				continue
			}
			for _, b := range p.routes[i].split.backends {
				if b.proxy != nil && (p.fallback == nil || b.proxy.pool != p.fallback.pool) {
					out = append(out, b.proxy.pool)
				}
			}
		}
		if p.fallback != nil {
			out = append(out, p.fallback.pool)
		}
		return out
	}
	return nil
}

// keepCounters takes over the counters of the handler this one replaces, as far as their
// limits are the same. In Kubernetes the origins change with every restarted pod, and that
// must not give a visitor a fresh allowance each time.
func (sh *siteHandler) keepCounters(old *siteHandler) {
	if old == nil {
		return
	}
	if sh.cfg.RateLimit == old.cfg.RateLimit {
		sh.rateLimit = old.rateLimit
	}
	if sh.rateRules != nil && old.rateRules != nil && reflect.DeepEqual(sh.cfg.RateRules, old.cfg.RateRules) {
		sh.rateRules = old.rateRules
	}
	if sh.cfg.ConnLimit == old.cfg.ConnLimit {
		sh.connLimit = old.connLimit
	}
}

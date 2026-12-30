package main

// One request through the data plane. ServeHTTP is the single place where the order
// of the protection layers is decided; each layer lives in its own file.

import (
	"context"
	"log"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// reqInfo is what every layer needs to know about the request being served.
type reqInfo struct {
	id      string // correlation id: block page, response header, event, X-Request-Id
	start   time.Time
	host    string // the name the visitor asked for; site.domain is the site's own
	site    *siteHandler
	ip      net.IP
	ipStr   string
	secure  bool // HTTPS up to us or up to a trusted proxy in front of us
	ownPage bool // the answer is one of our pages, not the origin's
	page    *engineSettings
	tracked *tracked // counts bytes and time (telemetry.go)

	tooLarge    atomic.Bool // the body went over the limit while it was read (bodylimit.go)
	leak        *leakReport // personal data in the answer (response_inspect.go)
	routeOrigin *string     // where the path leads, when the site has routes (routes.go)
	routed      routeChoice // the route that was chosen, once for all layers (route_match.go)
	observed    *refusal    // what a rule in monitor mode would have refused
	challenge   bool        // a custom rule asks for the browser check (customrules.go)
	countries   *countryData

	late atomic.Pointer[lateRefusal] // what a rule found only while the body was sent

	sticky stickyMarks // the origins he is bound to (sticky.go)

	cache        cacheAsk // what he may have from the cache (cache.go)
	cachePath    string   // the path he asked for, before a route changed it
	cacheAddress string   // the same with host and query, as he sent it
	kept         bool     // the answer was in the memory, so no origin was asked

	http2      bool         // the visitor speaks HTTP/2
	fromOrigin bool         // the answer is the origin's (upstream.go)
	grpc       bool         // a call on a gRPC route (grpc.go)
	broken     atomic.Int32 // HTTP status that says why the call ended in the middle; 0 = it did not
	capacity   *capacity    // how much the engine takes on at the same time (overload.go)
	conns      *connections // of all visitors (connections.go)
	holder     string       // whose WebSocket or request it is there; "" = nobody knows
	placed     bool         // counted there, because it came through a proxy or over HTTP/2
	memory     *memoryLease // what is kept of his body (bodymemory.go); nil = he sent none
	headers    *memoryLease // his large headers, until they were inspected; nil = they are small
	socket     *socketGuard // reads his messages after the answer 101 (websocket.go); nil = nobody does
}

// started reports whether any part of an answer was sent.
func (q *reqInfo) started() bool { return q != nil && q.tracked != nil && q.tracked.status != 0 }

// takePlace is called when a request may go to its origin. One connection of HTTP/2 brings 128 of
// them, so each takes a place there. The others have the place of their connection.
func (q *reqInfo) takePlace() *busyError {
	if q == nil || !q.http2 || q.placed || q.conns == nil {
		return nil
	}
	if q.placed = q.conns.stream(q.holder); !q.placed {
		return errNoSocket
	}
	return nil
}

// leavePlace is called at the end, or when a WebSocket begins, which counts by itself.
func (q *reqInfo) leavePlace() {
	if q.placed {
		q.placed = false
		q.conns.finished(q.holder, q.http2)
	}
}

type reqInfoKey struct{}

func contextWithReq(ctx context.Context, q *reqInfo) context.Context {
	return context.WithValue(ctx, reqInfoKey{}, q)
}

// reqFrom returns the info of the request ctx belongs to; nil outside a request.
func reqFrom(ctx context.Context) *reqInfo {
	q, _ := ctx.Value(reqInfoKey{}).(*reqInfo)
	return q
}

func (e *engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := &reqInfo{id: newRequestID(), start: time.Now(), host: hostOnly(r.Host), page: e.settings.get(), countries: e.lists.countries, http2: r.ProtoMajor >= 2, capacity: e.capacity, conns: e.conns}
	r = r.WithContext(contextWithReq(r.Context(), q))
	q.ip, q.secure = e.trusted.visitor(r)
	if q.ip != nil {
		q.ipStr, q.holder = q.ip.String(), e.trusted.shareOf(q.ip)
	}
	w.Header().Set("X-Aerish-WAF-Engine", "coraza")
	w, call := answerCall(w, r, q)
	defer call.end()
	w = e.track(w, r, q)
	if q.site = e.acquireSite(q.host); q.site == nil {
		_, missing := e.current.Load().lookup(q.host)
		if missing == "" {
			writeUnknownHost(w, r)
		} else {
			// Not 404: search engines would drop the pages of a site that is only broken.
			w.Header().Set("Retry-After", "30")
			writeGatewayError(w, r, http.StatusServiceUnavailable)
		}
		e.finishWithoutSite(q, missing)
		return
	}
	defer q.site.release()
	q.memory = e.capacity.bodies.lease(r, e.trusted.shareOf(q.ip))
	defer q.memory.close()
	var busy *busyError
	q.headers, busy = e.capacity.headers.enter(r, e.trusted.shareOf(q.ip))
	if q.headers != nil {
		defer func() { q.headers.close(); dropLarge(r.Header) }()
	}
	defer q.leavePlace()
	// Over HTTP/2 many share a connection. Those without a body take a place when they were
	// inspected: until then the places of those who wait for that are enough (overload.go).
	if busy == nil && r.Body != http.NoBody {
		busy = q.takePlace()
	}
	if busy == nil && q.holder != "" && !q.http2 && e.conns != nil && e.trusted.sent(r) {
		if q.placed = e.conns.begins(q.holder); !q.placed {
			busy = errNoSocket
			// Or the place stays taken until his body has arrived.
			_ = http.NewResponseController(w).SetReadDeadline(time.Unix(1, 0))
		}
	}
	q.sticky = takeStickyCookie(r.Header)
	w = wrapSecurityHeaders(w, q)
	defer catchPanic(w, r)
	if busy != nil {
		w.Header().Set("Connection", "close") // or 128 more of them follow at once over HTTP/2
		e.refuse(w, r, q, &refusal{busy: busy})
		if busy == errNoSocket && !q.http2 && r.Body != http.NoBody {
			// Newer versions of Go keep a connection whose body was not read for half a second more,
			// and its place with it. This one ends as soon as the answer is on its way.
			_ = http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		}
		return
	}
	if key := r.Header.Get(selftestHeader); key != "" && strings.HasPrefix(r.URL.Path, selftestPrefix) && e.settings.selftestKeyValid(key) {
		e.serveSelftest(w, r, q)
		return
	}
	e.serveSite(w, r, q)
}

// acquireSite registers this request with its site, so that a reload does not close the
// site's connections under it.
func (e *engine) acquireSite(host string) *siteHandler {
	for {
		sh := e.siteFor(host)
		if sh == nil || sh.acquire() {
			return sh
		}
	}
}

// catchPanic turns a bug in one request into an error page. http.ErrAbortHandler is no
// bug: the proxy uses it to break a connection whose answer cannot be completed.
func catchPanic(w http.ResponseWriter, r *http.Request) {
	p := recover()
	if p == nil {
		return
	}
	if p != http.ErrAbortHandler {
		log.Printf("[aerish-coraza] bug while serving a request: %v\n%s", p, debug.Stack())
		if t := reqFrom(r.Context()); !t.started() {
			writeGatewayError(w, r, http.StatusInternalServerError)
			return
		}
	}
	panic(http.ErrAbortHandler)
}

func (e *engine) serveSite(w http.ResponseWriter, r *http.Request, q *reqInfo) {
	if q.site.redirect && !q.secure && !cloudflareSaysHTTPS(r) {
		redirectToHTTPS(w, r, q.host)
		e.record(r, q, "redirect", "https_redirect", "info", http.StatusMovedPermanently, "")
		return
	}
	if status, reason := e.checkTLS(r, q); status != 0 {
		e.block(w, r, q, status, "mtls_required", reason)
		return
	}
	if m := q.site.maintenance; m.closes(r, q) {
		m.serve(w, r)
		e.record(r, q, "maintenance", "maintenance", "info", http.StatusServiceUnavailable, "")
		return
	}

	// ---- cheap limits first, so a flood is shed before the expensive work ----
	address := addressKey(q.ip)
	if !q.site.connLimit.acquire(address) {
		e.refuse(w, r, q, &refusal{status: http.StatusTooManyRequests, threat: "conn_limit", reason: "too many requests at the same time", retryAfter: 1})
		return
	}
	defer q.site.connLimit.release(address)
	if strings.HasPrefix(r.URL.Path, aerishDataPlanePrefix) && dataPlaneEndpointsEnabled(q.site) {
		if no := e.dataPlaneGate(r, q); no != nil {
			e.refuse(w, r, q, no)
			return
		}
		e.serveDataPlane(w, r, q)
		return
	}
	if q.site.grpcCall(r) {
		var done func()
		r, done = e.startCall(r, q)
		defer done()
	} else if limitBody(r, q.site.bodyLimit, &q.tooLarge) {
		e.block(w, r, q, http.StatusRequestEntityTooLarge, "body_limit", tooLargeReason)
		return
	}

	if no := e.gate(r, q); no != nil {
		e.refuse(w, r, q, no)
		return
	}
	// The owner's rule asks for it, so it counts for pages with a bypass rule as well.
	if q.challenge && !e.browserPasses(w, r, q) {
		return
	}
	// Bypass rules switch off only the attack inspection; every gate above still applied.
	if q.site.bypass.shouldBypass(r, q.ip) {
		e.serveUninspected(w, r, q)
		return
	}
	if q.site.challenge && !q.challenge && !e.browserPasses(w, r, q) {
		return
	}
	e.serveInspected(w, r, q)
}

// browserPasses is false when the visitor got the browser check in place of an answer.
func (e *engine) browserPasses(w http.ResponseWriter, r *http.Request, q *reqInfo) bool {
	if q.site.policy.trusts(q.ip) {
		return true
	}
	ok, status := e.check.pass(w, r, q)
	if !ok {
		e.record(r, q, "challenged", "browser_challenge", "info", status, "no valid browser check")
	}
	return ok
}

// gate runs the layers that decide from the request line, headers and client address
// (rate limits may look into a form as well). nil means the request may continue. The
// lists come first: they are cheap, and a banned visitor must not use up any limit.
func (e *engine) gate(r *http.Request, q *reqInfo) *refusal {
	s := q.site
	trusted := s.policy.trusts(q.ip)
	if no := e.addressRefusal(q, trusted); no != nil {
		return no
	}
	if no := s.policy.check(r, q.ip); no != nil {
		return no
	}
	if no := s.routeRefusal(r, q.ip); no != nil {
		return no
	}
	if !trusted {
		no, observed := s.checkLimits(r, q.ip)
		if no != nil {
			return no
		}
		q.observe(observed)
	}
	if no := s.apiSec.check(r); no != nil {
		return no
	}
	if blocked, _, reason := s.pathRules.check(r, q.ip); blocked {
		return refuse("path_rule", reason)
	}
	// Last, because it may have to read the body.
	no, observed := s.apiSec.compare(r, q.grpc)
	q.observe(observed)
	return no
}

// addressRefusal asks the lists and bans that count for every site.
func (e *engine) addressRefusal(q *reqInfo, trusted bool) *refusal {
	if no := e.lists.check(q.site, q.ip, q.page.threatSwitches(), trusted); no != nil {
		return no
	}
	if trusted {
		return nil
	}
	return e.bans.check(q.page, q.ip)
}

// observe notes what a rule that only watches found; the first one counts. A custom rule with
// the action log must not hide what the trial of another protection found, so it comes second.
func (q *reqInfo) observe(no *refusal) {
	switch {
	case no == nil:
	case q.observed == nil:
		q.observed = no
	case q.observed.threat == customRuleThreat:
		both := *no
		both.reason += "; " + q.observed.reason
		q.observed = &both
	}
}

func (e *engine) serveUninspected(w http.ResponseWriter, r *http.Request, q *reqInfo) {
	if busy := q.takePlace(); busy != nil {
		e.refuse(w, r, q, &refusal{busy: busy})
		return
	}
	var ut upstreamTimer
	rec := &detectRecorder{ResponseWriter: w, status: http.StatusOK}
	aborted := serveThrough(clientProtectedUpstream(q.site, &ut), rec, r)
	ev := q.event(r, "allowed", "bypass", "info", rec.status, "inspection skipped by a bypass rule")
	q.addTooLarge(&ev)
	q.leak.addTo(&ev, q.site.dlp)
	q.addObserved(&ev)
	e.finish(r, q, ev, ut.ms())
	if aborted {
		panic(http.ErrAbortHandler)
	}
}

func (e *engine) serveInspected(w http.ResponseWriter, r *http.Request, q *reqInfo) {
	var ut upstreamTimer
	q.socket = e.watchSocket(r, q)
	res := q.site.inspect(clientProtectedUpstream(q.site, &ut), w, r, q.id)
	sev := res.Severity
	if sev == "" {
		sev = "info"
	}
	ev := q.event(r, res.Action, res.Threat, sev, res.Status, res.Detail)
	ev.RuleID, ev.MatchedVars = res.RuleID, res.MatchedVars
	// A wrong file or a message that is too large is more often a mistake than an attack, so it
	// does not lead to a ban.
	if res.Action == "blocked" && !strings.HasPrefix(res.RuleID, uploadRulePrefix) && res.Threat != socketThreat && !q.site.policy.trusts(q.ip) {
		e.bans.attack(q.page, q.ip, res.Threat)
	}
	q.addTooLarge(&ev)
	q.leak.addTo(&ev, q.site.dlp)
	q.addObserved(&ev)
	e.finish(r, q, ev, ut.ms())
	if res.Aborted {
		panic(http.ErrAbortHandler) // recorded first; now break the connection as the proxy wanted
	}
}

// serveThrough calls h and reports whether the answer broke off, because the visitor left
// or the origin failed in the middle of it. The proxy signals that with a panic.
func serveThrough(h http.Handler, w http.ResponseWriter, r *http.Request) (aborted bool) {
	defer func() {
		if p := recover(); p != nil {
			if p != http.ErrAbortHandler {
				panic(p)
			}
			aborted = true
		}
	}()
	if q := reqFrom(r.Context()); q != nil {
		q.headers.close() // from here on he waits for the origin
	}
	h.ServeHTTP(w, r)
	return false
}

// block answers with the branded page and records why.
func (e *engine) block(w http.ResponseWriter, r *http.Request, q *reqInfo, status int, threat, reason string) {
	e.refuse(w, r, q, &refusal{status: status, threat: threat, reason: reason})
}

func (e *engine) refuse(w http.ResponseWriter, r *http.Request, q *reqInfo, no *refusal) {
	if no.busy != nil {
		writeBusy(w, r, no.busy)
		e.record(r, q, "allowed", overloadThreat, "warning", http.StatusServiceUnavailable, no.busy.Error())
		return
	}
	if no.retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(no.retryAfter))
	}
	if no.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`) // it never says why (jwt.go)
	}
	if no.threat == "ai_crawler" {
		writeCrawlerRefusal(w, r)
	} else {
		writeBlock(w, r, no.status)
	}
	ev := q.event(r, "blocked", no.threat, "warning", no.status, no.reason)
	ev.RuleID = no.ruleID
	e.finish(r, q, ev, 0)
}

// lateRefusal is decided while the body is on its way to the origin (graphqlupload.go).
type lateRefusal struct {
	*refusal
	block bool // the upload was broken off
}

// addObserved turns the event of a request that passed into "detected" when a rule that
// only watches would have refused it. An attack stays the headline.
func (q *reqInfo) addObserved(ev *wafEvent) {
	no := q.observed
	if late := q.late.Load(); late != nil {
		if no = late.refusal; late.block {
			ev.Action, ev.Threat, ev.Severity, ev.RuleID, ev.MatchedVars, ev.Detail = "blocked", no.threat, "warning", no.ruleID, "", no.reason
			return
		}
	}
	if no != nil && ev.unnamed() {
		ev.Action, ev.Threat, ev.Severity, ev.RuleID, ev.Detail = "detected", no.threat, "warning", no.ruleID, no.reason
	} else if no != nil && no.threat == customRuleThreat {
		ev.Detail = strings.TrimPrefix(ev.Detail+"; "+no.reason, "; ") // the owner asked for a note of each such request
	}
}

const tooLargeReason = "the request body is larger than the limit of the site"

// addTooLarge: only while the upload ran it turned out that it is too large.
func (q *reqInfo) addTooLarge(ev *wafEvent) {
	if q.tooLarge.Load() && (ev.StatusCode == http.StatusRequestEntityTooLarge || q.grpc) {
		ev.Action, ev.Threat, ev.Severity, ev.RuleID, ev.MatchedVars, ev.Detail = "blocked", "body_limit", "warning", "", "", tooLargeReason
	}
}

// record writes the event and timing of a request that never reached the origin.
func (e *engine) record(r *http.Request, q *reqInfo, action, threat, severity string, status int, detail string) {
	e.finish(r, q, q.event(r, action, threat, severity, status, detail), 0)
}

func (q *reqInfo) event(r *http.Request, action, threat, severity string, status int, detail string) wafEvent {
	origin := q.site.origin
	if q.routeOrigin != nil {
		origin = *q.routeOrigin
	}
	return wafEvent{
		RequestID: q.id, Host: q.site.domain, Method: r.Method, Path: r.URL.Path,
		ClientIP: q.ipStr, UserAgent: r.Header.Get("User-Agent"), Action: action, Threat: threat,
		Severity: severity, StatusCode: uint16(status), Origin: origin, Detail: detail,
	}
}

// clientProtectedUpstream is the way to the origin and back: what changes an answer sits
// around the proxy.
func clientProtectedUpstream(sh *siteHandler, ut *upstreamTimer) http.Handler {
	next := timedProxy(sh.proxy, ut)
	if sh.cache != nil {
		next = sh.cache.asks(next)
	}
	if sh.dynamicProtection {
		next = cdpInjector(next)
	}
	if sh.dlp != nil {
		next = inspectAnswers(next, sh.dlp)
	}
	if sh.compress != nil {
		next = sh.compress.answers(next) // last, so that the others see plain text
	}
	return next
}

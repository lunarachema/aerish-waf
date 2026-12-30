package main

// cache: answers that an origin declares to be for everybody are kept in memory, so that it
// does not have to give them again, and can fail for a while without anybody noticing.
//
// The cache sits between the proxy and the origins. Everything around it runs for every
// request, kept answer or not: limits, sign-in, inspection, and what looks at answers or
// changes them (dlp.go, client_protection.go). What is kept is the answer as the origin gave it.
//
// The worst that a cache can do is to show one visitor what was meant for another. So
// nothing is kept unless the owner has listed the path, the origin says so in Cache-Control,
// and nothing about the question or the answer speaks against it. The rules are in
// cache_rules.go, the memory is in cache_memory.go.
//
// When several visitors ask for the same at the same time, one question goes to the origin
// (flight) and the others wait until it is answered. They never wait long: when the answer is
// not for everybody, breaks off or takes more than a second, each of them asks for himself.

import (
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"reflect"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type cacheCfg struct {
	Enabled bool     `json:"enabled"`
	Paths   []string `json:"paths"`  // beginnings of addresses, in whole folders
	MaxMB   *int     `json:"max_mb"` // missing = 64
	// StaleIfError: for so many seconds after its time an answer stands in for an origin that
	// fails. Missing = one day, 0 = never.
	StaleIfError *int `json:"stale_if_error"`
}

const (
	defaultCacheMB    = 64
	mostCacheMB       = 1 << 16
	defaultStaleError = 86400
	mostStaleError    = 366 * 86400
)

// siteCache is what one site keeps. Handlers that follow each other share it as long as
// nothing changed that the answers depend on.
type siteCache struct {
	store *answerCache
	paths []pathMatcher
	limit int64
	stale time.Duration
	pack  *compression // a packed copy is kept too; nil = off

	// Guarded by store.mu:
	users      int // handlers
	closed     bool
	generation int64 // a purge begins a new one
	changes    int64 // how often a visitor changed something
	used       int64
	recent     list.List                // of *keptAnswer, the latest first
	answers    map[string][]*keptAnswer // by place
	flights    map[string]*flight       // by key
}

// compileCache returns nil when nothing is kept.
func compileCache(s site, store *answerCache, report reportFunc) *siteCache {
	cfg := s.Cache
	if !cfg.Enabled {
		return nil
	}
	c := &siteCache{store: store, limit: defaultCacheMB, stale: defaultStaleError * time.Second, pack: compileCompression(s.Compression), users: 1}
	if n := cfg.MaxMB; n != nil {
		if *n >= 1 && *n <= mostCacheMB {
			c.limit = int64(*n)
		} else {
			report("cache.max_mb", fmt.Sprintf("%d is not between 1 and %d. %d is used.", *n, mostCacheMB, defaultCacheMB))
		}
	}
	c.limit <<= 20
	if n := cfg.StaleIfError; n != nil {
		if *n >= 0 && *n <= mostStaleError {
			c.stale = time.Duration(*n) * time.Second
		} else {
			report("cache.stale_if_error", fmt.Sprintf("%d is not between 0 and %d seconds. %d is used.", *n, mostStaleError, defaultStaleError))
		}
	}
	tokens := compileJWT(s.ApiSecurity.JWT, ignoreReport)
	for i, path := range cfg.Paths {
		field := "cache.paths[" + itoa(i) + "]"
		if strings.ContainsAny(path, "*?#") || strings.Contains(path, "://") {
			report(field, "This is the beginning of a path, without the name of the site and without * ? and #. It is left out.")
			continue
		}
		m, problem := newPathMatcher("prefix", path, false)
		if problem != "" {
			report(field, problem+" It is left out.")
			continue
		}
		c.paths = append(c.paths, m)
		if tokens != nil && !tokens.exemptsAny(&m) {
			report(field, "Nothing is kept here, because these pages need a token (api_security.jwt). Its exempt_paths need none.")
		}
	}
	switch {
	case len(c.paths) == 0:
		report("cache.paths", "No path is listed, so nothing is kept.")
		return nil
	case s.Mtls.Enabled:
		report("cache.enabled", "Nothing is kept while the site asks for client certificates.")
		return nil
	case store.limit <= 0:
		report("cache.enabled", "Nothing is kept: RESPONSE_CACHE_MB of the engine is 0.")
		return nil
	case cfg.MaxMB != nil && c.limit > store.limit:
		report("cache.max_mb", fmt.Sprintf("The engine keeps at most %d MB for all sites together (RESPONSE_CACHE_MB).", store.limit>>20))
	}
	c.empty()
	return c
}

func (c *siteCache) empty() {
	c.answers, c.flights = map[string][]*keptAnswer{}, map[string]*flight{}
}

// attach puts c in front of the origins of a site. Every group of origins has a name of its
// own, so that the answers of two routes, or of the two sides of a split, are never mixed. A
// route with a sign-in keeps nothing: its pages are for whoever is signed in. It only makes
// others outdated.
func (c *siteCache) attach(site http.Handler) {
	if c == nil {
		return
	}
	add := func(p *siteProxy, name string, closed bool) {
		if proxy, ok := p.Handler.(*httputil.ReverseProxy); ok {
			proxy.Transport = &cachedOrigins{origins: p.pool, cache: c, name: name, closed: closed}
		}
	}
	switch p := site.(type) {
	case *siteProxy:
		add(p, "site", false)
	case *routedProxy:
		for i := range p.routes {
			if p.routes[i].grpc || p.routes[i].split == nil {
				continue
			}
			for n, b := range p.routes[i].split.backends {
				if b.proxy != nil {
					add(b.proxy, "route "+itoa(i)+" "+itoa(n), p.routes[i].auth != nil)
				}
			}
		}
		if p.fallback != nil {
			add(p.fallback, "site", false)
		}
	}
}

// answersDependOn is the part of the settings that decides what an origin answers and
// whether it is kept.
func answersDependOn(s site) site {
	return site{Domain: s.Domain, Aliases: s.Aliases, WildcardDeep: s.WildcardDeep, Origins: s.Origins, Routes: s.Routes,
		OriginOptions: s.OriginOptions, Sticky: s.Sticky, Mtls: s.Mtls, Compression: s.Compression, Cache: s.Cache}
}

// keepAnswers takes over what the handler before this one has kept, when it is still right.
func (sh *siteHandler) keepAnswers(old *siteHandler) {
	if sh.cache == nil || old == nil || old.cache == nil || !reflect.DeepEqual(answersDependOn(sh.cfg), answersDependOn(old.cfg)) {
		return
	}
	if c := old.cache.share(); c != nil {
		sh.cache = c
		c.attach(sh.proxy)
	}
}

// ---- One request ---------------------------------------------------------------------

// cacheAsk is what a request may do with the cache.
type cacheAsk int

const (
	cacheUnlisted cacheAsk = iota
	cachePast              // the path is listed, but the origin has to answer
	cacheChange            // the same, and what is kept may be outdated afterwards
	cacheLook
)

// asks notes what the request may do, while it still is as the visitor sent it.
func (c *siteCache) asks(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q := reqFrom(r.Context()); q != nil {
			if q.cache = c.judge(r); q.cache == cacheLook && q.site != nil && q.site.apiSec.needsToken(r) {
				q.cache = cachePast // his token may be in a cookie; as on a route with a sign-in
			}
			if q.cache != cacheUnlisted {
				q.cachePath, q.cacheAddress = r.URL.Path, visitorHost(r.Host)+"\n"+r.URL.RequestURI()
			}
		}
		next.ServeHTTP(w, r)
	})
}

// needsToken reports whether this page is for people with a token (jwt.go), also when their
// tokens are only watched.
func (a *apiRules) needsToken(r *http.Request) bool {
	return a != nil && a.jwt != nil && !a.jwt.isExempt(r)
}

// exemptsAny reports whether some page below path needs no token.
func (j *jwtRules) exemptsAny(path *pathMatcher) bool {
	for i := range j.exempt {
		if j.exempt[i].matches(path.literal) || path.matches(j.exempt[i].literal) {
			return true
		}
	}
	return false
}

// cachedOrigins answers from the cache or from the origins.
type cachedOrigins struct {
	origins *originPool
	cache   *siteCache
	name    string
	closed  bool // behind a sign-in
}

func (k *cachedOrigins) RoundTrip(req *http.Request) (*http.Response, error) {
	q := reqFrom(req.Context())
	if q == nil || q.cache == cacheUnlisted {
		return k.origins.RoundTrip(req)
	}
	if q.cache == cacheLook && !k.closed {
		if w, ok := k.wants(req, q); ok {
			return k.serve(&cacheTurn{cachedOrigins: k, req: req, q: q, want: w})
		}
	}
	k.cache.store.count(cacheBypass)
	res, err := k.origins.RoundTrip(req)
	if q.cache == cacheChange && err == nil && res.StatusCode < 400 {
		k.cache.forget(q.cacheAddress)
	}
	return res, err
}

// cacheTurn is one request that may be answered from the cache.
type cacheTurn struct {
	*cachedOrigins
	req  *http.Request
	q    *reqInfo
	want cacheQuestion
	kept *keptAnswer // what is there; marked as in use until the visitor has it
}

func (k *cachedOrigins) serve(t *cacheTurn) (*http.Response, error) {
	c, s := k.cache, k.cache.store
	now := time.Now()
	s.mu.Lock()
	t.kept = c.find(t.want, now)
	f := c.flights[t.want.key]
	if a := t.kept; a != nil {
		a.users++
		// While an origin fails, one visitor at a time finds out whether it still does.
		if a.fresh(now) || now.Sub(a.failed) < s.pause || f != nil && !a.failed.IsZero() {
			s.mu.Unlock()
			return t.fromMemory(t.kept, now), nil
		}
	}
	if f != nil {
		f.people++
		f.keep = true
		s.mu.Unlock()
		return t.follow(f)
	}
	alone := s.alone.has(t.want.hash, now)
	// An address with a query is kept when it is asked for again: "?x=1", "?x=2" and so on
	// would push out everything else.
	keep := !t.want.query || s.asked.has(t.want.hash, now)
	if t.want.query {
		s.asked.add(t.want.hash, now)
	}
	if c.closed || (alone || !keep) && conditional(t.req.Header) {
		s.mu.Unlock()
		return t.himself()
	}
	f = newFlight(t, keep)
	if f.alone = alone; !alone {
		c.flights[t.want.key] = f
	}
	s.mu.Unlock()
	return t.lead(f)
}

// lead asks the origin, for himself and for those who come while it answers.
func (t *cacheTurn) lead(f *flight) (*http.Response, error) {
	seat := takeSeat(t.req.Context(), f)
	go f.fly(t.cachedOrigins)
	select {
	case <-f.head:
	case <-t.req.Context().Done():
		seat.leave()
		t.cache.store.release(t.kept)
		return nil, new(originAttempt).clientFault(t.req, t.req.Context().Err())
	}
	t.q.sticky.now = f.asker.sticky.now
	if originHasFailed(f.res, f.err) && t.cache.store.standsIn(t.kept) {
		if f.res != nil {
			_ = f.res.Body.Close()
		}
		seat.leave()
		return t.fromMemory(t.kept, time.Now()), nil
	}
	t.cache.store.release(t.kept)
	t.cache.store.count(cacheMiss)
	if f.err != nil {
		seat.leave()
		return nil, f.err
	}
	h := f.res.Header
	if f.shared {
		h = h.Clone()
	}
	h.Set(cacheHeader, "miss")
	same := f.res.StatusCode == http.StatusOK && notModified(t.req.Header, h)
	switch {
	case same && f.shared:
		seat.leaveItRunning()
	case same:
		_ = f.res.Body.Close()
		seat.leave()
	case f.shared:
		return wholeAnswer(t.req, h, f.length, &alongReader{seat: seat, ctx: t.req.Context()}), nil
	default:
		res := *f.res // the flight still looks at its own
		res.Request, res.Body = t.req, &seatedBody{ReadCloser: f.res.Body, seat: seat}
		return &res, nil
	}
	return unchanged(t.req, h), nil
}

// follow waits for the answer that another visitor asked for. It has to be complete: when it
// breaks off, only that one shall notice.
func (t *cacheTurn) follow(f *flight) (*http.Response, error) {
	seat := takeSeat(t.req.Context(), f)
	enough := time.NewTimer(t.cache.store.wait)
	defer enough.Stop()
	failed := false
	select {
	case <-f.end:
		failed = originHasFailed(f.res, f.err)
	case <-enough.C:
	case <-t.req.Context().Done():
	}
	a := t.cache.store.landed(f)
	seat.leave()
	switch {
	case a != nil:
		t.cache.store.release(t.kept)
		return t.fromMemory(a, time.Now()), nil
	case failed && t.cache.store.standsIn(t.kept):
		return t.fromMemory(t.kept, time.Now()), nil
	}
	return t.himself()
}

// himself: the request goes to the origin as if there were no cache.
func (t *cacheTurn) himself() (*http.Response, error) {
	s := t.cache.store
	res, err := t.origins.RoundTrip(t.req)
	if originHasFailed(res, err) && s.standsIn(t.kept) {
		if res != nil {
			_ = res.Body.Close()
		}
		return t.fromMemory(t.kept, time.Now()), nil
	}
	s.release(t.kept)
	s.count(cacheMiss)
	if err == nil {
		res.Header.Set(cacheHeader, "miss")
	}
	return res, err
}

// originHasFailed: this is when an answer that is too old may stand in.
func originHasFailed(res *http.Response, err error) bool {
	if err != nil {
		var visitor *clientFault
		return !errors.As(err, &visitor)
	}
	return brokenStatus(res.StatusCode)
}

const cacheHeader = "X-Aerish-Cache"

// fromMemory answers with a, which is marked as in use.
func (t *cacheTurn) fromMemory(a *keptAnswer, now time.Time) *http.Response {
	s := t.cache.store
	t.q.kept = true
	h := a.header.Clone()
	h.Set("Age", strconv.FormatInt(int64(a.age(now)/time.Second), 10))
	if a.fresh(now) {
		s.count(cacheHit)
		h.Set(cacheHeader, "hit")
	} else {
		s.count(cacheStale)
		h.Set(cacheHeader, "stale")
	}
	if notModified(t.req.Header, h) {
		s.release(a)
		return unchanged(t.req, h)
	}
	body := a.body
	if t.cache.pack != nil && strings.Contains(t.want.encodings, "gzip") {
		if packed := t.cache.packed(a); packed != nil {
			body = packed
			packHeaders(h)
			packedBytes.count(int64(len(a.body)), int64(len(packed)))
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	return wholeAnswer(t.req, h, int64(len(body)), &keptBody{Reader: bytes.NewReader(body), over: sync.OnceFunc(func() { s.release(a) })})
}

func wholeAnswer(req *http.Request, h http.Header, length int64, body io.ReadCloser) *http.Response {
	return &http.Response{
		Status: "200 OK", StatusCode: http.StatusOK, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: h, ContentLength: length, Body: body, Request: req,
	}
}

// unchanged tells the visitor that what he has is still right.
func unchanged(req *http.Request, h http.Header) *http.Response {
	for _, name := range []string{"Content-Length", "Content-Type", "Content-Encoding"} {
		h.Del(name)
	}
	res := wholeAnswer(req, h, 0, http.NoBody)
	res.Status, res.StatusCode = "304 Not Modified", http.StatusNotModified
	return res
}

type keptBody struct {
	*bytes.Reader
	over func()
}

func (b *keptBody) Close() error { b.over(); return nil }

// ---- One question for several visitors ----------------------------------------------------

// flight is one question to the origins. It does not end when the visitor leaves who asked
// first, because others may wait for the answer; it ends when all of them have left.
type flight struct {
	cache      *siteCache
	want       cacheQuestion
	question   *http.Request
	asker      *reqInfo // what the origins have to know about the first visitor
	cancel     context.CancelFunc
	generation int64
	changes    int64
	alone      bool        // nobody else finds it, forget neither
	old        *keptAnswer // what is there already, and too old

	head   chan struct{} // closed when these are known:
	sent   time.Time
	res    *http.Response
	err    error
	shared bool  // it is for everybody, so it is collected; otherwise the first visitor has it alone
	length int64 // -1 = unknown
	fresh  freshness

	end chan struct{} // closed when nothing is collected any more

	limit atomic.Pointer[time.Timer] // see leaveItRunning

	mu    sync.Mutex
	body  []byte
	more  chan struct{} // closed when there is more, or the state changed
	state flightState
	bad   error

	// Guarded by store.mu:
	people   int
	keep     bool  // no query, or more than one asked
	outdated bool  // somebody changed what it asks for
	held     int64 // memory
	over     bool
	kept     *keptAnswer // what became of it
}

type flightState int

const (
	flightReads    flightState = iota
	flightComplete             // everything is in body
	flightBroken
	flightHanded // too large: the first visitor reads the rest from the origin himself
)

// flightTime ends the collecting of an answer when nobody waits for it.
const flightTime = 30 * time.Second

func newFlight(t *cacheTurn, keep bool) *flight {
	// The first visitor may be gone while this goes on, so it does not touch his reqInfo.
	asker := &reqInfo{id: t.q.id, start: t.q.start, host: t.q.host, site: t.q.site, ip: t.q.ip, ipStr: t.q.ipStr,
		secure: t.q.secure, page: t.q.page, http2: t.q.http2, sticky: t.q.sticky, capacity: t.q.capacity}
	ctx, cancel := context.WithCancel(contextWithReq(context.WithoutCancel(t.req.Context()), asker))
	question := t.req.WithContext(ctx)
	question.Header = t.req.Header.Clone()
	question.Header.Del("If-None-Match") // the origin would answer that there is nothing new
	question.Header.Del("If-Modified-Since")
	question.Header.Set("Accept-Encoding", t.want.encodings)
	return &flight{cache: t.cache, want: t.want, question: question, asker: asker, cancel: cancel, generation: t.cache.generation, changes: t.cache.changes,
		old: t.kept, length: -1, people: 1, keep: keep,
		head: make(chan struct{}), end: make(chan struct{}), more: make(chan struct{})}
}

// fly asks the origin and collects its answer.
func (f *flight) fly(k *cachedOrigins) {
	known := false
	defer func() {
		if p := recover(); p != nil { // nobody else catches it here
			log.Printf("[aerish-coraza] bug in the cache: %v\n%s", p, debug.Stack())
			if !known {
				f.res, f.err, f.shared = nil, errBugInCache, false
				close(f.head)
			}
			f.settle(flightBroken, errBugInCache, false)
		}
	}()
	f.sent = time.Now()
	f.res, f.err = k.origins.RoundTrip(f.question)
	alone := false
	if f.err == nil {
		f.fresh, f.shared = f.want.keeps(f.res, f.cache.stale, time.Since(f.sent))
		f.shared = f.shared && (f.want.bound == "" || k.origins.boundName(f.asker) == f.want.bound)
		alone = !f.shared && !brokenStatus(f.res.StatusCode)
	}
	if f.shared {
		f.length = f.res.ContentLength
		f.shared = f.cache.store.hold(f, max(f.length, 0)) // without room it is not kept this time
		if f.shared && f.length > 0 {
			f.body = make([]byte, 0, f.length)
		}
	}
	known = true
	close(f.head)
	if f.shared {
		f.collect()
	} else {
		f.settle(flightHanded, nil, alone)
	}
}

var errBugInCache = errors.New("the answer could not be read")

// collect reads the body of an answer that may be kept.
func (f *flight) collect() {
	part := copyBuffers.Get()
	defer copyBuffers.Put(part)
	for {
		n, err := f.res.Body.Read(part)
		if n > 0 {
			f.mu.Lock()
			f.body = append(f.body, part[:n]...)
			f.wake()
			f.mu.Unlock()
		}
		switch {
		case len(f.body) > maxKept:
			f.settle(flightHanded, nil, true)
			return
		case err == io.EOF && (f.length < 0 || int64(len(f.body)) == f.length):
			_ = f.res.Body.Close()
			f.settle(flightComplete, nil, false)
			return
		case err != nil:
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			_ = f.res.Body.Close()
			f.settle(flightBroken, err, false)
			return
		case f.length < 0 && !f.cache.store.hold(f, int64(3*len(f.body))): // while it grows the old part is there too
			f.settle(flightHanded, nil, false)
			return
		}
	}
}

// settle ends the collecting. alone: for a while the next visitors do not wait for each other.
func (f *flight) settle(state flightState, bad error, alone bool) {
	if state == flightComplete && cap(f.body) > len(f.body)+len(f.body)/8 {
		f.mu.Lock()
		f.body = bytes.Clone(f.body)
		f.mu.Unlock()
	}
	nobody := f.cache.store.finish(f, state, alone)
	f.mu.Lock()
	f.state, f.bad = state, bad
	f.wake()
	f.mu.Unlock()
	close(f.end)
	if timer := f.limit.Load(); timer != nil {
		timer.Stop()
	}
	if nobody && f.res != nil { // the first visitor would have closed it
		f.cancel()
		_ = f.res.Body.Close()
	}
}

// wake needs f.mu.
func (f *flight) wake() {
	close(f.more)
	f.more = make(chan struct{})
}

// seat is one visitor who waits for a flight. He is counted already.
type seat struct {
	flight *flight
	once   sync.Once
	stop   func() bool
}

func takeSeat(ctx context.Context, f *flight) *seat {
	s := &seat{flight: f}
	s.stop = context.AfterFunc(ctx, func() { s.up(true) })
	return s
}

func (s *seat) leave() { s.stop(); s.up(true) }

// leaveItRunning: he needs no body, but the next ones will.
func (s *seat) leaveItRunning() {
	s.stop()
	timer := time.AfterFunc(flightTime, s.flight.cancel)
	s.flight.limit.Store(timer)
	select {
	case <-s.flight.end:
		timer.Stop() // it would keep everything about the visitor
	default:
	}
	s.up(false)
}

func (s *seat) up(last bool) {
	s.once.Do(func() {
		if s.flight.cache.store.left(s.flight, last) && last {
			s.flight.cancel()
		}
	})
}

// alongReader gives the first visitor what the flight collects, as it comes.
type alongReader struct {
	*seat
	ctx context.Context
	at  int
}

func (r *alongReader) Read(b []byte) (int, error) {
	f := r.flight
	for {
		f.mu.Lock()
		n, state, bad, more := copy(b, f.body[r.at:]), f.state, f.bad, f.more
		f.mu.Unlock()
		if r.at += n; n > 0 || len(b) == 0 {
			return n, nil
		}
		switch state {
		case flightComplete:
			return 0, io.EOF
		case flightBroken:
			return 0, bad
		case flightHanded:
			f.forgetPart()
			r.at = 0
			return f.res.Body.Read(b)
		}
		select {
		case <-more:
		case <-r.ctx.Done():
			return 0, r.ctx.Err()
		}
	}
}

// forgetPart gives the memory of an answer back that turned out too large, as soon as the
// first visitor has what was collected. The rest of a download may take him hours.
func (f *flight) forgetPart() {
	f.mu.Lock()
	had := f.body != nil
	f.body = nil
	f.mu.Unlock()
	if had {
		s := f.cache.store
		s.mu.Lock()
		s.letGo(f)
		s.mu.Unlock()
	}
}

func (r *alongReader) Close() error {
	f := r.flight
	f.mu.Lock()
	handed := f.state == flightHanded
	f.mu.Unlock()
	if handed {
		_ = f.res.Body.Close()
	}
	r.leave()
	return nil
}

// seatedBody is an answer that only the first visitor gets.
type seatedBody struct {
	io.ReadCloser
	seat *seat
}

func (b *seatedBody) Close() error {
	err := b.ReadCloser.Close()
	b.seat.leave()
	return err
}

// ---- Emptying it ------------------------------------------------------------------------

// purge empties the cache of a site, given by its domain or by the id the Console uses, or
// of all sites. found is false when there is no such site.
func (e *engine) purge(name string) (purged int, found bool) {
	for _, sh := range e.current.Load().handlers {
		if name == "" || sh.domain == hostOnly(name) || consoleID(sh.raw) == name {
			found = true
			purged += sh.cache.purge()
		}
	}
	return purged, found || name == ""
}

// servePurge: {"site": "a.test"} or {} for all sites.
func (e *engine) servePurge(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Site *string `json:"site"`
	}
	body := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	body.DisallowUnknownFields() // whoever asks for a single path must not empty everything
	if err := body.Decode(&in); err != nil || in.Site != nil && strings.TrimSpace(*in.Site) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": `expected {"site": "a.test"}, or {} for all sites`})
		return
	}
	name := ""
	if in.Site != nil {
		name = strings.TrimSpace(*in.Site)
	}
	purged, found := e.purge(name)
	if !found {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "there is no such site"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"purged": purged})
}

// consoleID is the Console's name for a site.
func consoleID(raw json.RawMessage) string {
	var s struct {
		ID any `json:"id"`
	}
	if json.Unmarshal(raw, &s) != nil || s.ID == nil {
		return ""
	}
	return fmt.Sprint(s.ID)
}

package main

// The memory of cache.go: one store for all sites, with a limit for all and one for each
// site. When it is full, what nobody asked for the longest time goes first.
//
// An answer that a visitor is reading keeps its memory until he has it, so it counts until
// then, also when it was thrown out meanwhile.

import (
	"bytes"
	"container/list"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

type cacheResult int

const (
	cacheHit cacheResult = iota
	cacheMiss
	cacheStale
	cacheBypass
	cacheResults
)

var cacheResultNames = [cacheResults]string{"hit", "miss", "stale", "bypass"}

type answerCache struct {
	limit int64
	wait  time.Duration // for an answer that another visitor asked for
	pause time.Duration // between two questions to an origin that fails

	results   [cacheResults]atomic.Int64
	evictions atomic.Int64

	mu      sync.Mutex
	used    int64        // by answers
	filling int64        // by flights
	recent  list.List    // of *keptAnswer, the latest first
	asked   recentHashes // lately, to see who comes back
	alone   recentHashes // what cannot be kept, so nobody waits for it
}

func newAnswerCache(limit int64) *answerCache {
	return &answerCache{limit: limit, wait: time.Second, pause: 5 * time.Second}
}

// responseCacheBytes is RESPONSE_CACHE_MB, for the caches of all sites together.
var responseCacheBytes = sync.OnceValue(func() int64 {
	return int64(envLimit("RESPONSE_CACHE_MB", defaultResponseCacheMB(memoryLimit()))) << 20
})

func defaultResponseCacheMB(limit int64) int {
	if limit <= 0 {
		return 128
	}
	return int(min(limit/8>>20, 512))
}

func (s *answerCache) count(r cacheResult) { s.results[r].Add(1) }

// keptAnswer is one answer. Everything above the line stays as it is.
type keptAnswer struct {
	site   *siteCache
	want   cacheQuestion
	header http.Header
	body   []byte
	sent   time.Time // when the question was sent
	bounds freshness
	// ----
	failed  time.Time // the origin failed when it should have given a new one
	packed  []byte
	packing atomic.Bool // somebody has packed it, or it does not get smaller
	users   int         // visitors who read it
	size    int64
	gone    bool
	inStore *list.Element
	inSite  *list.Element
}

func (a *keptAnswer) age(now time.Time) time.Duration { return a.bounds.age + max(now.Sub(a.sent), 0) }
func (a *keptAnswer) fresh(now time.Time) bool        { return a.age(now) < a.bounds.life }

// ---- Finding and keeping -----------------------------------------------------------------

// find returns an answer that is fresh or may stand in for a new one. Needs mu.
func (c *siteCache) find(w cacheQuestion, now time.Time) *keptAnswer {
	others := c.answers[w.place]
	for i, a := range others {
		if a.want.key != w.key {
			continue
		}
		if a.age(now) >= a.bounds.life+a.bounds.stale {
			c.drop(a)
			return nil
		}
		c.store.recent.MoveToFront(a.inStore)
		c.recent.MoveToFront(a.inSite)
		copy(others[i:], others[i+1:]) // the first one goes when there are too many
		others[len(others)-1] = a
		return a
	}
	return nil
}

// maxVariants: one address can have a different answer for every language, but not for every
// list of languages that somebody makes up.
const maxVariants = 32

// answerOverhead is about what an answer takes besides its text.
const answerOverhead = 1 << 10

// put keeps an answer in place of the one before. Needs mu.
func (c *siteCache) put(a *keptAnswer) bool {
	others := c.answers[a.want.place]
	for _, old := range others {
		if old.want.key == a.want.key {
			c.drop(old)
			break
		}
	}
	if others = c.answers[a.want.place]; len(others) >= maxVariants {
		c.drop(others[0])
	}
	if !c.makeRoom(a.size) {
		return false
	}
	c.answers[a.want.place] = append(c.answers[a.want.place], a)
	a.inStore, a.inSite = c.store.recent.PushFront(a), c.recent.PushFront(a)
	c.used += a.size
	c.store.used += a.size
	return true
}

// makeRoom throws answers out until n more bytes fit into the site and into the store. Needs mu.
func (c *siteCache) makeRoom(n int64) bool {
	return n <= c.limit && c.evict(&c.recent, func() bool { return c.used+n <= c.limit }) &&
		c.evict(&c.store.recent, func() bool { return c.store.used+c.store.filling+n <= c.store.limit })
}

// evict starts with what was not asked for the longest. Answers that are being read give no
// memory back, so they stay; when there are many of them, nothing new is kept for now.
func (c *siteCache) evict(recent *list.List, enough func() bool) bool {
	reading := 0
	for e := recent.Back(); !enough(); {
		if e == nil || reading == 100 {
			return false
		}
		a := e.Value.(*keptAnswer)
		e = e.Prev()
		if a.users > 0 {
			reading++
			continue
		}
		a.site.drop(a)
		c.store.evictions.Add(1)
	}
	return true
}

// drop takes an answer out. Needs mu.
func (c *siteCache) drop(a *keptAnswer) {
	if a.gone {
		return
	}
	a.gone = true
	c.store.recent.Remove(a.inStore)
	c.recent.Remove(a.inSite)
	rest := c.answers[a.want.place]
	for i, x := range rest {
		if x == a {
			rest = append(rest[:i:i], rest[i+1:]...)
			break
		}
	}
	if len(rest) == 0 {
		delete(c.answers, a.want.place)
	} else {
		c.answers[a.want.place] = rest
	}
	if a.users == 0 {
		c.giveBack(a)
	}
}

func (c *siteCache) giveBack(a *keptAnswer) {
	c.used -= a.size
	c.store.used -= a.size
}

// release ends one use of an answer; nil is none.
func (s *answerCache) release(a *keptAnswer) {
	if a == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a.release()
}

func (a *keptAnswer) release() {
	if a.users--; a.users == 0 && a.gone {
		a.site.giveBack(a)
	}
}

// standsIn notes that the origin failed and reports whether a may be shown in its place. It
// may not when it was thrown out while the origin was asked.
func (s *answerCache) standsIn(a *keptAnswer) bool {
	if a == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a.failed = time.Now()
	return !a.gone
}

// ---- Flights ------------------------------------------------------------------------------

// hold reserves n bytes in all for a flight. All flights together get a quarter of the store.
func (s *answerCache) hold(f *flight, n int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	more := n - f.held
	if more <= 0 {
		return true
	}
	if s.filling+more > max(s.limit/4, maxKept) || !f.cache.evict(&s.recent, func() bool { return s.used+s.filling+more <= s.limit }) {
		return false
	}
	f.held = n
	s.filling += more
	return true
}

// finish keeps what a flight has brought, when it is complete and nothing has changed since
// it was asked for. nobody is true when no visitor is left who needs it.
func (s *answerCache) finish(f *flight, state flightState, alone bool) (nobody bool) {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.over {
		return f.people == 0
	}
	f.over = true
	c := f.cache
	if c.flights[f.want.key] == f {
		delete(c.flights, f.want.key)
	}
	if alone {
		s.alone.add(f.want.hash, now)
	}
	if f.old != nil && state != flightBroken && !originHasFailed(f.res, f.err) {
		c.drop(f.old) // the origin has something else there now
	}
	outdated := f.outdated || f.generation != c.generation || f.alone && f.changes != c.changes
	if state == flightComplete && f.keep && !outdated && !c.closed {
		a := &keptAnswer{site: c, want: f.want, header: f.res.Header, body: f.body, sent: f.sent, bounds: f.fresh}
		a.size = int64(len(f.body)) + sizeOf(f)
		s.letGo(f) // or it would count twice
		if a.fresh(now) && c.put(a) {
			a.users = 1 // for the visitors of the flight
			f.kept = a
		} else {
			f.held = a.size
			s.filling += a.size
		}
	}
	if f.people == 0 {
		s.land(f)
	}
	return f.people == 0
}

func sizeOf(f *flight) int64 {
	n := answerOverhead + 2*(len(f.want.key)+len(f.want.place))
	for name, values := range f.res.Header {
		for _, v := range values {
			n += len(name) + len(v) + 32
		}
	}
	return int64(n)
}

func (s *answerCache) letGo(f *flight) {
	s.filling -= f.held
	f.held = 0
}

// land gives back what the visitors of a flight had in use.
func (s *answerCache) land(f *flight) {
	s.letGo(f)
	if f.kept != nil {
		f.kept.release()
	}
}

// left takes one visitor off a flight and reports whether he was the last. end says that the
// flight is given up then.
func (s *answerCache) left(f *flight, end bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.people--; f.people > 0 {
		return false
	}
	if f.over {
		s.land(f)
	} else if end {
		f.outdated = true // forget does not find it any more
		if f.cache.flights[f.want.key] == f {
			delete(f.cache.flights, f.want.key)
		}
	}
	return true
}

// landed returns what became of a flight, for one more visitor. nil = he has to ask himself.
func (s *answerCache) landed(f *flight) *keptAnswer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.kept == nil || f.kept.gone {
		return nil
	}
	f.kept.users++
	return f.kept
}

// ---- The packed copy ----------------------------------------------------------------------

// packed returns the packed body of a, or nil. The first one who can use it makes it, the
// others do not wait for that. What everybody may see holds no secret, so data is packed for
// every visitor (compress.go).
func (c *siteCache) packed(a *keptAnswer) []byte {
	if len(a.body) < worthPacking || !c.pack.packable(http.StatusOK, a.header) {
		return nil
	}
	if a.packing.CompareAndSwap(false, true) {
		var out bytes.Buffer
		z := takePacker(&out)
		if z == nil {
			a.packing.Store(false)
			return nil
		}
		_, _ = z.Write(a.body) // a buffer takes everything
		_ = z.Close()
		givePacker(z)
		if out.Len() < len(a.body) {
			c.store.addPacked(a, bytes.Clone(out.Bytes()))
		}
	}
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	return a.packed
}

func (s *answerCache) addPacked(a *keptAnswer, packed []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := int64(len(packed))
	if a.gone || !a.site.makeRoom(n) {
		return
	}
	a.packed = packed
	a.size += n
	a.site.used += n
	s.used += n
}

// ---- Emptying ------------------------------------------------------------------------------

// forget drops every answer for an address, after a visitor changed something there.
func (c *siteCache) forget(place string) {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	c.changes++
	for _, a := range append([]*keptAnswer(nil), c.answers[place]...) {
		c.drop(a)
	}
	for _, f := range c.flights {
		if f.want.place == place {
			f.outdated = true
			delete(c.flights, f.want.key)
		}
	}
}

// purge empties the cache of the site and returns how many answers it held. Whatever is
// under way was asked for before, so it is not kept.
func (c *siteCache) purge() (purged int) {
	if c == nil {
		return 0
	}
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	c.generation++
	clear(c.flights)
	for e := c.recent.Back(); e != nil; e = c.recent.Back() {
		c.drop(e.Value.(*keptAnswer))
		if purged++; purged%1000 == 0 {
			c.store.mu.Unlock() // for the visitors
			c.store.mu.Lock()
		}
	}
	return purged
}

// share gives c to one more handler. nil when it is closed.
func (c *siteCache) share() *siteCache {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	if c.closed {
		return nil
	}
	c.users++
	return c
}

// release ends the use by one handler. After the last one nothing is kept any more.
func (c *siteCache) release() {
	if c == nil {
		return
	}
	c.store.mu.Lock()
	c.users--
	last := c.users == 0
	c.closed = c.closed || last
	c.store.mu.Unlock()
	if last {
		c.purge()
	}
}

// ---- What was asked lately -------------------------------------------------------------------

// recentHashes remembers hashes for one to two minutes, and at most 32,000 of them.
type recentHashes struct {
	now, before map[uint64]struct{}
	since       time.Time
}

const hashesHalf = 16 << 10

func (k *recentHashes) turn(now time.Time) {
	switch age := now.Sub(k.since); {
	case age >= 2*time.Minute:
		k.now, k.before, k.since = nil, nil, now
	case age >= time.Minute || len(k.now) >= hashesHalf:
		k.now, k.before, k.since = nil, k.now, now
	}
}

func (k *recentHashes) has(hash uint64, now time.Time) bool {
	k.turn(now)
	_, ok := k.now[hash]
	if !ok {
		_, ok = k.before[hash]
	}
	return ok
}

func (k *recentHashes) add(hash uint64, now time.Time) {
	k.turn(now)
	if k.now == nil {
		k.now = map[uint64]struct{}{}
	}
	k.now[hash] = struct{}{}
}

// ---- Metrics --------------------------------------------------------------------------------

func (s *answerCache) writeMetrics(m *metricWriter) {
	m.metric("cache_requests_total", "counter", "Requests for paths that a site keeps answers of, by result: hit = from memory, stale = from memory because the origin failed, miss = from the origin, bypass = the cache may not answer this request.")
	for i := range s.results {
		m.add(float64(s.results[i].Load()), "result", cacheResultNames[i])
	}
	s.mu.Lock()
	bytes := s.used + s.filling
	s.mu.Unlock()
	m.metric("cache_bytes", "gauge", "Memory that kept answers take, of all sites together.")
	m.add(float64(bytes))
	m.metric("cache_evictions_total", "counter", "Answers that were thrown out because the memory was full.")
	m.add(float64(s.evictions.Load()))
}

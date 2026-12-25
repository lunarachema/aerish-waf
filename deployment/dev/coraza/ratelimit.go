package main

// How often may a visitor ask? rate_limit covers the whole site (a token bucket),
// rate_rules cover single pages such as the login (at most N in a period).
//
// Counting by a header, cookie or argument lets the visitor choose what is counted. So
// next to it there is a limit per address, addressShare times as wide: enough for an
// office behind one address, too little for a flood with invented values.
//
// Counters live in this process, or in Redis for several nodes. While Redis is away every
// node counts for itself.

import (
	"crypto/sha256"
	"encoding/hex"
	"hash/maphash"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const addressShare = 20

type rateLimitCfg struct {
	Enabled bool   `json:"enabled"`
	Rate    int    `json:"rate"`  // requests per second
	Burst   int    `json:"burst"` // on top of that, at once
	Key     string `json:"key"`   // ip | header | cookie | arg | ip+arg | auth (old name jwt_sub)
	Name    string `json:"name"`  // of the header, cookie or argument
}

// sharedRateStore counts for several nodes. After an error the caller counts by itself.
type sharedRateStore interface {
	// Allow takes one token from a bucket.
	Allow(namespace, key string, rate, capacity float64) (bool, error)
	// AllowWindow counts at most limit requests in any period (approximately).
	AllowWindow(namespace, key string, limit int, period time.Duration) (bool, error)
}

// ---- What is counted --------------------------------------------------------------

type rateKey struct{ kind, name string }

func newRateKey(kind, name string) rateKey {
	k := rateKey{strings.ToLower(strings.TrimSpace(kind)), strings.TrimSpace(name)}
	switch k.kind {
	case "jwt_sub":
		k.kind = "auth"
	case "header", "cookie", "arg", "ip+arg":
		if k.name == "" {
			k.kind = "ip"
		}
	case "auth":
	default:
		k.kind = "ip"
	}
	return k
}

func (k rateKey) problem(kind, name string) string {
	if k.kind != "ip" || strings.EqualFold(strings.TrimSpace(kind), "ip") || strings.TrimSpace(kind) == "" {
		return ""
	}
	if strings.TrimSpace(name) == "" {
		return "The name is missing, so requests are counted by address."
	}
	return "Unknown kind of counting: " + kind + ". Requests are counted by address."
}

// maxRateKeys: a request with the same field many times is counted for this many values.
const maxRateKeys = 8

// of returns the counters of a request. chosen: the visitor decides about them, so the
// limit per address is needed too. Without the header, cookie or argument the address
// counts, never one counter for everybody.
func (k rateKey) of(r *http.Request, ip net.IP) (keys []string, chosen bool) {
	address := addressKey(ip)
	var values []string
	switch k.kind {
	case "header":
		values = headerValues(r.Header, k.name)
	case "cookie":
		if values = cookieValues(r, func(n string) bool { return n == k.name }); len(values) == 0 {
			values = cookieValues(r, func(n string) bool { return nginxName(n) == k.name })
		}
	case "arg", "ip+arg":
		values = argValues(r, k.name)
	case "auth":
		values = r.Header.Values("Authorization")
	}
	seen := map[string]bool{}
	for _, v := range values {
		if v = strings.TrimSpace(v); v == "" || seen[v] {
			continue
		}
		seen[v] = true
		if k.kind == "ip+arg" {
			v = address + "|" + v
		}
		if len(keys) == maxRateKeys {
			keys[maxRateKeys-1] = hashedKey(k.kind, v) // many applications read the last one
			continue
		}
		keys = append(keys, hashedKey(k.kind, v))
	}
	if len(keys) == 0 {
		return []string{address}, false
	}
	return keys, true
}

// hashedKey keeps tokens and account names out of Redis and long values out of memory.
func hashedKey(kind, value string) string {
	sum := sha256.Sum256([]byte(value))
	return kind + ":" + hex.EncodeToString(sum[:16])
}

// headerValues also finds "X-Api-Key" under the name x_api_key, which older Consoles
// stored.
func headerValues(h http.Header, name string) []string {
	if v := h.Values(name); len(v) > 0 {
		return v
	}
	for have, v := range h {
		if nginxName(have) == name {
			return v
		}
	}
	return nil
}

// nginxName is how older Consoles wrote names: lower case, "_" for "-", nothing else.
func nginxName(name string) string {
	return strings.Map(func(c rune) rune {
		switch {
		case c == '-':
			return '_'
		case c >= 'A' && c <= 'Z':
			return c + 'a' - 'A'
		case c == '_' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			return c
		}
		return -1
	}, name)
}

// argValues reads the query and a form or JSON body. Account names are compared without
// case, as most applications do.
func argValues(r *http.Request, name string) []string {
	exact := func(n string) bool { return n == name }
	loose := func(n string) bool { return nginxName(n) == name }
	values := append(queryValues(r.URL.RawQuery, exact), bodyValues(r, exact)...)
	if len(values) == 0 {
		values = append(queryValues(r.URL.RawQuery, loose), bodyValues(r, loose)...)
	}
	for i := range values {
		values[i] = strings.ToLower(values[i])
	}
	return values
}

// ---- The limit for a whole site ----------------------------------------------------

type limiter struct {
	rate      float64 // tokens per second
	capacity  float64
	key       rateKey
	namespace string
	shared    sharedRateStore // nil = only this process
	local     *counterTable
}

// newLimiter returns nil when the site has no limit.
func newLimiter(s site, shared sharedRateStore, report reportFunc) *limiter {
	c := s.RateLimit
	if !c.Enabled || c.Rate < 1 {
		return nil
	}
	l := &limiter{
		rate: float64(c.Rate), capacity: float64(c.Rate + max(c.Burst, 0)), key: newRateKey(c.Key, c.Name),
		namespace: hostOnly(s.Domain), shared: shared, local: newCounterTable(),
	}
	if p := l.key.problem(c.Key, c.Name); p != "" {
		report("rate_limit.key", p)
	}
	return l
}

func (l *limiter) check(r *http.Request, ip net.IP) *refusal {
	if l == nil {
		return nil
	}
	keys, chosen := l.key.of(r, ip)
	allowed := true
	for _, key := range keys {
		allowed = l.take(key, 1) && allowed
	}
	if chosen {
		allowed = l.take("all:"+addressKey(ip), addressShare) && allowed
	}
	if allowed {
		return nil
	}
	return &refusal{status: http.StatusTooManyRequests, threat: "rate_limit", reason: "more requests than allowed", retryAfter: 1}
}

func (l *limiter) take(key string, share float64) bool {
	rate, capacity := l.rate*share, l.capacity*share
	if l.shared != nil {
		if allowed, err := l.shared.Allow(l.namespace, key, rate, capacity); err == nil {
			return allowed
		}
	}
	return l.local.takeToken(key, rate, capacity, time.Now())
}

// ---- Counters in memory ------------------------------------------------------------

const (
	counterShards   = 64
	countersInShard = 1024 // about 5 MB for a site under attack
)

// counterTable is a bounded set of counters. When it is full, a new one takes the place
// of the least used of a few random ones: cheap, and what is lost is nearly empty.
type counterTable struct {
	seed   maphash.Seed
	shards [counterShards]counterShard
}

type counterShard struct {
	mu       sync.Mutex
	counters map[uint64]*counter
}

// counter is either a token bucket (level = tokens used) or a sliding window (level =
// requests in the current period, before = in the one before).
type counter struct {
	level, before float64
	at            time.Time // of the last change, or the start of the period
	idleAt        time.Time // from then on it is the same as a new one
}

func newCounterTable() *counterTable { return &counterTable{seed: maphash.MakeSeed()} }

// with runs fn on the counter of key while nobody else uses it.
func (t *counterTable) with(key string, now time.Time, fn func(c *counter) bool) bool {
	h := maphash.String(t.seed, key)
	s := &t.shards[h%counterShards]
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.counters[h]
	if c == nil {
		if s.counters == nil {
			s.counters = map[uint64]*counter{}
		}
		if len(s.counters) >= countersInShard {
			s.evict(now)
		}
		c = &counter{at: now}
		s.counters[h] = c
	}
	return fn(c)
}

func (s *counterShard) evict(now time.Time) {
	var victim uint64
	var idle time.Time
	looked := 0
	for key, c := range s.counters { // Go starts at a random place
		if !c.idleAt.After(now) {
			delete(s.counters, key)
			return
		}
		if looked == 0 || c.idleAt.Before(idle) {
			victim, idle = key, c.idleAt
		}
		if looked++; looked == 8 {
			break
		}
	}
	delete(s.counters, victim)
}

func (t *counterTable) takeToken(key string, rate, capacity float64, now time.Time) bool {
	return t.with(key, now, func(c *counter) bool {
		c.level = max(0, c.level-rate*max(0, now.Sub(c.at).Seconds()))
		c.at = now
		allowed := c.level+1 <= capacity+1e-9
		if allowed {
			c.level++
		}
		c.idleAt = now.Add(time.Duration(c.level / rate * float64(time.Second)))
		return allowed
	})
}

// takeInWindow counts the current period plus the part of the one before that still
// lies within the last period. Refused requests do not count.
func (t *counterTable) takeInWindow(key string, limit int, period time.Duration, now time.Time) bool {
	return t.with(key, now, func(c *counter) bool {
		switch passed := now.Sub(c.at); {
		case passed >= 2*period:
			c.level, c.before, c.at = 0, 0, now
		case passed >= period:
			c.level, c.before, c.at = 0, c.level, c.at.Add(period)
		}
		weight := 1 - float64(now.Sub(c.at))/float64(period)
		if c.before*weight+c.level+1 > float64(limit)+1e-9 {
			return false
		}
		c.level++
		c.idleAt = c.at.Add(2 * period)
		return true
	})
}

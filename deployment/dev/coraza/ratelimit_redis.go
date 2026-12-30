package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"strings"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

// redisCountLua uses one place of every counter of a request, so a request costs one round
// trip however many limits it falls under. It decides like rateCount.takeLocally: ARGV is
// first how many counters belong to the limit of the site, then for each one its kind and
// three numbers. When the limit of the site refuses, the others are not used.
//
// The whole period of a window starts at a multiple of its length, so that all nodes agree.
const redisCountLua = `
local now_parts = redis.call('TIME')
local now_ms = (tonumber(now_parts[1]) * 1000) + math.floor(tonumber(now_parts[2]) / 1000)

local function bucket(key, rate, capacity, ttl_ms)
  local current = redis.call('HMGET', key, 'tokens', 'ts')
  local tokens = tonumber(current[1])
  local previous_ms = tonumber(current[2])
  if tokens == nil then tokens = capacity end
  if previous_ms == nil then previous_ms = now_ms end
  if now_ms > previous_ms then
    tokens = math.min(capacity, tokens + ((now_ms - previous_ms) / 1000.0 * rate))
  end
  local allowed = 0
  if tokens >= 1.0 then
    tokens = tokens - 1.0
    allowed = 1
  end
  redis.call('HSET', key, 'tokens', tokens, 'ts', now_ms)
  redis.call('PEXPIRE', key, ttl_ms)
  return allowed
end

local function window(key, limit, period)
  local current = math.floor(now_ms / period)
  local saved = redis.call('HMGET', key, 'n', 'level', 'before')
  local n, level, before = tonumber(saved[1]), tonumber(saved[2]) or 0, tonumber(saved[3]) or 0
  if n == nil or n < current - 1 then
    level, before = 0, 0
  elseif n < current then
    level, before = 0, level
  end
  local weight = 1 - (now_ms - current * period) / period
  if before * weight + level + 1 > limit then return 0 end
  redis.call('HSET', key, 'n', current, 'level', level + 1, 'before', before)
  redis.call('PEXPIRE', key, period * 2)
  return 1
end

local site, open, out = tonumber(ARGV[1]), true, {}
for i, key in ipairs(KEYS) do
  if i > site and not open then
    out[i] = 1
  else
    local at = i * 4 - 2
    local x, y, z = tonumber(ARGV[at + 1]), tonumber(ARGV[at + 2]), tonumber(ARGV[at + 3])
    if ARGV[at] == 'bucket' then out[i] = bucket(key, x, y, z) else out[i] = window(key, x, y) end
    if out[i] == 0 and i <= site then open = false end
  end
end
return out
`

type redisRateStore struct {
	client  *redis.Client
	prefix  string
	timeout time.Duration
	count   *redis.Script
	health  *redisHealth

	lastErrorLog atomic.Int64
	lastBanLog   atomic.Int64
	oneByOne     atomic.Bool // a Redis cluster takes no question about several keys
}

func newRedisRateStore(rawURL, prefix string, timeout time.Duration) (*redisRateStore, error) {
	if strings.TrimSpace(rawURL) == "" {
		return nil, nil
	}
	opts, err := redis.ParseURL(rawURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(prefix) == "" {
		prefix = "aerish:waf:ratelimit"
	}
	if timeout <= 0 {
		timeout = 100 * time.Millisecond
	}
	opts.DialTimeout = timeout
	opts.ReadTimeout = timeout
	opts.WriteTimeout = timeout
	store := &redisRateStore{
		client:  redis.NewClient(opts),
		prefix:  strings.TrimRight(prefix, ":"),
		timeout: timeout,
		count:   redis.NewScript(redisCountLua),
		health:  newRedisHealth(timeout),
	}
	// A failed startup ping is non-fatal. Keep the client so a temporarily
	// unavailable Redis can recover without restarting every WAF node.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	start := time.Now()
	err = store.client.Ping(ctx).Err()
	cancel()
	store.health.done(time.Now(), time.Since(start), err)
	if err != nil {
		store.noteError(err)
	} else {
		log.Printf("[aerish-coraza] rate-limit: shared Redis enabled addr=%s db=%d", opts.Addr, opts.DB)
	}
	return store, nil
}

func sharedRateStoreFromEnv() sharedRateStore {
	rawURL := strings.TrimSpace(osEnv("RATE_LIMIT_REDIS_URL"))
	if rawURL == "" {
		log.Printf("[aerish-coraza] rate-limit: node-local state (RATE_LIMIT_REDIS_URL unset)")
		return nil
	}
	timeout := time.Duration(envAtLeastOne("RATE_LIMIT_REDIS_TIMEOUT_MS", 100)) * time.Millisecond
	store, err := newRedisRateStore(rawURL, osEnv("RATE_LIMIT_REDIS_PREFIX"), timeout)
	if err != nil {
		// Without the error: it quotes the address, which may contain the password.
		log.Printf("[aerish-coraza] rate-limit: RATE_LIMIT_REDIS_URL is not a valid address; every node counts for itself")
		return nil
	}
	return store
}

// osEnv is kept tiny so tests can exercise environment parsing without changing
// main.go's env(default) helper contract.
func osEnv(key string) string {
	return strings.TrimSpace(env(key, ""))
}

func (s *redisRateStore) Allow(namespace, key string, rate, capacity float64) (bool, error) {
	if rate <= 0 || capacity < 1 {
		return true, nil
	}
	return s.one(rateCount{namespace: namespace, key: key, rate: rate, capacity: capacity})
}

func (s *redisRateStore) AllowWindow(namespace, key string, limit int, period time.Duration) (bool, error) {
	return s.one(rateCount{namespace: namespace, key: key, limit: limit, period: period})
}

func (s *redisRateStore) one(c rateCount) (bool, error) {
	allowed, err := s.takeAll([]rateCount{c}, 1)
	return err == nil && allowed[0], err
}

// takeAll is takeCounts in Redis.
func (s *redisRateStore) takeAll(counts []rateCount, site int) ([]bool, error) {
	if s == nil || s.client == nil {
		return nil, errors.New("shared rate store unavailable")
	}
	if !s.health.admit(time.Now()) {
		return nil, errRedisPause
	}
	return s.askAndNote(counts, site)
}

// tryAgain asks a Redis that was left alone, when no visitor did it. Without this it would
// look broken for ever on an engine without visitors or without limits, for example because
// it started after the engine.
func (s *redisRateStore) tryAgain() {
	if s.health.admitTrial(time.Now()) {
		_, _ = s.askAndNote([]rateCount{{namespace: "trial", rate: 1, capacity: 1}}, 1)
	}
}

func (s *redisRateStore) askAndNote(counts []rateCount, site int) ([]bool, error) {
	start := time.Now()
	allowed, err := s.ask(counts, site)
	if problem := s.health.done(time.Now(), time.Since(start), err); problem != "" {
		s.noteError(errors.New(problem))
	}
	return allowed, err
}

func (s *redisRateStore) ask(counts []rateCount, site int) ([]bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	if !s.oneByOne.Load() {
		allowed, err := s.askTogether(ctx, counts, site)
		if err == nil || !strings.Contains(err.Error(), "CROSSSLOT") {
			return allowed, err
		}
		s.oneByOne.Store(true)
	}
	allowed, open := make([]bool, len(counts)), true
	for i := range counts {
		if i >= site && !open {
			allowed[i] = true
			continue
		}
		one, err := s.askTogether(ctx, counts[i:i+1], 1)
		if err != nil {
			return nil, err
		}
		allowed[i] = one[0]
		open = open && (allowed[i] || i >= site)
	}
	return allowed, nil
}

func (s *redisRateStore) askTogether(ctx context.Context, counts []rateCount, site int) ([]bool, error) {
	keys, args := make([]string, len(counts)), make([]any, 1, 1+4*len(counts))
	args[0] = site
	for i, c := range counts {
		digest := sha256.Sum256([]byte(c.namespace + "\x00" + c.key))
		keys[i] = s.prefix + ":" + hex.EncodeToString(digest[:])
		if c.period > 0 {
			args = append(args, "window", c.limit, c.period.Milliseconds(), 0)
			continue
		}
		ttl := min(max(time.Duration(c.capacity/c.rate*2*float64(time.Second)), time.Second), time.Hour)
		args = append(args, "bucket", c.rate, c.capacity, ttl.Milliseconds())
	}
	result, err := s.count.Run(ctx, s.client, keys, args...).Int64Slice()
	if err != nil {
		return nil, err
	}
	if len(result) != len(counts) {
		return nil, errors.New("the answer of Redis does not fit the question")
	}
	allowed := make([]bool, len(counts))
	for i, n := range result {
		allowed[i] = n == 1
	}
	return allowed, nil
}

func (s *redisRateStore) noteFallback() { s.health.fellBack() }

func (s *redisRateStore) noteError(err error) {
	if seldom(&s.lastErrorLog) {
		log.Printf("[aerish-coraza] rate-limit: every node counts for itself, Redis: %v", err)
	}
}

func (s *redisRateStore) noteBanError(err error) {
	if seldom(&s.lastBanLog) {
		log.Printf("[aerish-coraza] temporary bans: every node bans for itself, Redis: %v", err)
	}
}

// seldom is true at most every 30 seconds.
func seldom(last *atomic.Int64) bool {
	now, before := time.Now().Unix(), last.Load()
	return now-before >= 30 && last.CompareAndSwap(before, now)
}

func (s *redisRateStore) Close() error {
	if s == nil || s.client == nil {
		return nil
	}
	return s.client.Close()
}

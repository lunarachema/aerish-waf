package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

const redisTokenBucketLua = `
local current = redis.call('HMGET', KEYS[1], 'tokens', 'ts')
local now_parts = redis.call('TIME')
local now_ms = (tonumber(now_parts[1]) * 1000) + math.floor(tonumber(now_parts[2]) / 1000)
local rate = tonumber(ARGV[1])
local capacity = tonumber(ARGV[2])
local ttl_ms = tonumber(ARGV[3])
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
redis.call('HSET', KEYS[1], 'tokens', tokens, 'ts', now_ms)
redis.call('PEXPIRE', KEYS[1], ttl_ms)
return allowed
`

// The same sliding window as counterTable.takeInWindow. The whole period starts at a
// multiple of its length, so that all nodes agree.
const redisWindowLua = `
local now_parts = redis.call('TIME')
local now_ms = (tonumber(now_parts[1]) * 1000) + math.floor(tonumber(now_parts[2]) / 1000)
local limit = tonumber(ARGV[1])
local period = tonumber(ARGV[2])
local current = math.floor(now_ms / period)
local saved = redis.call('HMGET', KEYS[1], 'n', 'level', 'before')
local n, level, before = tonumber(saved[1]), tonumber(saved[2]) or 0, tonumber(saved[3]) or 0
if n == nil or n < current - 1 then
  level, before = 0, 0
elseif n < current then
  level, before = 0, level
end
local weight = 1 - (now_ms - current * period) / period
if before * weight + level + 1 > limit then return 0 end
redis.call('HSET', KEYS[1], 'n', current, 'level', level + 1, 'before', before)
redis.call('PEXPIRE', KEYS[1], period * 2)
return 1
`

type redisRateStore struct {
	client  *redis.Client
	prefix  string
	timeout time.Duration
	bucket  *redis.Script
	window  *redis.Script

	lastErrorLog atomic.Int64
	// unhealthyUntil is a tiny circuit breaker: after a Redis failure, requests
	// use the local fallback immediately for five seconds instead of each paying
	// the network timeout and amplifying an infrastructure outage.
	unhealthyUntil atomic.Int64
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
		bucket:  redis.NewScript(redisTokenBucketLua),
		window:  redis.NewScript(redisWindowLua),
	}
	// A failed startup ping is non-fatal. Keep the client so a temporarily
	// unavailable Redis can recover without restarting every WAF node.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	err = store.client.Ping(ctx).Err()
	cancel()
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
	timeout := time.Duration(envInt("RATE_LIMIT_REDIS_TIMEOUT_MS", 100)) * time.Millisecond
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

func envInt(key string, fallback int) int {
	raw := osEnv(key)
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

func (s *redisRateStore) Allow(namespace, key string, rate, capacity float64) (bool, error) {
	if s == nil || s.client == nil {
		return false, errors.New("shared rate store unavailable")
	}
	if rate <= 0 || capacity < 1 {
		return true, nil
	}
	ttl := min(max(time.Duration(capacity/rate*2*float64(time.Second)), time.Second), time.Hour)
	return s.run(s.bucket, namespace, key, rate, capacity, ttl.Milliseconds())
}

func (s *redisRateStore) AllowWindow(namespace, key string, limit int, period time.Duration) (bool, error) {
	if s == nil || s.client == nil {
		return false, errors.New("shared rate store unavailable")
	}
	return s.run(s.window, namespace, key, limit, period.Milliseconds())
}

func (s *redisRateStore) run(script *redis.Script, namespace, key string, args ...any) (bool, error) {
	if time.Now().UnixMilli() < s.unhealthyUntil.Load() {
		return false, errors.New("shared rate store circuit open")
	}
	digest := sha256.Sum256([]byte(namespace + "\x00" + key))
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	result, err := script.Run(ctx, s.client, []string{s.prefix + ":" + hex.EncodeToString(digest[:])}, args...).Int()
	if err != nil {
		s.unhealthyUntil.Store(time.Now().Add(5 * time.Second).UnixMilli())
		s.noteError(err)
		return false, err
	}
	return result == 1, nil
}

func (s *redisRateStore) noteError(err error) {
	now := time.Now().Unix()
	last := s.lastErrorLog.Load()
	if now-last < 30 || !s.lastErrorLog.CompareAndSwap(last, now) {
		return
	}
	log.Printf("[aerish-coraza] rate-limit: Redis unavailable; using node-local fallback: %v", err)
}

func (s *redisRateStore) Close() error {
	if s == nil || s.client == nil {
		return nil
	}
	return s.client.Close()
}

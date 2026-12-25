package main

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type fakeSharedRateStore struct {
	allowed   bool
	err       error
	calls     int
	namespace string
	key       string
}

func (f *fakeSharedRateStore) Allow(namespace, key string, _, _ float64) (bool, error) {
	f.calls++
	f.namespace = namespace
	f.key = key
	return f.allowed, f.err
}

func (f *fakeSharedRateStore) AllowWindow(namespace, key string, _ int, _ time.Duration) (bool, error) {
	return f.Allow(namespace, key, 0, 0)
}

func rateLimitedTestSite() site {
	return site{
		Domain: "api.example.test",
		RateLimit: rateLimitCfg{
			Enabled: true,
			Rate:    1,
			Burst:   0,
			Key:     "ip",
		},
	}
}

func checkRatePolicy(l *limiter) (bool, int) {
	req := httptest.NewRequest(http.MethodGet, "https://api.example.test/", nil)
	if no := l.check(req, net.ParseIP("203.0.113.10")); no != nil {
		return true, no.status
	}
	return false, 0
}

func TestSharedRateStoreDecisionIsClusterAuthoritative(t *testing.T) {
	shared := &fakeSharedRateStore{allowed: false}
	p := newLimiter(rateLimitedTestSite(), shared, ignoreReport)
	blocked, status := checkRatePolicy(p)
	if !blocked || status != http.StatusTooManyRequests {
		t.Fatalf("blocked/status = %v/%d, want true/429", blocked, status)
	}
	if shared.calls != 1 || shared.namespace != "api.example.test" || shared.key != "203.0.113.10" {
		t.Fatalf("shared call = %#v", shared)
	}
}

func TestSharedRateStoreFailureFallsBackToLocalProtection(t *testing.T) {
	shared := &fakeSharedRateStore{err: errors.New("redis unavailable")}
	p := newLimiter(rateLimitedTestSite(), shared, ignoreReport)
	if blocked, _ := checkRatePolicy(p); blocked {
		t.Fatal("first local fallback request was blocked")
	}
	if blocked, status := checkRatePolicy(p); !blocked || status != http.StatusTooManyRequests {
		t.Fatalf("second fallback request = blocked:%v status:%d, want true/429", blocked, status)
	}
}

func TestRedisRateStoreOptionalAndRejectsMalformedURL(t *testing.T) {
	store, err := newRedisRateStore("", "", 0)
	if err != nil || store != nil {
		t.Fatalf("empty URL = store:%v err:%v, want disabled", store, err)
	}
	if _, err := newRedisRateStore("://bad", "", 0); err == nil {
		t.Fatal("malformed Redis URL was accepted")
	}
}

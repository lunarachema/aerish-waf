package main

// When is Redis asked, and when does a node count for itself? After an error every request
// would wait for the time limit, and a slow Redis makes every request slow without any
// error. In both cases Redis is left alone for some seconds. Then one request tries it, and
// the others follow only when it got a quick answer.

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	redisPause   = 5 * time.Second // without Redis, before one request tries again
	redisSlowFor = 5 * time.Second // this long slow on average is too long
	redisSlow    = 20 * time.Millisecond
)

var errRedisPause = errors.New("shared rate store circuit open")

type redisHealth struct {
	slow           time.Duration // an answer that takes longer is slow
	slowFor, pause time.Duration

	mu        sync.Mutex
	down      bool
	since     time.Time // of the last change between up and down
	tryAt     time.Time // while down: from then on one request may ask
	trying    bool
	average   time.Duration // moving, of the answers
	slowSince time.Time     // zero = the average is fine
	lastError string
	answers   histogram
	fallbacks int64 // requests that this node counted for itself
}

// newRedisHealth: whoever allows Redis more time than usual knows that it is far away.
func newRedisHealth(timeout time.Duration) *redisHealth {
	return &redisHealth{slow: max(redisSlow, timeout/5), slowFor: redisSlowFor, pause: redisPause, since: time.Now()}
}

// admit reports whether this request may ask Redis. After true it has to call done.
func (h *redisHealth) admit(now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !h.down || h.mayTry(now)
}

// admitTrial is admit for a question that only finds out whether Redis is back.
func (h *redisHealth) admitTrial(now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.down && h.mayTry(now)
}

// mayTry needs mu.
func (h *redisHealth) mayTry(now time.Time) bool {
	if h.trying || now.Before(h.tryAt) {
		return false
	}
	h.trying = true
	return true
}

// done notes how the question went. problem says why Redis is left alone from now on; it is
// empty while nothing changes for the worse.
func (h *redisHealth) done(now time.Time, took time.Duration, err error) (problem string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err == nil {
		h.answers.add(took, &wafBounds)
	}
	if h.down {
		if !h.trying {
			return "" // a question from before the pause
		}
		h.trying = false
		if err == nil && took <= h.slow {
			h.down, h.since, h.average, h.slowSince, h.lastError = false, now, took, time.Time{}, ""
			return ""
		}
		return h.leave(now, took, err)
	}
	if err != nil {
		return h.leave(now, took, err)
	}
	h.average += (took - h.average) / 8
	if h.average <= h.slow {
		h.slowSince = time.Time{}
	} else if h.slowSince.IsZero() {
		h.slowSince = now
	} else if took > h.slow && now.Sub(h.slowSince) >= h.slowFor {
		return h.leave(now, h.average, nil)
	}
	return ""
}

// leave needs mu.
func (h *redisHealth) leave(now time.Time, took time.Duration, err error) string {
	if !h.down {
		h.down, h.since = true, now
	}
	h.tryAt = now.Add(h.pause)
	h.lastError = fmt.Sprintf("answers take %s, more than %s", took.Round(time.Millisecond), h.slow)
	if err != nil {
		h.lastError = err.Error()
	}
	return h.lastError
}

func (h *redisHealth) fellBack() {
	h.mu.Lock()
	h.fallbacks++
	h.mu.Unlock()
}

// sharedLimitsStatus is how the Redis of RATE_LIMIT_REDIS_URL is. While Up is false every
// node counts for itself, so visitors get the limits once per node.
type sharedLimitsStatus struct {
	Up        bool    `json:"up"`
	Since     string  `json:"since"` // RFC 3339, when Up last changed
	LastError string  `json:"last_error"`
	AnswerMs  float64 `json:"answer_ms"` // moving average
	Fallbacks int64   `json:"fallbacks"` // requests counted by this node alone, since the start
}

func (h *redisHealth) status() *sharedLimitsStatus {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return &sharedLimitsStatus{!h.down, h.since.UTC().Format(time.RFC3339), h.lastError, float64(h.average.Microseconds()) / 1000, h.fallbacks}
}

func (h *redisHealth) writeMetrics(m *metricWriter) {
	if h == nil {
		return
	}
	h.mu.Lock()
	up, answers, fallbacks := !h.down, h.answers, h.fallbacks
	h.mu.Unlock()
	m.metric("shared_limits_up", "gauge", "1 while the nodes count together in Redis, 0 while every node counts for itself.")
	m.add(boolMetric(up))
	m.metric("shared_limits_seconds", "histogram", "Time until Redis answered.")
	m.histogram(&answers, &wafBounds)
	m.metric("shared_limits_fallback_total", "counter", "Requests that this node counted for itself although there is a Redis.")
	m.add(float64(fallbacks))
}

// sharedLimits returns the state of Redis, or nil when the engine has none.
func (e *engine) sharedLimits() *redisHealth {
	if s, ok := e.rates.(*redisRateStore); ok && s != nil {
		return s.health
	}
	return nil
}

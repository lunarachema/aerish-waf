package main

// conn_limit: how many requests one visitor may have open at the same time. A WebSocket
// or a long download counts until it ends.

import "sync"

const connLimitMax = 10000

type connLimiter struct {
	max    int
	mu     sync.Mutex
	active map[string]int // open requests by addressKey
}

// newConnLimiter returns nil when there is no limit.
func newConnLimiter(n int) *connLimiter {
	if n <= 0 {
		return nil
	}
	return &connLimiter{max: min(n, connLimitMax), active: make(map[string]int)}
}

// acquire counts a request. Every true needs one release.
func (c *connLimiter) acquire(visitor string) bool {
	if c == nil || visitor == "" {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active[visitor] >= c.max {
		return false
	}
	c.active[visitor]++
	return true
}

func (c *connLimiter) release(visitor string) {
	if c == nil || visitor == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active[visitor]--; c.active[visitor] <= 0 {
		delete(c.active, visitor)
	}
}

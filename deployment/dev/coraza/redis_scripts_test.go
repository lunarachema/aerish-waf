package main

import (
	"io"
	"net"
	"os/exec"
	"testing"
	"time"
)

// startRedis runs a Redis of its own for a test.
func startRedis(t *testing.T, options ...string) (port string, stop func()) {
	t.Helper()
	path, err := exec.LookPath("redis-server")
	if err != nil {
		t.Skip("redis-server is not installed")
	}
	for {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_ = l.Close()
		// A node of a cluster also takes the port 10000 above.
		if _, port, _ = net.SplitHostPort(l.Addr().String()); l.Addr().(*net.TCPAddr).Port < 55000 {
			break
		}
	}
	cmd := exec.Command(path, append([]string{"--port", port, "--bind", "127.0.0.1", "--save", "", "--appendonly", "no", "--dir", t.TempDir()}, options...)...)
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	stop = func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }
	t.Cleanup(stop)
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		c, err := net.Dial("tcp", "127.0.0.1:"+port)
		if err != nil {
			continue
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = c.Write([]byte("PING\r\n"))
		pong := make([]byte, 5)
		_, err = io.ReadFull(c, pong)
		_ = c.Close()
		if err == nil && string(pong) == "+PONG" {
			break
		}
	}
	return port, stop
}

// The scripts that run inside Redis must decide like the counters of this process.
func TestRedisCountsLikeTheLocalTable(t *testing.T) {
	port, stop := startRedis(t)
	store, err := newRedisRateStore("redis://127.0.0.1:"+port+"/0", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	ready := false
	// One late answer closes the store for five seconds, so wait for several of those.
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); {
		if _, err := store.Allow("probe", "x", 1, 1); err == nil {
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		t.Fatal("redis did not answer")
	}
	count := func(n int, allow func() (bool, error)) (allowed int) {
		for range n {
			ok, err := allow()
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				allowed++
			}
		}
		return allowed
	}
	if n := count(50, func() (bool, error) { return store.Allow("a", "k", 1, 5) }); n < 5 || n > 6 {
		t.Errorf("bucket: %d allowed, want 5", n)
	}
	if n := count(5, func() (bool, error) { return store.Allow("a", "other", 1, 5) }); n != 5 {
		t.Errorf("another key: %d allowed, want 5", n)
	}
	window := func() (bool, error) { return store.AllowWindow("a", "k", 5, time.Second) }
	if n := count(50, window); n != 5 {
		t.Errorf("window: %d allowed, want 5", n)
	}
	time.Sleep(2100 * time.Millisecond)
	if n := count(50, window); n != 5 {
		t.Errorf("window after a pause: %d allowed, want 5", n)
	}

	stop()
	limited := newLimiter(rateLimitedTestSite(), store, ignoreReport)
	start := time.Now()
	checkRatePolicy(limited)
	if blocked, _ := checkRatePolicy(limited); !blocked || time.Since(start) > 2*time.Second {
		t.Errorf("without Redis: blocked %v after %s", blocked, time.Since(start))
	}
}

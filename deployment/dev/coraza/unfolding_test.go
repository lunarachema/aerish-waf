package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func unfoldingFor(most int) (*unfolding, *atomic.Uint64) {
	var waiting atomic.Uint64
	return &unfolding{most: most, starting: waiting.Load}, &waiting
}

func speaker(u *unfolding) *unfoldingConn {
	c := &unfoldingConn{of: u}
	c.http2.Store(true)
	return c
}

func (u *unfolding) counts() (taken, waiting int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.taken.Len(), u.waiting.Len()
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(what)
		}
	}
}

func TestPlacesForUnfolding(t *testing.T) {
	u, _ := unfoldingFor(2)
	first, second := speaker(u), speaker(u)
	first.take()
	first.take() // a second time without giving back is one place
	second.take()
	var order []int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := range 5 {
		c := speaker(u)
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.take()
			mu.Lock()
			order = append(order, i)
			mu.Unlock()
			c.giveBack()
		}()
		eventually(t, "does not wait", func() bool { _, waiting := u.counts(); return waiting == i+1 })
	}
	// Who does not speak HTTP/2 never waits.
	(&unfoldingConn{of: u}).take()
	(&unfoldingConn{}).take()
	time.Sleep(20 * time.Millisecond)
	if mu.Lock(); len(order) != 0 {
		t.Fatalf("got a place although all were taken: %v", order)
	}
	mu.Unlock()
	first.giveBack()
	wg.Wait()
	second.close()
	if taken, waiting := u.counts(); fmt.Sprint(order) != "[0 1 2 3 4]" || taken != 0 || waiting != 0 {
		t.Fatalf("order %v, taken %d, waiting %d", order, taken, waiting)
	}
	second.take() // closed: nothing is taken any more
	if taken, _ := u.counts(); taken != 0 {
		t.Fatal("a closed connection has a place")
	}
	eventually(t, "somebody still looks after nobody", func() bool { u.mu.Lock(); defer u.mu.Unlock(); return !u.polls })
}

func TestUnfoldingWaitsForTasksThatHaveNotStarted(t *testing.T) {
	u, tasks := unfoldingFor(2)
	tasks.Store(2*startingShare + 1)
	c := speaker(u)
	got := make(chan bool)
	go func() { c.take(); close(got) }()
	select {
	case <-got:
		t.Fatal("got a place while too many tasks wait")
	case <-time.After(50 * time.Millisecond):
	}
	tasks.Store(2 * startingShare)
	<-got

	// The metric exists in this version of Go; without it nothing would be noticed.
	var stop atomic.Bool
	defer stop.Store(true)
	for range 2000 {
		go func() {
			for end := time.Now().Add(100 * time.Millisecond); !stop.Load() && time.Now().Before(end); {
			}
		}()
	}
	if n := tasksThatWait(); n < 100 {
		t.Fatalf("2000 tasks were started, %d wait for a processor", n)
	}
}

// With 300 KB in each request, 20 connections had the container killed: what net/http keeps of them
// is counted nowhere else.
func TestWhoSendsMuchWaitsWhileTheMemoryIsFull(t *testing.T) {
	u, _ := unfoldingFor(2)
	var full atomic.Bool
	u.full = full.Load
	wait := func(c *unfoldingConn, n int) time.Duration {
		start := time.Now()
		c.slowDown(n)
		return time.Since(start)
	}
	much, little := speaker(u), speaker(u)
	if took := wait(much, muchSent); took > longUnfolding/4 {
		t.Errorf("waited %v while there is memory", took)
	}
	full.Store(true)
	time.Sleep(2 * time.Millisecond)
	if took := wait(little, muchSent-1); took > longUnfolding/4 {
		t.Errorf("who has sent little waited %v", took)
	}
	if took := wait(much, 1); took < longUnfolding/2 || took > 3*longUnfolding {
		t.Errorf("who has sent much waited %v, want a second", took)
	}
	time.AfterFunc(100*time.Millisecond, func() { full.Store(false) })
	if took := wait(much, 1); took < 50*time.Millisecond || took > longUnfolding*3/4 {
		t.Errorf("waited %v, there was memory after 100 ms", took)
	}
	full.Store(true)
	much.sentSince = time.Now().Add(-2 * muchSentIn)
	if took := wait(much, 1); took > longUnfolding/4 {
		t.Errorf("what was sent long ago still counts: %v", took)
	}
	plain := &unfoldingConn{of: u} // HTTP/1 has one request at a time, and it is counted
	if took := wait(plain, 2*muchSent); took > longUnfolding/4 {
		t.Errorf("HTTP/1 waited %v", took)
	}

	if newUnfolding(1<<30).full == nil {
		t.Fatal("the engine does not ask")
	}
	before := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(before)
	held := bytes.Repeat([]byte("x"), 64<<20)
	runtime.GC()
	for _, c := range []struct {
		limit int64
		want  bool
	}{{math.MaxInt64, false}, {16 << 30, false}, {100 << 20, true}} {
		debug.SetMemoryLimit(c.limit)
		if got := memoryIsFull(); got != c.want {
			t.Errorf("64 MB in use, limit %d MB: full is %v", c.limit>>20, got)
		}
	}
	runtime.KeepAlive(held)
}

func TestNobodyWaitsForEverToBeUnfolded(t *testing.T) {
	t.Parallel()
	u, tasks := unfoldingFor(1)
	lost, next := speaker(u), speaker(u)
	lost.take()
	start := time.Now()
	next.take() // the first one never gives back
	if took := time.Since(start); took < longUnfolding/2 || took > 3*longUnfolding {
		t.Fatalf("waited %v for a lost place", took)
	}
	lost.giveBack() // late: not the place of the other
	if taken, _ := u.counts(); taken != 1 {
		t.Fatalf("%d places are taken", taken)
	}
	next.giveBack()
	tasks.Store(1 << 30)
	time.Sleep(2 * time.Millisecond) // what was asked before counts for one
	start = time.Now()
	next.take()
	if took := time.Since(start); took < longUnfolding/2 || took > 3*longUnfolding {
		t.Fatalf("waited %v for tasks", took)
	}
	// Closed while it waits.
	other := speaker(u)
	done := make(chan bool)
	go func() { other.take(); close(done) }()
	eventually(t, "does not wait", func() bool { _, waiting := u.counts(); return waiting == 1 })
	other.close()
	<-done
}

// With a single place many connections are still served, over TLS and without, and in the
// end no place is taken.
func TestUnfoldingServesEverybody(t *testing.T) {
	t.Setenv("HTTP2_CLEARTEXT", "on")
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_, _ = fmt.Fprint(w, len(b))
	})}})
	certPEM, keyPEM := newTestCA(t).issue(t, false, "a.test", "a.test")
	storeCert(t, lab.certs, "a.test", certPEM, keyPEM)
	u := lab.e.capacity.unfolds
	u.mu.Lock()
	u.most = 1
	u.mu.Unlock()
	most := atomic.Int64{}
	var wg sync.WaitGroup
	for i := range 30 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "a.test"}, Protocols: new(http.Protocols)}
			tr.Protocols.SetHTTP2(true)
			base := "https://" + lab.https
			if i%2 == 0 {
				tr.Protocols.SetUnencryptedHTTP2(true)
				base = "http://" + lab.http
			}
			defer tr.CloseIdleConnections()
			for n := range 6 {
				req, _ := http.NewRequest("POST", base+"/", bytes.NewReader(make([]byte, n*30000)))
				req.Host = "a.test"
				req.Header.Set("Content-Type", "application/octet-stream")
				res, err := tr.RoundTrip(req)
				if err != nil {
					t.Error(err)
					return
				}
				b, _ := io.ReadAll(res.Body)
				_ = res.Body.Close()
				if res.ProtoMajor != 2 || res.StatusCode != 200 || !strings.HasSuffix(string(b), fmt.Sprint(n*30000)) {
					t.Errorf("%s %d %s", res.Proto, res.StatusCode, b)
				}
				taken, _ := u.counts()
				most.Store(max(most.Load(), int64(taken)))
			}
		}()
	}
	wg.Wait()
	if most.Load() == 0 {
		t.Error("no connection ever took a place: HTTP/2 is not noticed")
	}
	eventually(t, "a place is still taken", func() bool { taken, waiting := u.counts(); return taken == 0 && waiting == 0 })
	// HTTP/1.1 takes none.
	c, err := net.Dial("tcp", lab.http)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("GET / HTTP/1.1\r\nHost: a.test\r\nX-Half: "))
	time.Sleep(20 * time.Millisecond)
	if taken, _ := u.counts(); taken != 0 {
		t.Error("HTTP/1.1 takes a place")
	}
}

func TestUnfoldingFollowsTheMemory(t *testing.T) {
	for limit, want := range map[int64]int{0: 64, 256 << 20: 4, 1 << 30: 8, 4 << 30: 32, 64 << 30: 64} {
		if got := newUnfolding(limit).most; got != want {
			t.Errorf("%d MB: %d places, want %d", limit>>20, got, want)
		}
	}
}

// In the queue of the ordinary requests large headers kept everybody waiting.
func TestLargeHeadersHaveTheirOwnQueue(t *testing.T) {
	for _, c := range []struct {
		cookies, size int
		query         string
		want          bool
	}{
		{0, 0, "", false},
		{25, 200, "", false}, // a visitor who is signed in to a large platform
		{4, 4000, "", false},
		{14, 4000, "", true}, // as over HTTP/2 for a few bytes
		{130, 20, "", true},
		{0, 0, "q=" + strings.Repeat("a", 20<<10), false},
		{0, 0, "q=" + strings.Repeat("a", 40<<10), true},
	} {
		r, _ := http.NewRequest("GET", "http://a.test/?"+c.query, nil)
		for range c.cookies {
			r.Header.Add("Cookie", "a="+strings.Repeat("b", c.size))
		}
		if got := heavyHeaders(r); got != c.want {
			t.Errorf("%d cookies of %d bytes, %d bytes of arguments: heavy %v, want %v", c.cookies, c.size, len(c.query), got, c.want)
		}
	}

	// The engine really asks: with the only ordinary turn taken such a request is inspected,
	// and with the only heavy one taken it is not.
	for name, c := range map[string]struct {
		take   func(*capacity) *queue
		status int
	}{
		"ordinary": {func(c *capacity) *queue { return &c.turns.normal }, http.StatusOK},
		"heavy":    {func(c *capacity) *queue { return &c.turns.heavy }, http.StatusServiceUnavailable},
	} {
		t.Setenv("MAX_INSPECTIONS", "1")
		t.Setenv("INSPECTION_WAIT_MS", "50")
		t.Setenv("LARGE_BODY_WAIT_SECONDS", "1")
		lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "basic", Origins: []origin{testOrigin(t, func(http.ResponseWriter, *http.Request) {})}})
		q := c.take(lab.e.capacity)
		lab.e.capacity.turns.mu.Lock()
		q.running++
		lab.e.capacity.turns.mu.Unlock()
		var cookies []string
		for i := range 14 {
			cookies = append(cookies, "Cookie", fmt.Sprintf("a%d=%s", i, strings.Repeat("selamat", 500)))
		}
		if got := lab.get("a.test", "/", append(cookies, "User-Agent", browser)...); got != c.status {
			t.Errorf("%s turn taken: %d, want %d", name, got, c.status)
		}
	}
}

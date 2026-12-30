package main

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func poolOf(lab *originLab, domain string) *originPool {
	return lab.e.siteFor(domain).proxy.(*siteProxy).pool
}

// shortTimes makes a round of the health code take a tenth of a second.
func shortTimes(p *originPool) *originPool {
	p.originTimes = originTimes{interval: 100 * time.Millisecond, quick: 50 * time.Millisecond, ejected: 100 * time.Millisecond, forgive: time.Minute, slowStart: 50 * time.Millisecond}
	return p
}

// visitors sends requests from several visitors at once until the time is over and counts
// the answers by status.
func visitors(lab *originLab, host, path string, n int, d time.Duration) map[int]int {
	var mu sync.Mutex
	var wg sync.WaitGroup
	got := map[int]int{}
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: n}, Timeout: patience}
	defer client.CloseIdleConnections()
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
				req, _ := http.NewRequest("GET", "http://"+lab.http+path, nil)
				req.Host = host
				res, err := client.Do(req)
				status := 0
				if err == nil {
					_, _ = io.Copy(io.Discard, res.Body)
					_ = res.Body.Close()
					status = res.StatusCode
				}
				mu.Lock()
				got[status]++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return got
}

// untilOut sends visitors until the second origin of the pool is no longer in use.
func untilOut(t *testing.T, lab *originLab, pool *originPool, host string) {
	t.Helper()
	for end := time.Now().Add(patience); pool.health()[1].Healthy; {
		if time.Now().After(end) {
			t.Fatalf("still in use: %+v", pool.health()[1])
		}
		visitors(lab, host, "/page", 4, 50*time.Millisecond)
	}
}

// roundsIn is how many trials fit into d when the pause before each is longer than the last
// one, and the origin may have gone out up to a round before. A busy machine takes longer for
// the same test, so the limit follows the clock.
func roundsIn(d time.Duration, pause func(round int) time.Duration) (n int) {
	for d += pause(0); d >= pause(n); n++ {
		d -= pause(n)
	}
	return n
}

// An origin that takes connections and never answers must not get its share back because
// its port is open. After the first removal at most one visitor per round waits for it, and
// the rounds become longer.
func TestSilentOriginGetsOneVisitorPerRound(t *testing.T) {
	for name, c := range map[string]struct {
		http2, answersCheck bool
		visitorsTry         bool // else only the health check asks it
	}{"hangs": {false, false, false}, "only / answers": {false, true, true}, "h2c": {true, false, true}} {
		t.Run(name, func(t *testing.T) {
			var asked atomic.Int32
			hang := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("User-Agent") == "Aerish-WAF-Health-Check" {
					if c.http2 {
						t.Error("an HTTP/2 origin was asked for /")
					}
					if c.answersCheck {
						w.WriteHeader(http.StatusNotFound) // any status is a sign of life
						return
					}
				} else {
					asked.Add(1)
				}
				<-r.Context().Done()
			})
			live, silent := testOrigin(t, answer("ok")), testOrigin(t, hang.ServeHTTP)
			if c.http2 {
				silent, _ = grpcOrigin(t, hang)
			}
			lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{live, silent}})
			pool := shortTimes(poolOf(lab, "a.test"))
			pool.responseTimeout = 250 * time.Millisecond // the live one needs a moment too
			untilOut(t, lab, pool, "a.test")
			if cause := pool.health()[1].Cause; cause != "silent" {
				t.Fatalf("the cause is %q", cause)
			}
			if n := asked.Load(); n > originMaxFaults+4 { // four visitors at once
				t.Errorf("%d visitors waited before it was out", n)
			}
			before, began := asked.Load(), time.Now()
			got := visitors(lab, "a.test", "/page", 4, 750*time.Millisecond)
			most := 0
			if c.visitorsTry { // after 0.1, 0.3, 0.7 and 1.5 s
				most = roundsIn(time.Since(began), func(round int) time.Duration { return pool.interval << round })
			}
			if n := int(asked.Load() - before); n > most {
				t.Errorf("%d visitors waited for it, want at most %d", n, most)
			}
			// With its share of the visitors about every second answer would be a 504.
			if got[200] == 0 || got[504]-most > got[200]/4 {
				t.Errorf("answers %v", got)
			}
		})
	}
}

// When a silent origin has recovered it gets visitors again without anybody's help.
func TestSilentOriginComesBack(t *testing.T) {
	var sick atomic.Bool
	var served atomic.Int32
	sick.Store(true)
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if sick.Load() {
			<-r.Context().Done()
			return
		}
		served.Add(1)
		answer("ok")(w, r)
	})
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok")), o}})
	pool := shortTimes(poolOf(lab, "a.test"))
	pool.responseTimeout = 250 * time.Millisecond
	untilOut(t, lab, pool, "a.test")
	sick.Store(false)
	for end := time.Now().Add(20 * time.Second); !pool.health()[1].Healthy; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("it never came back")
		}
		lab.get("a.test", "/")
	}
	served.Store(0)
	if got := visitors(lab, "a.test", "/", 4, 200*time.Millisecond); got[200] == 0 || len(got) != 1 || served.Load() == 0 {
		t.Errorf("answers %v, %d of them from the recovered origin", got, served.Load())
	}
}

func fails(status int, asked *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		w.WriteHeader(status)
	}
}

// A broken server answers fast, so without this it would spoil its share of the answers
// until somebody notices.
func TestOriginFullOfErrorsIsTakenOut(t *testing.T) {
	no := false
	for name, c := range map[string]struct {
		check originHealthCheck
		out   bool
	}{"default": {originHealthCheck{}, true}, "off": {originHealthCheck{EjectErrors: &no}, false}, "with a health check page": {originHealthCheck{Path: "/health"}, true}} {
		t.Run(name, func(t *testing.T) {
			var asked atomic.Int32
			broken := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/health" {
					return // the page that is checked is fine
				}
				fails(503, &asked)(w, r)
			})
			lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok")), broken}, HealthCheck: c.check})
			pool := shortTimes(poolOf(lab, "a.test"))
			if c.out {
				untilOut(t, lab, pool, "a.test")
				if n := asked.Load(); n > ejectAnswers+4 {
					t.Errorf("%d visitors got an error before it was out", n)
				}
			} else {
				visitors(lab, "a.test", "/page", 4, 200*time.Millisecond)
			}
			before, began := asked.Load(), time.Now()
			got := visitors(lab, "a.test", "/page", 4, 600*time.Millisecond)
			errors := int(asked.Load() - before)
			if !c.out {
				if share := errors * 100 / (got[200] + got[503]); share < 40 {
					t.Errorf("%d%% of the answers came from the broken origin, want half", share)
				}
				return
			}
			// Trials after 0.1, 0.3, 0.6 and 1 second, and one that was on its way.
			most := 1 + roundsIn(time.Since(began), func(round int) time.Duration { return pool.ejected * time.Duration(round+1) })
			if errors > most || got[200] == 0 || len(got) > 2 {
				t.Errorf("%d visitors got to the broken origin, answers %v", errors, got)
			}
			h := pool.health()[1]
			if h.Healthy || h.Cause != "errors" || !strings.Contains(h.LastError, "503") {
				t.Errorf("%+v", h)
			}
			var b strings.Builder
			lab.e.writeMetrics(&b)
			if want := `aerish_origin_ejections_total{site="a.test",origin="` + h.Origin + `",reason="errors"} 1`; !strings.Contains(b.String(), want) {
				t.Errorf("no metric %s", want)
			}
		})
	}
}

// When the application itself is broken, or most servers are, nobody is taken out: the
// others would not do better.
func TestErrorsOfTheApplicationKeepAllOrigins(t *testing.T) {
	var asked atomic.Int32
	bad := func() origin { return testOrigin(t, fails(500, &asked)) }
	lab := startOriginLab(t,
		site{Domain: "all.test", Origins: []origin{bad(), bad()}},
		site{Domain: "most.test", Origins: []origin{testOrigin(t, answer("ok")), bad(), bad()}},
		site{Domain: "backup.test", Origins: []origin{bad(), {Scheme: "http", Addr: testOrigin(t, answer("ok")).Addr, IsBackup: true}}})
	for host, most := range map[string]int{"all.test": 0, "most.test": 1, "backup.test": 0} {
		visitors(lab, host, "/", 4, 200*time.Millisecond)
		down := 0
		for _, h := range poolOf(lab, host).health() {
			if !h.Healthy {
				down++
			}
		}
		if down > most {
			t.Errorf("%s: %d origins are out, want at most %d", host, down, most)
		}
	}
}

// After its return an origin gets a tenth of its share first.
func TestReturningOriginStartsSlowly(t *testing.T) {
	pool, err := newOriginPool(site{Domain: "a.test", Origins: []origin{{Addr: "127.0.0.1:1"}, {Addr: "127.0.0.1:2"}}})
	if err != nil {
		t.Fatal(err)
	}
	share := func() (n int) {
		for range 1000 {
			if pool.pick(&visit{}) == pool.origins[1] {
				n++
			}
		}
		return n
	}
	if n := share(); n != 500 {
		t.Errorf("%d of 1000 before", n)
	}
	pool.failed(pool.origins[1], &visit{}, true, 0, context.DeadlineExceeded)
	pool.answered(pool.origins[1], &visit{}, 200)
	if n := share(); n < 50 || n > 150 {
		t.Errorf("%d of 1000 right after the return, want about 100", n)
	}
	pool.origins[1].upAt = time.Now().Add(-pool.slowStart)
	if n := share(); n < 490 || n > 510 {
		t.Errorf("%d of 1000 later", n)
	}
}

// A host that is gone does not refuse connections, it says nothing. Then only a few
// visitors at a time find that out the slow way, and a check notices soon when it is back.
func TestOriginThatIsGoneCostsFewVisitorsTime(t *testing.T) {
	o := testOrigin(t, answer("ok"))
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{o}})
	pool := poolOf(lab, "a.test")
	pool.quick = 100 * time.Millisecond
	var gone atomic.Bool
	var dials atomic.Int32
	gone.Store(true)
	pool.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if gone.Load() {
			dials.Add(1)
			ctx, cancel := context.WithTimeout(ctx, 700*time.Millisecond)
			defer cancel()
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	if s := lab.get("a.test", "/"); s != 504 {
		t.Fatalf("first visitor: %d", s)
	}
	dials.Store(0)
	var wg sync.WaitGroup
	var refused, waited atomic.Int32
	for range 100 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch s, _, h := lab.do("GET", "a.test", "/", nil); {
			case s == 503 && h.Get("Retry-After") == "5":
				refused.Add(1)
			case s == 504 && h.Get("Retry-After") == "5":
				waited.Add(1)
			default:
				t.Errorf("answer %d %v", s, h)
			}
		}()
	}
	wg.Wait()
	// Two turns of eight at the very most, should this machine need so long for a hundred requests.
	if waited.Load() < 1 || waited.Load() > 2*originTries {
		t.Errorf("%d visitors waited, %d were sent away", waited.Load(), refused.Load())
	}
	gone.Store(false)
	start := time.Now()
	for !pool.health()[0].Healthy {
		if time.Since(start) > 10*time.Second {
			t.Fatal("nobody noticed that it is back")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s := lab.get("a.test", "/"); s != 200 {
		t.Errorf("after the return: %d", s)
	}
}

// One address that makes the application crash must not reach every server.
func TestCrashingRequestReachesTwoOriginsAtMost(t *testing.T) {
	var crashed atomic.Int32
	crash := func() origin {
		return testOrigin(t, func(w http.ResponseWriter, _ *http.Request) { crashed.Add(1); hijackClose(w) })
	}
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{crash(), crash(), crash(), crash()}})
	s, _, h := lab.do("GET", "a.test", "/crash", nil)
	if s != 502 || crashed.Load() != 2 {
		t.Errorf("status %d, %d servers saw it", s, crashed.Load())
	}
	if h.Get("Retry-After") != "5" {
		t.Errorf("Retry-After %q", h.Get("Retry-After"))
	}
}

// "Up again" has to mean that a request can be sent, not only that a port is open.
func TestCheckOfTLSOriginLooksAtItsCertificate(t *testing.T) {
	srv := httptest.NewUnstartedServer(answer("ok"))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	for _, verify := range []bool{true, false} {
		pool, err := newOriginPool(site{Domain: "a.test", Origins: []origin{originEntry(srv.URL)}, OriginOptions: originOptions{TLSVerify: &verify}})
		if err != nil {
			t.Fatal(err)
		}
		if err := pool.check(pool.origins[0], false, 5*time.Second); (err == nil) == verify {
			t.Errorf("verify %v: %v", verify, err)
		}
	}
}

// The site decides for its routes, which can say otherwise.
func TestRoutesInheritEjectErrors(t *testing.T) {
	yes, no := true, false
	at := []origin{{Addr: "127.0.0.1:1"}}
	proxy, err := buildRoutedProxy(site{Domain: "a.test", HealthCheck: originHealthCheck{EjectErrors: &no}, Routes: []siteRoute{
		{Path: "/a", Origins: at}, {Path: "/b", Origins: at, HealthCheck: originHealthCheck{EjectErrors: &yes}},
		{Path: "/c", Backends: []routeBackend{{Weight: 1, Origins: at}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []bool{false, true, false} {
		if got := proxy.routes[i].split.backends[0].proxy.pool.ejectErrors; got != want {
			t.Errorf("route %d: %v", i, got)
		}
	}
}

// "Nobody can connect" ends with the first visitor who can, also when the page of the health
// check does not work: with one origin the site was open all the same, for all visitors.
func TestVisitorsAreNotSentAwayFromAnOriginThatTakesThem(t *testing.T) {
	for page, h := range map[string]http.HandlerFunc{
		"fails": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) },
		"hangs": func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
	} {
		t.Run("the page "+page, func(t *testing.T) {
			lab := startOriginLab(t, site{Domain: "a.test", HealthCheck: originHealthCheck{Path: "/health"}, Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/health" {
					h(w, r)
					return
				}
				time.Sleep(50 * time.Millisecond) // so that the visitors are there at the same time
				answer("ok")(w, r)
			})}})
			pool := shortTimes(poolOf(lab, "a.test"))
			pool.failed(pool.origins[0], &visit{}, true, time.Second, context.DeadlineExceeded)
			if got := pool.health()[0].Cause; got != "unreachable" {
				t.Fatalf("cause %q; this test checks nothing", got)
			}
			if s := lab.get("a.test", "/"); s != 200 {
				t.Fatalf("the first visitor got %d", s)
			}
			time.Sleep(3 * pool.interval)
			var wg sync.WaitGroup
			for range 5 * originTries {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if s := lab.get("a.test", "/"); s != 200 {
						t.Errorf("a visitor got %d from an origin that answers", s)
					}
				}()
			}
			wg.Wait()
			if h := pool.health()[0]; h.Healthy || h.Cause != "check" {
				t.Errorf("only the page may bring it back: %+v", h)
			}
		})
	}
}

// An answer to a question from before the fall says nothing about how a silent origin is now.
func TestLateAnswerDoesNotBringASilentOriginBack(t *testing.T) {
	pool, err := newOriginPool(site{Domain: "a.test", Origins: []origin{{Addr: "127.0.0.1:1"}, {Addr: "127.0.0.1:2"}}})
	if err != nil {
		t.Fatal(err)
	}
	o := pool.origins[0]
	for range originMaxFaults {
		pool.failed(o, &visit{}, false, time.Second, errOriginTimeout)
	}
	if pool.answered(o, &visit{}, 200); !o.down {
		t.Error("the late answer brought it back")
	}
	o.trying++
	if pool.answered(o, &visit{waiting: true}, 200); o.down || o.trying != 0 {
		t.Errorf("a new answer did not bring it back, %d on their way", o.trying)
	}
}

// The visitor who tries an origin may have started a call that lasts for hours before the
// first answer (gRPC in both directions, response_timeout 0). Others get their turn meanwhile.
func TestLongCallDoesNotKeepAnOriginOut(t *testing.T) {
	pool, err := newOriginPool(site{Domain: "a.test", Origins: []origin{{Addr: "127.0.0.1:1"}, {Addr: "127.0.0.1:2"}}})
	if err != nil {
		t.Fatal(err)
	}
	shortTimes(pool).responseTimeout = 50 * time.Millisecond
	o := pool.origins[1]
	pool.mu.Lock()
	pool.takeOut(o, causeErrors)
	pool.mu.Unlock()
	trial := func() bool {
		for range 4 {
			if v := (&visit{}); pool.pick(v) == o {
				return v.trial
			}
		}
		return false
	}
	time.Sleep(pool.ejected + 10*time.Millisecond)
	if !trial() {
		t.Fatal("nobody may try it")
	}
	if trial() {
		t.Error("two visitors at the same time")
	}
	time.Sleep(pool.interval + pool.responseTimeout + 10*time.Millisecond)
	if !trial() {
		t.Error("the call that goes on keeps everybody else away")
	}
}

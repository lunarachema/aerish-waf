package main

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// slowRedis stands between the engine and Redis, makes answers late and counts questions.
type slowRedis struct {
	addr      string
	delay     atomic.Int64
	questions atomic.Int64
	gone      atomic.Bool // connections break off
}

func newSlowRedis(t *testing.T, port string) *slowRedis {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &slowRedis{addr: l.Addr().String()}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				s, err := net.Dial("tcp", "127.0.0.1:"+port)
				if err != nil {
					return
				}
				defer s.Close()
				go func() {
					defer s.Close()
					buf := make([]byte, 64<<10)
					for {
						n, err := c.Read(buf)
						if err != nil || p.gone.Load() {
							return
						}
						p.questions.Add(1)
						if _, err = s.Write(buf[:n]); err != nil {
							return
						}
					}
				}()
				buf := make([]byte, 64<<10)
				for {
					n, err := s.Read(buf)
					if err != nil {
						return
					}
					time.Sleep(time.Duration(p.delay.Load()))
					if _, err = c.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
	return p
}

// redisLab is an engine whose limits are counted in Redis.
func redisLab(t *testing.T, addr string, sites ...site) (*originLab, *redisHealth) {
	t.Helper()
	t.Setenv("RATE_LIMIT_REDIS_URL", "redis://"+addr+"/0")
	t.Setenv("HTTP_TRUSTED_PROXIES", "127.0.0.1")
	lab := startOriginLab(t, sites...)
	h := lab.e.sharedLimits()
	for end := time.Now().Add(15 * time.Second); !h.status().Up; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("Redis did not answer")
		}
		_, _ = lab.e.rates.Allow("probe", "x", 1, 1)
	}
	return lab, h
}

func threeLimits(t *testing.T) site {
	rule := func(path string) rateRule {
		return rateRule{ID: path, Enabled: true, Path: path, Key: "ip", Requests: 100000, Period: 60}
	}
	return site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok"))}, RateLimit: rateLimitCfg{Enabled: true, Rate: 100000}, RateRules: []rateRule{rule("/"), rule("/login")}}
}

// All limits of a request are one question.
func TestLimitsAreOneQuestionToRedis(t *testing.T) {
	port, _ := startRedis(t)
	proxy := newSlowRedis(t, port)
	lab, _ := redisLab(t, proxy.addr, threeLimits(t))
	lab.get("a.test", "/login")
	time.Sleep(100 * time.Millisecond) // new connections introduce themselves
	before := proxy.questions.Load()
	for range 10 {
		if s := lab.get("a.test", "/login"); s != 200 {
			t.Fatal(s)
		}
	}
	if n := proxy.questions.Load() - before; n != 10 {
		t.Errorf("10 requests with 3 limits needed %d questions", n)
	}
}

// A Redis that is slow but answers does not slow down the visitors for long, somebody is
// told, and it is used again when it is fast.
func TestSlowRedisIsLeftAlone(t *testing.T) {
	port, _ := startRedis(t)
	proxy := newSlowRedis(t, port)
	lab, h := redisLab(t, proxy.addr, threeLimits(t))
	h.mu.Lock()
	h.slowFor, h.pause = 400*time.Millisecond, 400*time.Millisecond
	h.mu.Unlock()
	proxy.delay.Store(int64(80 * time.Millisecond))
	round := func(d time.Duration) time.Duration {
		var mu sync.Mutex
		var took []time.Duration
		var wg sync.WaitGroup
		for range 10 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
					start := time.Now()
					lab.get("a.test", "/login")
					mu.Lock()
					took = append(took, time.Since(start))
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		slices.Sort(took)
		return took[len(took)/2]
	}
	round(1200 * time.Millisecond)
	if p50 := round(1200 * time.Millisecond); p50 > 25*time.Millisecond {
		t.Errorf("half of the requests take longer than %s", p50)
	}
	if st := lab.e.status().SharedLimits; st == nil || st.Up || !strings.Contains(st.LastError, "answers take") || st.Fallbacks == 0 {
		t.Errorf("status: %+v", st)
	}
	metrics := func() string {
		var b strings.Builder
		lab.e.writeMetrics(&b)
		return b.String()
	}
	if m := metrics(); !strings.Contains(m, "\naerish_shared_limits_up 0\n") || !strings.Contains(m, "\naerish_shared_limits_seconds_count ") || strings.Contains(m, "\naerish_shared_limits_fallback_total 0\n") {
		t.Errorf("metrics:\n%s", m)
	}
	proxy.delay.Store(0)
	round(900 * time.Millisecond)
	if st := lab.e.status().SharedLimits; !st.Up || st.LastError != "" {
		t.Errorf("after the trouble: %+v", st)
	}
	if !strings.Contains(metrics(), "\naerish_shared_limits_up 1\n") {
		t.Error("the metric stays at 0")
	}
}

func TestEngineWithoutRedisSaysNothingAboutIt(t *testing.T) {
	lab := startOriginLab(t)
	var b strings.Builder
	lab.e.writeMetrics(&b)
	if lab.e.status().SharedLimits != nil || strings.Contains(b.String(), "shared_limits") {
		t.Error("state of a Redis that is not configured")
	}
}

func TestRedisHealth(t *testing.T) {
	now := time.Now()
	h := newRedisHealth(100 * time.Millisecond)
	at := func(d time.Duration) time.Time { return now.Add(d) }
	ask := func(d, took time.Duration, err error) (asked bool, problem string) {
		if !h.admit(at(d)) {
			return false, ""
		}
		return true, h.done(at(d), took, err)
	}
	// A few slow answers are no trouble.
	for i := range 20 {
		ask(time.Duration(i)*time.Second, time.Duration(1+i%3*15)*time.Millisecond, nil)
	}
	if h.down {
		t.Fatal("down although the average is fine")
	}
	for i := 200; !h.down; i++ {
		_, problem := ask(time.Duration(i)*100*time.Millisecond, 80*time.Millisecond, nil)
		if (problem != "") != h.down || h.down && i < 250 || i > 255 {
			t.Fatalf("after %d00 ms: %q, down %v", i-200, problem, h.down)
		}
		if h.down {
			now = at(time.Duration(i) * 100 * time.Millisecond)
		}
	}
	if asked, _ := ask(4900*time.Millisecond, 0, nil); asked {
		t.Error("asked during the pause")
	}
	if !h.admit(at(5*time.Second)) || h.admit(at(5*time.Second)) {
		t.Error("after the pause exactly one request tries")
	}
	if p := h.done(at(5080*time.Millisecond), 80*time.Millisecond, nil); p == "" || h.admit(at(10*time.Second)) {
		t.Error("a slow answer ends the pause")
	}
	if asked, _ := ask(11*time.Second, time.Millisecond, nil); !asked || h.down || !h.admit(at(11*time.Second)) {
		t.Error("a quick answer does not end the pause")
	}
	if _, p := ask(12*time.Second, time.Millisecond, errors.New("gone")); p != "gone" || h.admit(at(12*time.Second)) {
		t.Error("an error does not start a pause")
	}
	// Whoever gives Redis half a second has it far away.
	if far := newRedisHealth(500 * time.Millisecond); far.slow != 100*time.Millisecond {
		t.Errorf("slow from %s", far.slow)
	}
}

// The limit of the site comes first: what it refuses does not use up the limits of pages.
func TestRefusedRequestDoesNotCountForThePage(t *testing.T) {
	port, _ := startRedis(t)
	store, err := newRedisRateStore("redis://127.0.0.1:"+port+"/0", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	for name, shared := range map[string]sharedRateStore{"local": nil, "Redis": store} {
		for _, key := range []string{"ip", "arg"} { // with arg the body is read, but only after the limit of the site
			s := site{Domain: name + key + ".test", RateLimit: rateLimitCfg{Enabled: true, Rate: 1, Burst: 2}, RateRules: []rateRule{
				{ID: "1", Enabled: true, Path: "/", Key: key, KeyName: "user", Requests: 5, Period: 3600},
				{ID: "2", Enabled: true, Path: "/", Key: "ip", Requests: 2, Period: 3600, Action: "monitor"},
			}}
			sh := &siteHandler{rateLimit: newLimiter(s, shared, ignoreReport), rateRules: compileRateRules(s, shared, ignoreReport)}
			var got []string
			for range 6 {
				r := request("POST", "/", "user=x", "Content-Type", "application/x-www-form-urlencoded")
				body := &countingBody{Reader: r.Body}
				r.Body = body
				no, observed := sh.checkLimits(r, visitorIP)
				switch {
				case no != nil && no.ruleID != "":
					got = append(got, "page")
				case no != nil:
					got = append(got, "site")
					if body.reads != 0 {
						t.Errorf("%s, %s: the body was read for a refused request", name, key)
					}
				case observed != nil:
					got = append(got, "seen "+observed.ruleID)
				default:
					got = append(got, "ok")
				}
			}
			if want := []string{"ok", "ok", "seen rate:2", "site", "site", "site"}; !slices.Equal(got, want) {
				t.Errorf("%s, %s: %v, want %v", name, key, got, want)
			}
			sh.rateLimit = nil
			got = nil
			for range 4 {
				no, _ := sh.checkLimits(request("POST", "/", "user=x", "Content-Type", "application/x-www-form-urlencoded"), visitorIP)
				got = append(got, itoa(map[bool]int{true: 1}[no != nil]))
			}
			if strings.Join(got, "") != "0011" {
				t.Errorf("%s, %s: the page counted refused requests: %v", name, key, got)
			}
		}
	}
}

type countingBody struct {
	io.Reader
	reads int
}

func (b *countingBody) Read(p []byte) (int, error) { b.reads++; return b.Reader.Read(p) }
func (b *countingBody) Close() error               { return nil }

// A Redis cluster refuses questions about several keys. Its limits worked before and still do.
func TestLimitsInARedisCluster(t *testing.T) {
	port, _ := startRedis(t, "--cluster-enabled", "yes", "--cluster-config-file", filepath.Join(t.TempDir(), "nodes.conf"))
	store, err := newRedisRateStore("redis://127.0.0.1:"+port+"/0", "", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.health.pause = 50 * time.Millisecond
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if store.client.Do(context.Background(), "CLUSTER", "ADDSLOTSRANGE", 0, 16383).Err() == nil {
			break
		}
	}
	counts := func() []rateCount {
		return []rateCount{{namespace: "s", key: "a", rate: 0.001, capacity: 2}, {namespace: "p", key: "b", limit: 1, period: time.Hour}, {namespace: "p", key: "c", limit: 9, period: time.Hour}}
	}
	var last []bool
	for end := time.Now().Add(15 * time.Second); last == nil && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		last, _ = store.takeAll(counts(), 1)
	}
	if !slices.Equal(last, []bool{true, true, true}) || !store.oneByOne.Load() {
		t.Fatalf("first: %v, %+v", last, store.health.status())
	}
	if last, _ = store.takeAll(counts(), 1); !slices.Equal(last, []bool{true, false, true}) {
		t.Errorf("second: %v", last)
	}
	if last, _ = store.takeAll(counts(), 1); !slices.Equal(last, []bool{false, true, true}) {
		t.Errorf("third: %v", last)
	}
}

// Nobody has to visit a site with limits for /status to be true, for example when Redis
// starts after the engine.
func TestRedisIsFoundAgainWithoutVisitors(t *testing.T) {
	port, _ := startRedis(t)
	proxy := newSlowRedis(t, port)
	proxy.gone.Store(true)
	t.Setenv("RATE_LIMIT_REDIS_URL", "redis://"+proxy.addr+"/0")
	lab := startOriginLab(t)
	h := lab.e.sharedLimits()
	if h.status().Up {
		t.Fatal("up without a Redis; this test checks nothing")
	}
	h.mu.Lock()
	h.pause, h.tryAt = 100*time.Millisecond, time.Now()
	h.mu.Unlock()
	proxy.gone.Store(false)
	for end := time.Now().Add(3 * banRefresh); !h.status().Up; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still %+v", h.status())
		}
	}
}

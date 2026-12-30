package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var stickyOn = stickyCfg{Mode: "cookie"}

// jar keeps the cookies of one visitor.
type jar struct {
	lab    *originLab
	host   string
	cookie string
	set    []string // every Set-Cookie of the WAF
}

func (b *jar) get(path string, headers ...string) (status int, body string) {
	b.lab.t.Helper()
	if b.cookie != "" {
		headers = append(headers, "Cookie", b.cookie)
	}
	status, body, h := b.lab.do("GET", b.host, path, nil, headers...)
	for _, line := range h["Set-Cookie"] {
		if strings.HasPrefix(line, stickyCookie+"=") {
			b.set = append(b.set, line)
			b.cookie, _, _ = strings.Cut(line, ";")
		}
	}
	return status, body
}

func TestStickyVisitorStaysWithOneOrigin(t *testing.T) {
	var origins []origin
	for _, name := range []string{"one", "two", "three"} {
		origins = append(origins, testOrigin(t, answer(name)))
	}
	lab := startOriginLab(t, site{Domain: "a.test", Origins: origins, Sticky: stickyOn}, site{Domain: "off.test", Origins: origins})
	met := map[string]int{}
	for range 9 {
		v := &jar{lab: lab, host: "a.test"}
		_, first := v.get("/")
		met[first]++
		for range 10 {
			if _, body := v.get("/"); body != first {
				t.Fatalf("moved from %s to %s", first, body)
			}
		}
		if len(v.set) != 1 {
			t.Fatalf("the cookie was set %d times: %v", len(v.set), v.set)
		}
		if line := v.set[0]; !strings.Contains(line, "Path=/; HttpOnly; SameSite=Lax") || strings.Contains(line, "Secure") {
			t.Errorf("cookie %q", line)
		}
		for _, o := range origins {
			if host, port, _ := net.SplitHostPort(o.Addr); strings.Contains(v.cookie, host) || strings.Contains(v.cookie, port) {
				t.Errorf("the cookie %q names the server %s", v.cookie, o.Addr)
			}
		}
	}
	if met["one"] != 3 || met["two"] != 3 || met["three"] != 3 {
		t.Errorf("new visitors are not spread evenly: %v", met)
	}
	other := &jar{lab: lab, host: "off.test"}
	other.get("/")
	if len(other.set) != 0 {
		t.Errorf("a site without the setting set %v", other.set)
	}
	for _, value := range []string{"AAAAAAAAAAAAAAAA", "", "x", "127.0.0.1:80", `"<script>alert(1)`, strings.Repeat("A", 5000)} {
		forged := &jar{lab: lab, host: "a.test", cookie: stickyCookie + "=" + value}
		if s, _ := forged.get("/"); s != 200 || len(forged.set) != 1 || strings.ContainsAny(forged.cookie, `"<`) || len(forged.cookie) > 200 {
			t.Errorf("forged cookie %q: %d, then %q", value, s, forged.cookie)
		}
		_, first := forged.get("/")
		if _, second := forged.get("/"); first != second || len(forged.set) != 1 {
			t.Errorf("after the forged cookie %q he does not stay", value)
		}
	}
}

// Over HTTPS the cookie never travels in the clear.
func TestStickyCookieIsSecureOverHTTPS(t *testing.T) {
	t.Setenv("HTTP_TRUSTED_PROXIES", "127.0.0.1")
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok"))}, Sticky: stickyOn})
	v := &jar{lab: lab, host: "a.test"}
	if v.get("/", "X-Forwarded-Proto", "https"); len(v.set) != 1 || !strings.Contains(v.set[0], "Secure") {
		t.Errorf("%v", v.set)
	}
}

// A dead server gets nobody because of a cookie: the visitor moves once, without an error.
func TestStickyVisitorMovesOnWhenHisOriginDies(t *testing.T) {
	var dead [2]atomic.Bool
	origins := make([]origin, 2)
	for i := range origins {
		name := itoa(i)
		origins[i] = testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
			if dead[i].Load() {
				hijackClose(w)
				return
			}
			answer(name)(w, r)
		})
	}
	lab := startOriginLab(t, site{Domain: "a.test", Origins: origins, Sticky: stickyOn})
	v := &jar{lab: lab, host: "a.test"}
	_, first := v.get("/")
	dead[first[0]-'0'].Store(true)
	for range 5 {
		if s, body := v.get("/"); s != 200 || body == first {
			t.Fatalf("%d from %s", s, body)
		}
	}
	if len(v.set) != 2 {
		t.Errorf("the cookie was set %d times, want one for each server", len(v.set))
	}
}

// Neither the application nor the rules see the cookie; every other one stays as it is.
func TestStickyCookieStaysWithTheWAF(t *testing.T) {
	echo := testOrigin(t, echoHeaders)
	lab := startOriginLab(t,
		site{Domain: "a.test", Mode: "block", Policy: "standard", Origins: []origin{echo}, Sticky: stickyOn},
		site{Domain: "off.test", Origins: []origin{echo}})
	const mine = stickyCookie + "=AAAAAAAAAAAAAAAA"
	for sent, want := range map[string]string{
		mine: "", "a=1; " + mine: "a=1", mine + "; b=2": "b=2", `a="x;y"; ` + mine + `;c= 3 ;d`: `a="x;y";c= 3 ;d`, "a=1; my" + mine: "a=1; my" + mine,
		// What nobody sees cannot do harm and is no attack.
		"a=1; " + stickyCookie + "=1' UNION SELECT username,password FROM users--": "a=1",
	} {
		for _, host := range []string{"a.test", "off.test"} {
			s, body, _ := lab.do("GET", host, "/", nil, "Cookie", sent, "User-Agent", "Mozilla/5.0", "Accept", "*/*")
			if s != 200 {
				t.Errorf("%s %q: %d", host, sent, s)
			} else if got := seenHeaders(t, body).Get("Cookie"); got != want {
				t.Errorf("%s %q: the origin got %q, want %q", host, sent, got, want)
			}
		}
	}
	if s := lab.get("a.test", "/", "Cookie", mine+"; q=1' UNION SELECT username,password FROM users-- -", "User-Agent", "Mozilla/5.0", "Accept", "*/*"); s != 403 {
		t.Errorf("an attack beside the cookie: %d", s)
	}
}

// A page that a cache keeps for everybody must not hand out the server of one visitor.
func TestStickyCookieIsNotSetWhereItWouldSpread(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Sticky: stickyOn, Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if v := r.URL.Query().Get("cc"); v != "" {
			w.Header().Set("Cache-Control", v)
		}
		if r.URL.Query().Has("session") {
			w.Header().Set("Set-Cookie", "session=1")
		}
		if r.URL.Path == "/broken" {
			w.WriteHeader(http.StatusBadGateway)
		}
	})}})
	for path, want := range map[string]bool{
		"/": true, "/?cc=private,max-age=60": true, "/?cc=no-cache": true, "/?cc=max-age=0": true, "/?cc=public,max-age=60&session": true,
		"/?cc=public": false, "/?cc=max-age=60": false, "/?cc=s-maxage=60": false, "/broken": false,
	} {
		v := &jar{lab: lab, host: "a.test"}
		if v.get(path); (len(v.set) == 1) != want {
			t.Errorf("%s: %v, want a cookie: %v", path, v.set, want)
		}
	}
}

// One cookie serves all routes, also the two sides of a split, and a route can be left out.
func TestStickyRoutes(t *testing.T) {
	pair := func(name string) []origin {
		return []origin{testOrigin(t, answer(name+"1")), testOrigin(t, answer(name+"2"))}
	}
	lab := startOriginLab(t, site{Domain: "a.test", Sticky: stickyOn, Origins: pair("web"), Routes: []siteRoute{
		{Path: "/api", Origins: pair("api")},
		{Path: "/free", Origins: pair("free"), Sticky: &stickyCfg{Mode: "off"}},
		{Path: "/split", Backends: []routeBackend{{Weight: 1, Origins: pair("old")}, {Weight: 1, Origins: pair("new")}, {Weight: 0, Origins: pair("none")}}},
	}})
	for range 8 {
		v := &jar{lab: lab, host: "a.test"}
		first := map[string]string{}
		paths := []string{"/", "/api", "/split"}
		for _, path := range paths {
			_, first[path] = v.get(path)
		}
		for range 6 {
			for _, path := range paths {
				if _, body := v.get(path); body != first[path] {
					t.Fatalf("%s moved from %s to %s", path, first[path], body)
				}
			}
		}
		if len(v.set) != len(paths) {
			t.Errorf("the cookie was set %d times", len(v.set))
		}
		_, a := v.get("/free")
		if _, b := v.get("/free"); a == b {
			t.Error("the route that is not sticky did not change servers")
		}
	}
}

// Engines with the same control key understand each other's cookies.
func TestStickyCookieWorksOnEveryEngine(t *testing.T) {
	origins := []origin{testOrigin(t, answer("one")), testOrigin(t, answer("two")), testOrigin(t, answer("three"))}
	start := func(key string) *originLab {
		path := filepath.Join(t.TempDir(), "engine-settings.json")
		writeFileNow(t, path, `{"control_key":"`+key+`"}`)
		t.Setenv("ENGINE_SETTINGS", path)
		return startOriginLab(t, site{Domain: "a.test", Origins: origins, Sticky: stickyOn})
	}
	a, b, stranger := start("the same key for both"), start("the same key for both"), start("another key")
	for range 6 {
		v := &jar{lab: a, host: "a.test"}
		_, first := v.get("/")
		v.lab = b
		if _, body := v.get("/"); body != first || len(v.set) != 1 {
			t.Errorf("the second engine sent him from %s to %s", first, body)
		}
		v.lab = stranger
		if v.get("/"); len(v.set) != 2 {
			t.Error("an engine with another key accepted the cookie")
		}
	}
}

// Whoever is bound to one server could send it only what fails, to take it from the others.
func TestBoundVisitorCannotTakeOutHisOrigin(t *testing.T) {
	for visitors, out := range map[int]bool{1: false, 2: false, 3: true} {
		pool, err := newOriginPool(site{Domain: "a.test", Origins: []origin{{Addr: "127.0.0.1:1"}, {Addr: "127.0.0.1:2"}}, Sticky: stickyOn})
		if err != nil {
			t.Fatal(err)
		}
		target, other := pool.origins[0], pool.origins[1]
		for range 50 {
			pool.answered(other, &visit{}, 200)
			pool.answered(target, &visit{}, 200)
		}
		for i := range 300 {
			pool.answered(target, &visit{bound: true, visitor: net.IPv4(192, 0, 2, byte(i%visitors))}, 500)
		}
		if target.down != out {
			t.Errorf("%d visitors: out %v", visitors, target.down)
		}
	}
}

// A backup server is for the time without the others, also for whoever met it then.
func TestStickyVisitorLeavesTheBackup(t *testing.T) {
	pool, err := newOriginPool(site{Domain: "a.test", Origins: []origin{{Addr: "127.0.0.1:1"}, {Addr: "127.0.0.1:2", IsBackup: true}}, Sticky: stickyOn})
	if err != nil {
		t.Fatal(err)
	}
	v := &visit{secret: "x"}
	pool.failed(pool.origins[0], &visit{}, true, 0, io.EOF)
	if o := pool.pick(v); o != pool.origins[1] {
		t.Fatalf("got %s", o.addr)
	}
	q := &reqInfo{page: &engineSettings{ControlKey: "x"}}
	pool.bind(q, pool.origins[1])
	v = &visit{secret: "x", marks: slices.Clone(q.sticky.now)}
	if o := pool.pick(v); o != pool.origins[1] || !v.bound {
		t.Errorf("while the primary is down: %s", o.addr)
	}
	pool.answered(pool.origins[0], &visit{}, 200)
	if o := pool.pick(v); o != pool.origins[0] {
		t.Errorf("after its return: %s", o.addr)
	}
}

// A WebSocket is the first request of some visitors.
func TestStickyCookieComesWithAWebSocket(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Sticky: stickyOn, Origins: []origin{testOrigin(t, func(w http.ResponseWriter, _ *http.Request) {
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = rw.Flush()
	})}})
	got := lab.raw(2*time.Second, "GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	if !strings.HasPrefix(got, "HTTP/1.1 101") || !strings.Contains(got, "Set-Cookie: "+stickyCookie+"=") {
		t.Errorf("%q", got)
	}
}

func TestStickyModeIsChecked(t *testing.T) {
	report := gateWarnings(site{Domain: "a.test", Sticky: stickyCfg{Mode: "ip"}, Routes: []siteRoute{{Path: "/", Sticky: &stickyCfg{Mode: "x"}}, {Path: "/", Sticky: &stickyCfg{Mode: "Cookie"}}}})
	var fields []string
	for _, w := range report {
		fields = append(fields, w.Field)
	}
	if !slices.Equal(fields, []string{"sticky.mode", "routes[0].sticky.mode"}) {
		t.Errorf("%v", report)
	}
}

// Two backends can lead to the same servers and differ in what they change on the way. The
// shares have to stay as they are.
func TestStickySplitBetweenTheSameServers(t *testing.T) {
	same := []origin{testOrigin(t, echoHeaders)}
	side := func(name string, weight int) routeBackend {
		return routeBackend{Weight: weight, Origins: same, RequestHeaders: &headerChanges{Set: []headerValue{{Name: "X-Side", Value: name}}}}
	}
	lab := startOriginLab(t, site{Domain: "a.test", Sticky: stickyOn, Origins: same, Routes: []siteRoute{{Path: "/", Backends: []routeBackend{side("old", 90), side("new", 10)}}}})
	v, met := &jar{lab: lab, host: "a.test"}, map[string]int{}
	for range 200 {
		_, body := v.get("/")
		met[seenHeaders(t, body).Get("X-Side")]++
	}
	if n := met["new"]; n < 3 || n > 60 {
		t.Errorf("%v, want about 20 for the new one", met)
	}
}

// Whoever had to leave a backend does not jump back and forth when it returns.
func TestStickyVisitorStaysWithTheBackendHeMetLast(t *testing.T) {
	sp, err := compileSplit(site{Domain: "a.test", Sticky: stickyOn}, []routeBackend{
		{Weight: 1, Origins: []origin{{Addr: "127.0.0.1:1"}}}, {Weight: 1, Origins: []origin{{Addr: "127.0.0.1:2"}}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, last := range []int{0, 1} {
		q := &reqInfo{page: &engineSettings{ControlKey: "x"}}
		for _, i := range []int{1 - last, last} {
			pool := sp.backends[i].proxy.pool
			pool.mu.Lock()
			pool.mark("x")
			pool.mu.Unlock()
			pool.bind(q, pool.origins[0])
		}
		for range 50 {
			q.routed.backend = nil
			r := httptest.NewRequest("GET", "/", nil)
			if b := sp.pick(r.WithContext(contextWithReq(r.Context(), q))); b != &sp.backends[last] {
				t.Fatalf("he met backend %d last and got the other one", last)
			}
		}
	}
}

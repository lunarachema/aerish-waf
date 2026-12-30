package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// cacheLab is a site whose cache is on, and an origin that counts.
type cacheLab struct {
	*originLab
	asked atomic.Int64
	mu    sync.Mutex
	next  http.HandlerFunc
}

const forAll = "public, max-age=100"

func caching(paths ...string) cacheCfg { return cacheCfg{Enabled: true, Paths: paths} }

func newCacheLab(t *testing.T, h http.HandlerFunc, change ...func(*site)) *cacheLab {
	t.Helper()
	l := &cacheLab{next: h}
	s := site{Domain: "a.test", Aliases: []string{"b.test"}, Cache: caching("/a/"), Origins: []origin{testOrigin(t, l.serve)}}
	for _, c := range change {
		c(&s)
	}
	l.originLab = startOriginLab(t, s)
	return l
}

func (l *cacheLab) serve(w http.ResponseWriter, r *http.Request) {
	l.asked.Add(1)
	l.mu.Lock()
	h := l.next
	l.mu.Unlock()
	h(w, r)
}

func (l *cacheLab) answerWith(h http.HandlerFunc) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.next = h
}

func (l *cacheLab) store() *answerCache { return l.e.builder.answers }

// older makes everything that is kept d older.
func (l *cacheLab) older(d time.Duration) {
	s := l.store()
	s.mu.Lock()
	defer s.mu.Unlock()
	for e := s.recent.Front(); e != nil; e = e.Next() {
		a := e.Value.(*keptAnswer)
		a.sent = a.sent.Add(-d)
		if !a.failed.IsZero() {
			a.failed = a.failed.Add(-d)
		}
	}
}

// ask sends a GET and returns the state of the cache, the body and the headers.
func (l *cacheLab) ask(path string, headers ...string) (state, body string, h http.Header) {
	l.t.Helper()
	_, body, h = l.do("GET", "a.test", path, nil, headers...)
	return h.Get(cacheHeader), body, h
}

func (l *cacheLab) counts(want int64, what string) {
	l.t.Helper()
	if got := l.asked.Swap(0); got != want {
		l.t.Errorf("%s: the origin was asked %d times, want %d", what, got, want)
	}
}

// giving answers with a script; the lines are further headers.
func giving(kind, control, body string, lines ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header()["Content-Type"] = nil
		if kind != "" {
			w.Header().Set("Content-Type", kind)
		}
		if control != "" {
			w.Header().Set("Cache-Control", control)
		}
		for _, line := range lines {
			name, value, _ := strings.Cut(line, ": ")
			w.Header().Add(name, value)
		}
		_, _ = io.WriteString(w, body)
	}
}

func TestCacheAnswersFromMemory(t *testing.T) {
	l := newCacheLab(t, giving("text/css", forAll, "body{}", "Age: 7", "X-App: 1", "Connection: X-Hop", "X-Hop: 1"))
	state, body, h := l.ask("/a/x.css")
	if state != "miss" || body != "body{}" || h.Get("Age") != "7" {
		t.Errorf("first: %s %q %v", state, body, h)
	}
	l.older(20 * time.Second)
	state, body, h = l.ask("/a/x.css")
	if age, _ := strconv.Atoi(h.Get("Age")); state != "hit" || body != "body{}" || age < 27 || age > 30 || h.Get("X-App") != "1" || h.Get("Content-Length") != "6" ||
		h.Get("Content-Type") != "text/css" || h.Get("X-Hop") != "" || h.Get("Cache-Control") != forAll {
		t.Errorf("second: %s %q %v", state, body, h)
	}
	l.counts(1, "two visits")
	l.older(74 * time.Second)
	if state, _, _ = l.ask("/a/x.css"); state != "miss" {
		t.Errorf("after 100 seconds, 7 of them before it came to us: %s", state)
	}
	l.counts(1, "after its time")
	for _, path := range []string{"/b/x.css", "/ax.css", "/A/x.css"} {
		for range 2 {
			if state, _, _ = l.ask(path); state != "" {
				t.Errorf("%s is not listed: %s", path, state)
			}
		}
		l.counts(2, path)
	}
}

func TestNoCacheWithoutTheSetting(t *testing.T) {
	l := newCacheLab(t, giving("text/css", forAll, "x"), func(s *site) { s.Cache.Enabled = false })
	for range 3 {
		if state, _, h := l.ask("/a/x.css"); state != "" || h.Get("Age") != "" {
			t.Errorf("%v", h)
		}
	}
	l.counts(3, "without the setting")
}

// Each line alone decides whether the next visitor may get the same answer.
func TestCacheKeepsOnlyWhatIsForEverybody(t *testing.T) {
	l := newCacheLab(t, nil)
	for i, c := range []struct {
		title string
		give  http.HandlerFunc
		kept  bool
	}{
		{"public with max-age", giving("text/css", forAll, "x"), true},
		{"s-maxage alone", giving("text/css", "s-maxage=9", "x"), true},
		{"capital letters", giving("text/css", "Public, Max-Age=9", "x"), true},
		{"two lines", giving("text/css", "public", "x", "Cache-Control: max-age=9"), true},
		{"Vary: Accept-Encoding", giving("text/css", forAll, "x", "Vary: accept-encoding"), true},
		{"empty", giving("text/css", forAll, ""), true},
		{"max-age alone", giving("text/css", "max-age=9", "x"), false},
		{"public alone", giving("text/css", "public", "x"), false},
		{"nothing said", giving("text/css", "", "x"), false},
		{"only Expires", giving("text/css", "", "x", "Expires: Fri, 01 Jan 2100 00:00:00 GMT"), false},
		{"zero", giving("text/css", "public, max-age=0", "x"), false},
		{"s-maxage counts more", giving("text/css", "public, max-age=9, s-maxage=0", "x"), false},
		{"smallest of two", giving("text/css", "public, max-age=9, max-age=0", "x"), false},
		{"no number", giving("text/css", "public, max-age=9x", "x"), false},
		{"below zero", giving("text/css", "public, max-age=-9", "x"), false},
		{"private", giving("text/css", forAll+", private", "x"), false},
		{"private for a header", giving("text/css", forAll+`, private="X-User"`, "x"), false},
		{"no-store", giving("text/css", forAll+", No-Store", "x"), false},
		{"no-store in another line", giving("text/css", forAll, "x", "Cache-Control: no-store"), false},
		{"no-cache", giving("text/css", forAll+",no-cache", "x"), false},
		{"no-cache for a header", giving("text/css", forAll+`, no-cache="Set-Cookie, X"`, "x"), false},
		{"Pragma", giving("text/css", forAll, "x", "Pragma: no-cache"), false},
		{"for CDNs", giving("text/css", forAll, "x", "CDN-Cache-Control: no-store"), false},
		{"Set-Cookie", giving("text/css", forAll, "x", "Set-Cookie: s=1"), false},
		{"Vary: Cookie", giving("text/css", forAll, "x", "Vary: Accept-Encoding, Cookie"), false},
		{"Vary in another line", giving("text/css", forAll, "x", "Vary: Accept-Encoding", "Vary: Accept-Language"), false},
		{"Vary: *", giving("text/css", forAll, "x", "Vary: *"), false},
		{"old already", giving("text/css", forAll, "x", "Age: 100"), false},
		{"strange age", giving("text/css", forAll, "x", "Age: soon"), false},
		{"packed without being asked", giving("text/css", forAll, "x", "Content-Encoding: br"), false},
		{"no type", giving("", forAll, "x"), false},
		{"events", giving("text/event-stream", forAll, "x"), false},
		{"page instead of a style", giving("text/html", forAll, "x"), false},
		{"data instead of a style", giving("application/json", forAll, "x"), false},
		{"too large", giving("text/css", forAll, strings.Repeat("x", maxKept+1)), false},
		{"largest", giving("text/css", forAll, strings.Repeat("x", maxKept)), true},
	} {
		l.answerWith(c.give)
		path := "/a/" + strconv.Itoa(i) + ".css"
		_, first, _ := l.ask(path)
		state, body, _ := l.ask(path)
		if (state == "hit") != c.kept || len(first) != len(body) || strings.Trim(body, "x") != "" {
			t.Errorf("%s: %s, %d and %d bytes", c.title, state, len(first), len(body))
		}
		want := int64(2)
		if c.kept {
			want = 1
		}
		l.counts(want, c.title)
	}
	for _, status := range []int{201, 203, 206, 301, 302, 304, 307, 308, 400, 403, 404, 410, 416, 500, 503} {
		l.answerWith(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/css")
			w.Header().Set("Cache-Control", forAll)
			w.WriteHeader(status)
		})
		path := "/a/s" + strconv.Itoa(status) + ".css"
		for range 2 {
			if got, _, _ := l.do("GET", "a.test", path, nil); got != status {
				t.Errorf("status %d became %d", status, got)
			}
		}
		l.counts(2, strconv.Itoa(status))
	}
	waitFor(t, "the memory of answers that are not kept", func() bool { return l.memory() == l.kept() })
}

func (l *cacheLab) memory() int64 {
	s := l.store()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.used + s.filling
}

// kept adds up what the store really holds.
func (l *cacheLab) kept() (n int64) {
	s := l.store()
	s.mu.Lock()
	defer s.mu.Unlock()
	for e := s.recent.Front(); e != nil; e = e.Next() {
		n += e.Value.(*keptAnswer).size
	}
	return n
}

// A visitor who sends something unusual gets his own answer, and the next one does not.
func TestCacheCannotBePoisoned(t *testing.T) {
	l := newCacheLab(t, func(w http.ResponseWriter, r *http.Request) {
		seen := fmt.Sprint(r.Method, r.Header, r.ContentLength)
		giving("text/css", forAll, seen)(w, r)
	})
	for i, line := range []string{
		"X-Original-URL: /evil", "X-Rewrite-URL: /evil", "X-HTTP-Method-Override: DELETE", "X-Http-Method: PUT", "X-Host: evil.test", "X-Original-Host: evil.test",
		"Authorization: Basic YTpi", "Range: bytes=0-1", "If-Range: x", "If-Match: x", "If-Unmodified-Since: x", "X-Requested-With: XMLHttpRequest",
		"Content-Type: text/x", "X-User: 1", "Front-End-Https: on", "Cache-Control: no-store", "Upgrade: websocket", "Next-Router-State-Tree: x",
		"True-Client-Ip: 1.2.3.4", "X-Wap-Profile: http://evil.test",
	} {
		path := "/a/" + strconv.Itoa(i) + ".css"
		name, value, _ := strings.Cut(line, ": ")
		if state, _, _ := l.ask(path, name, value); state != "" {
			t.Errorf("%s: %s", line, state)
		}
		if state, body, _ := l.ask(path); state != "miss" || strings.Contains(body, "evil") {
			t.Errorf("after %s: %s %s", line, state, body)
		}
		l.counts(2, line)
		if state, _, _ := l.ask(path, name, value); state != "" {
			t.Errorf("%s with an answer in the memory: %s", line, state)
		}
		l.counts(1, line)
	}
	// Our own headers take the place of these, so they cannot do harm and do not matter.
	for i, line := range []string{"X-Forwarded-Host: evil.test", "X_Forwarded_Host: evil.test", "Forwarded: host=evil.test",
		"X-Forwarded-Proto: evil", "X-Forwarded-Scheme: evil", "X-Forwarded-Port: evil", "X-Client-Cert-Subject: evil"} {
		name, value, _ := strings.Cut(line, ": ")
		if _, body, _ := l.ask("/a/own"+strconv.Itoa(i)+".css", name, value); strings.Contains(body, "evil") {
			t.Errorf("%s reached the origin: %s", line, body)
		}
	}
	l.asked.Store(0)
	// A GET with a body: some applications read it, and it is in no key.
	_, _, h := l.do("GET", "a.test", "/a/body.css", strings.NewReader("evil"))
	if state, _, _ := l.ask("/a/body.css"); h.Get(cacheHeader) != "" || state != "miss" {
		t.Errorf("GET with a body: %v, then %s", h, state)
	}
	l.asked.Store(0)
	for range 2 {
		if _, _, h := l.do("HEAD", "a.test", "/a/head.css", nil); h.Get(cacheHeader) != "" {
			t.Errorf("HEAD: %v", h)
		}
	}
	l.counts(2, "HEAD")
}

// Whatever the origin sees and may answer to is part of the key.
func TestCacheTellsQuestionsApart(t *testing.T) {
	seen := func(w http.ResponseWriter, r *http.Request) {
		h := r.Header
		giving("text/plain", forAll, fmt.Sprint(r.Host, " ", r.RequestURI, " ", h.Get("X-Forwarded-Proto"), " ", h.Get("X-Forwarded-Host"), " ", h["Accept-Encoding"],
			h["Origin"], h["Accept"], h["Accept-Language"]))(w, r)
	}
	certs := t.TempDir()
	t.Setenv("CERTS_DIR", certs)
	certPEM, keyPEM := newTestCA(t).issue(t, false, "a.test", "a.test")
	storeCert(t, certs, "a.test", certPEM, keyPEM)
	l := newCacheLab(t, seen)
	ask := func(base, host, path string, headers ...string) string {
		req, err := http.NewRequest("GET", base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = host
		req.Header.Set("Accept-Encoding", "gzip")
		for i := 0; i < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "a.test"}, DisableKeepAlives: true}
		res, err := (&http.Client{Transport: tr, Timeout: patience}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return string(body)
	}
	plain, secure := "http://"+l.http, "https://"+l.https
	questions := [][]string{
		{plain, "a.test", "/a/x"}, {secure, "a.test", "/a/x"}, {plain, "b.test", "/a/x"}, {plain, "a.test:81", "/a/x"}, {plain, "a.test", "/a/y"},
		{plain, "a.test", "/a/%78"}, {plain, "a.test", "/a//x"}, {plain, "a.test", "/a/x/"}, {plain, "a.test", "/a/x?"},
		{plain, "a.test", "/a/x?a=1&b=2"}, {plain, "a.test", "/a/x?b=2&a=1"}, {plain, "a.test", "/a/x?a=1&b=%32"},
		{plain, "a.test", "/a/x", "Accept-Encoding", "gzip, br"}, {plain, "a.test", "/a/x", "Accept-Encoding", "identity"},
		{plain, "a.test", "/a/x", "Origin", "https://c.test"}, {plain, "a.test", "/a/x", "Accept", "application/json"}, {plain, "a.test", "/a/x", "Accept-Language", "id"},
	}
	first := map[string]int{}
	for i, q := range questions {
		for range 3 {
			got := ask(q[0], q[1], q[2], q[3:]...)
			if other, ok := first[got]; ok && other != i {
				t.Errorf("%v got the answer of %v: %s", q, questions[other], got)
			}
			first[got] = i
		}
	}
	if len(first) != len(questions) {
		t.Errorf("%d different answers for %d questions", len(first), len(questions))
	}
	// With a query the second question is the one that is kept.
	l.counts(int64(len(questions)+3), "three times each")
	// The origin packs for everybody who has the same key, not for the one who asks.
	if got := ask(plain, "a.test", "/a/new", "Accept-Encoding", "gzip, deflate, br, zstd"); !strings.Contains(got, "[gzip, br]") {
		t.Errorf("the origin may pack with something else: %s", got)
	}
}

// An application that forgets Vary must not show somebody the language, or the width of the
// screen, of whoever came first.
func TestCacheKnowsLanguagesAndHints(t *testing.T) {
	for _, c := range []struct {
		path, kind, header string
		apart              bool
	}{
		{"/a/x", "text/html", "Accept-Language", true}, {"/a/x.html", "text/html", "Accept-Language", true}, {"/a/x.json", "application/json", "Accept-Language", true},
		{"/a/x.txt", "text/plain", "Accept-Language", true}, {"/a/x.css", "text/css", "Accept-Language", false}, {"/a/x.jpg", "image/jpeg", "Accept-Language", false},
		{"/a/x.jpg", "image/jpeg", "Sec-Ch-Width", true}, {"/a/x", "text/html", "Sec-Ch-Prefers-Color-Scheme", true}, {"/a/x.jpg", "image/jpeg", "Sec-Ch-Ua", false},
		{"/a/x", "text/html", "Purpose", true}, {"/a/x", "text/html", "Sec-Purpose", true}, {"/a/x", "text/html", "Sec-Gpc", true}, {"/a/x", "text/html", "Dnt", true},
	} {
		l := newCacheLab(t, func(w http.ResponseWriter, r *http.Request) { giving(c.kind, forAll, r.Header.Get(c.header))(w, r) })
		l.ask(c.path, c.header, "one")
		if state, body, _ := l.ask(c.path, c.header, "two"); (body == "two") != c.apart {
			t.Errorf("%s with another %s: %s %q", c.path, c.header, state, body)
		}
		if state, body, _ := l.ask(c.path, c.header, "one"); state != "hit" || body != "one" {
			t.Errorf("%s with the same %s: %s %q", c.path, c.header, state, body)
		}
	}
}

// An origin that sends every browser the best format, and forgets Vary.
func TestPicturesFitTheBrowser(t *testing.T) {
	l := newCacheLab(t, func(w http.ResponseWriter, r *http.Request) {
		kind := "image/jpeg"
		for _, best := range []string{"image/webp", "image/avif", "image/jxl", "image/heic"} {
			if strings.Contains(r.Header.Get("Accept"), best) {
				kind = best
			}
		}
		giving(kind, forAll, kind)(w, r)
	})
	const phone = "image/webp,image/avif,image/jxl,image/heic,image/heic-sequence,video/*;q=0.8,image/png,image/svg+xml,image/*;q=0.8,*/*;q=0.5"
	for _, path := range []string{"/a/x.jpg", "/a/x", "/a/x.php"} {
		for range 2 {
			for _, accept := range []string{phone, "image/avif,image/webp,image/apng,*/*;q=0.8", "image/webp,*/*", "*/*"} {
				if state, body, _ := l.ask(path, "Accept", accept); body != "image/jpeg" && !strings.Contains(accept, body) {
					t.Errorf("%s for %s: %s %s", path, accept, state, body)
				}
			}
		}
	}
	l.answerWith(giving("image/jxl", forAll, "x"))
	l.ask("/a/x.jxl")
	if state, _, _ := l.ask("/a/x.jxl"); state != "hit" {
		t.Errorf("a picture that is what its name says: %s", state)
	}
}

// The path has one reading, and the name promises what is in it.
func TestCacheDeception(t *testing.T) {
	l := newCacheLab(t, giving("text/html", forAll, "the account of Budi"), func(s *site) { s.Cache.Paths = []string{"/"} })
	for _, path := range []string{
		"/account/x.css", "/account/x.CSS", "/account/%78.css", "/account/x.css/", "/account/x.js", "/account/x.jpg", "/account/x.woff2", "/account/x.json",
		"/account/x.unknown", "/account/x.", "/account;x.css", "/account/;x=.css", "/account%3bx.css", "/account%2fx.css", "/account%252fx.css", "/account%00.css",
		"/a/..%2faccount", "/a/%2e%2e/account", "/a/.%2e/account", "/a/%5c..%5caccount",
	} {
		for range 2 {
			if state, _, _ := l.ask(path); state == "hit" {
				t.Errorf("%s was kept", path)
			}
		}
	}
	l.asked.Store(0)
	for range 2 {
		l.ask("/news")
		l.ask("/news.html")
	}
	l.counts(2, "a page that is for everybody under its own name")
	// A route may turn the harmless name into the page.
	routed := newCacheLab(t, giving("text/html", forAll, "the account of Budi"), func(s *site) {
		s.Routes = []siteRoute{{Path: "/a/", RewritePath: ptr("/account"), Origins: s.Origins}}
	})
	for range 2 {
		if state, _, _ := routed.ask("/a/x.css"); state != "miss" {
			t.Errorf("a route hides what the name promises: %s", state)
		}
	}
}

func TestNamesAndTypes(t *testing.T) {
	for _, c := range []struct {
		path, kind string
		fits       bool
	}{
		{"/a.js", "text/javascript", true}, {"/a.mjs", "application/javascript", true}, {"/a.js", "application/json", false}, {"/a.js", "text/plain", false},
		{"/a.woff2", "font/woff2", true}, {"/a.woff", "application/font-woff", true}, {"/a.png", "image/webp", true}, {"/a.svg", "image/svg+xml", true}, {"/a.svg", "image/png", false},
		{"/a.png", "text/html", false}, {"/a.map", "application/json", true}, {"/a.bin", "application/octet-stream", true}, {"/a.css", "application/octet-stream", true},
		{"/a.php", "text/html", false}, {"/a.php", "image/png", true}, {"/api/v1.2", "application/json", false}, {"/api/v1.2/list", "application/json", true},
		{"/", "text/html", true}, {"/x.css/", "text/html", false}, {"/x.css//", "text/html", false}, {"/.css", "text/html", false}, {"/a.html", "text/html", true}, {"/a.html", "text/css", false},
	} {
		if got := fitsExtension(c.path, c.kind); got != c.fits {
			t.Errorf("%s as %s: %v", c.path, c.kind, got)
		}
	}
}

func TestLifetime(t *testing.T) {
	const day = 24 * time.Hour
	for _, c := range []struct {
		control     string
		life, stale time.Duration
	}{
		{"public, max-age=60", time.Minute, day},
		{"public, max-age=60, stale-if-error=10", time.Minute, 10 * time.Second},
		{"public, max-age=60, stale-if-error=9999999", time.Minute, day},
		{"public, max-age=60, must-revalidate", time.Minute, 0},
		{"public, max-age=60, proxy-revalidate, stale-if-error=10", time.Minute, 0},
		{"s-maxage=60", time.Minute, 0},
		{"s-maxage=60, stale-if-error=10", time.Minute, 10 * time.Second},
		{`public, max-age="60"`, time.Minute, day},
		{"public, max-age=99999999999999999999999", mostLife, day},
		{"public , max-age = 60", time.Minute, day},
	} {
		life, stale, ok := lifetime([]string{c.control}, day)
		if life != c.life || stale != c.stale || !ok {
			t.Errorf("%s: %s %s %v", c.control, life, stale, ok)
		}
	}
}

func FuzzCacheHeaders(f *testing.F) {
	for _, s := range []string{"public, max-age=60", `private="a, b"`, `W/"a", *`, "s-maxage=1,,=", "\"", "public, max-age=1, no-store=1"} {
		f.Add(s, "/a/x.css")
	}
	f.Fuzz(func(t *testing.T, s, p string) {
		life, stale, ok := lifetime([]string{s}, time.Hour)
		if ok && (life <= 0 || life > mostLife || stale < 0 || stale > time.Hour) {
			t.Fatalf("%q: %s %s", s, life, stale)
		}
		low := strings.ToLower(s)
		if ok && !strings.Contains(low, "public") && !strings.Contains(low, "s-maxage") {
			t.Fatalf("%q is kept", s)
		}
		for _, item := range strings.Split(low, ",") {
			if item = strings.TrimSpace(item); ok && (item == "private" || item == "no-store" || item == "no-cache") {
				t.Fatalf("%q is kept", s)
			}
		}
		notModified(http.Header{"If-None-Match": {s}}, http.Header{"Etag": {p}})
		fitsExtension(p, s)
	})
}

// ---- Several visitors at the same time ----------------------------------------------------

func TestManyVisitorsAskOnce(t *testing.T) {
	text := strings.Repeat("abcdefgh", 20000)
	release := make(chan struct{})
	l := newCacheLab(t, func(w http.ResponseWriter, r *http.Request) {
		<-release
		giving("text/css", forAll, text)(w, r)
	})
	l.store().wait = patience
	var states [3]atomic.Int64
	var all sync.WaitGroup
	for range 100 {
		all.Go(func() {
			_, body, h := l.do("GET", "a.test", "/a/x.css?v=1", nil)
			switch {
			case body != text:
				states[2].Add(1)
			case h.Get(cacheHeader) == "hit":
				states[1].Add(1)
			default:
				states[0].Add(1)
			}
		})
	}
	waitFor(t, "everybody to be there", func() bool { return l.people() == 100 })
	close(release)
	all.Wait()
	if states[0].Load() != 1 || states[1].Load() != 99 {
		t.Errorf("%d asked, %d from memory, %d wrong", states[0].Load(), states[1].Load(), states[2].Load())
	}
	l.counts(1, "100 at the same time")
	waitFor(t, "the memory", func() bool { return l.memory() == l.kept() })
}

// people counts the visitors of all flights.
func (l *cacheLab) people() (n int) {
	s := l.store()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range l.site().flights {
		n += f.people
	}
	return n
}

func (l *cacheLab) site() *siteCache { return l.e.current.Load().own("a.test").cache }

// An answer that is only for one visitor must not be waited for, and one that takes long
// not for long.
func TestCacheHoldsNobodyBack(t *testing.T) {
	finish := make(chan struct{})
	l := newCacheLab(t, func(w http.ResponseWriter, r *http.Request) {
		control := "private"
		if strings.Contains(r.URL.Path, "public") {
			control = forAll
		}
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Cache-Control", control)
		_, _ = io.WriteString(w, "x")
		w.(http.Flusher).Flush()
		<-finish
	})
	l.store().wait = 50 * time.Millisecond
	for _, path := range []string{"/a/private.css", "/a/public.css"} {
		var open []*http.Response
		for i := range 5 {
			req, _ := http.NewRequest("GET", "http://"+l.http+path, nil)
			req.Host = "a.test"
			start := time.Now()
			res, err := http.DefaultTransport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(res.Body, make([]byte, 1)); err != nil || time.Since(start) > patience/4 {
				t.Errorf("%s: visitor %d waited %s: %v", path, i, time.Since(start), err)
			}
			open = append(open, res)
		}
		l.counts(5, path)
		for _, res := range open {
			_ = res.Body.Close()
		}
	}
	close(finish)
}

func TestFirstVisitorMayLeave(t *testing.T) {
	arrived, release := make(chan struct{}, 9), make(chan struct{})
	gone := make(chan struct{}, 9)
	l := newCacheLab(t, func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		select {
		case <-release:
			giving("text/css", forAll, "whole")(w, r)
		case <-r.Context().Done():
			gone <- struct{}{}
		}
	})
	l.store().wait = patience
	leave := func(path string) net.Conn {
		c, err := net.Dial("tcp", l.http)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: a.test\r\n\r\n")
		<-arrived
		return c
	}
	first := leave("/a/x.css")
	got := make(chan string)
	go func() { _, body, _ := l.ask("/a/x.css"); got <- body }()
	waitFor(t, "the second visitor", func() bool { return l.people() == 2 })
	_ = first.Close()
	waitFor(t, "the first one to be gone", func() bool { return l.people() == 1 })
	release <- struct{}{}
	if body := <-got; body != "whole" {
		t.Errorf("the second visitor got %q", body)
	}
	l.counts(1, "both")
	// When nobody is left the origin is not kept busy.
	_ = leave("/a/y.css").Close()
	select {
	case <-gone:
	case <-time.After(patience):
		t.Error("the origin still works for nobody")
	}
	waitFor(t, "the flight to end", func() bool { return l.people() == 0 && l.memory() == l.kept() })
}

// ---- Broken and large answers ----------------------------------------------------------------

func rawAnswer(head string, parts ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := w.(http.Hijacker).Hijack()
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\nCache-Control: "+forAll+"\r\n"+head+"\r\n\r\n"+strings.Join(parts, ""))
	}
}

func TestBrokenAnswersAreNotKept(t *testing.T) {
	l := newCacheLab(t, nil)
	for i, c := range []struct {
		title string
		give  http.HandlerFunc
	}{
		{"shorter than it says", rawAnswer("Content-Length: 10", "12345")},
		{"cut between chunks", rawAnswer("Transfer-Encoding: chunked", "5\r\n12345\r\n")},
		{"cut inside of a chunk", rawAnswer("Transfer-Encoding: chunked", "9\r\n12345")},
	} {
		l.answerWith(c.give)
		path := "/a/" + strconv.Itoa(i) + ".css"
		for range 2 {
			req, _ := http.NewRequest("GET", "http://"+l.http+path, nil)
			req.Host = "a.test"
			res, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: patience}).Do(req)
			if err != nil {
				continue
			}
			if _, err = io.ReadAll(res.Body); err == nil {
				t.Errorf("%s: the visitor cannot tell that something is missing", c.title)
			}
			_ = res.Body.Close()
		}
		l.counts(2, c.title)
	}
	// Here nobody can tell, so the visitor gets it and the next one asks again.
	l.answerWith(rawAnswer("Connection: close", "12345"))
	for range 2 {
		if state, body, _ := l.ask("/a/close.css"); state != "miss" || body != "12345" {
			t.Errorf("without an end: %s %q", state, body)
		}
	}
	l.counts(2, "without an end")
	waitFor(t, "the memory", func() bool { return l.memory() == 0 })
}

func TestCacheWithUnknownLength(t *testing.T) {
	for _, size := range []int{5, 200_000, maxKept, maxKept + 1, 3 * maxKept} {
		text := strings.Repeat("0123456789", size/10+1)[:size]
		l := newCacheLab(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/css")
			w.Header().Set("Cache-Control", forAll)
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, text)
		})
		_, first, _ := l.ask("/a/x.css")
		state, second, h := l.ask("/a/x.css")
		if first != text || second != text || (state == "hit") != (size <= maxKept) {
			t.Errorf("%d bytes: %d, then %d (%s)", size, len(first), len(second), state)
		}
		if state == "hit" && h.Get("Content-Length") != strconv.Itoa(size) {
			t.Errorf("%d bytes: Content-Length %s", size, h.Get("Content-Length"))
		}
		waitFor(t, "the memory", func() bool { return l.memory() == l.kept() })
	}
}

// A long download must not take the memory that others need for their answers.
func TestLargeAnswerGivesItsMemoryBack(t *testing.T) {
	release := make(chan struct{})
	end := sync.OnceFunc(func() { close(release) })
	defer end() // or the origin waits for ever when the test fails
	l := newCacheLab(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Cache-Control", forAll)
		_, _ = io.WriteString(w, strings.Repeat("x", 2*maxKept))
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "end")
	})
	req, _ := http.NewRequest("GET", "http://"+l.http+"/a/x.css", nil)
	req.Host = "a.test"
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if n, err := io.CopyN(io.Discard, res.Body, 2*maxKept); err != nil {
		t.Fatalf("%d bytes: %v", n, err)
	}
	waitFor(t, "the memory while the download goes on", func() bool { return l.memory() == 0 })
	end()
	if rest, err := io.ReadAll(res.Body); string(rest) != "end" || err != nil {
		t.Errorf("the rest: %q %v", rest, err)
	}
	waitFor(t, "the visitor to leave", func() bool { return l.people() == 0 && l.memory() == 0 })
}

// The first visitor gets what there is at once, also when it is going to be kept.
func TestCacheDoesNotDelayTheFirstVisitor(t *testing.T) {
	next := make(chan string)
	l := newCacheLab(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Cache-Control", forAll)
		for part := range next {
			_, _ = io.WriteString(w, part)
			w.(http.Flusher).Flush()
		}
	})
	c, err := net.Dial("tcp", l.http)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(patience))
	_, _ = io.WriteString(c, "GET /a/x.css HTTP/1.1\r\nHost: a.test\r\n\r\n")
	next <- "one\n"
	res, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewReader(res.Body)
	for i, want := range []string{"one\n", "two\n"} {
		if i > 0 {
			next <- want
		}
		if got, err := lines.ReadString('\n'); got != want || err != nil {
			t.Fatalf("%q %v", got, err)
		}
	}
	close(next)
	if rest, err := io.ReadAll(lines); len(rest) > 0 || err != nil {
		t.Fatalf("%q %v", rest, err)
	}
	if state, body, _ := l.ask("/a/x.css"); state != "hit" || body != "one\ntwo\n" {
		t.Errorf("%s %q", state, body)
	}
}

// ---- When the origin fails ------------------------------------------------------------------

func TestStaleAnswers(t *testing.T) {
	for _, c := range []struct {
		title, control string
		older          time.Duration
		setting        *int
		stale          bool
	}{
		{"for a day", forAll, time.Hour, nil, true},
		{"not longer", forAll, 25 * time.Hour, nil, false},
		{"set to ten minutes", forAll, 9 * time.Minute, ptr(600), true},
		{"longer than ten minutes", forAll, 13 * time.Minute, ptr(600), false},
		{"never", forAll, 2 * time.Minute, ptr(0), false},
		{"must-revalidate", forAll + ", must-revalidate", 2 * time.Minute, nil, false},
		{"s-maxage", "s-maxage=100", 2 * time.Minute, nil, false},
		{"s-maxage with permission", "s-maxage=100, stale-if-error=600", 2 * time.Minute, nil, true},
	} {
		l := newCacheLab(t, nil, func(s *site) { s.Cache.StaleIfError = c.setting })
		for _, status := range []int{500, 502, 503, 504} {
			path := "/a/" + strconv.Itoa(status) + ".css"
			l.answerWith(giving("text/css", c.control, "old"))
			l.ask(path)
			l.older(c.older)
			l.answerWith(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
			got, body, h := l.do("GET", "a.test", path, nil)
			if c.stale && (got != 200 || body != "old" || h.Get(cacheHeader) != "stale" || h.Get("Age") < "100") || !c.stale && got != status {
				t.Errorf("%s, %d: %d %q %v", c.title, status, got, body, h)
			}
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestStaleWhenNobodyIsThere(t *testing.T) {
	srv := httptest.NewServer(giving("text/css", forAll, "old"))
	l := newCacheLab(t, nil, func(s *site) { s.Origins = []origin{originEntry(srv.URL)} })
	l.ask("/a/x.css")
	l.older(time.Hour)
	srv.Close()
	for i := range 4 { // the pool gives up on the origin on the way
		if state, body, _ := l.ask("/a/x.css"); state != "stale" || body != "old" {
			t.Errorf("%d: %s %q", i, state, body)
		}
		l.older(10 * time.Second) // past the pause
	}
	if status := l.get("a.test", "/a/never.css"); status < 500 {
		t.Errorf("what is not kept: %d", status)
	}
}

// A failing origin gets one question every few seconds, and as soon as it works again its
// new answer counts, whatever that is.
func TestStaleEndsWithTheFault(t *testing.T) {
	l := newCacheLab(t, giving("text/css", forAll, "old"))
	broken := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) }
	l.ask("/a/x.css")
	l.older(time.Hour)
	l.answerWith(broken)
	l.asked.Store(0)
	for range 20 {
		if state, _, _ := l.ask("/a/x.css"); state != "stale" {
			t.Fatal(state)
		}
	}
	l.counts(1, "during the pause")
	l.older(6 * time.Second)
	l.answerWith(giving("text/css", forAll, "new"))
	if state, body, _ := l.ask("/a/x.css"); state != "miss" || body != "new" {
		t.Errorf("after the fault: %s %q", state, body)
	}
	if state, body, _ := l.ask("/a/x.css"); state != "hit" || body != "new" {
		t.Errorf("and then: %s %q", state, body)
	}
	// Now it is private. The old answer must never come back.
	l.older(time.Hour)
	l.answerWith(giving("text/css", "private", "mine"))
	if _, body, _ := l.ask("/a/x.css"); body != "mine" {
		t.Error(body)
	}
	l.answerWith(broken)
	if status, body, _ := l.do("GET", "a.test", "/a/x.css", nil); status != 502 {
		t.Errorf("an answer that is no longer for everybody came back: %d %q", status, body)
	}
}

func TestStaleForEverybodyWhileOneAsks(t *testing.T) {
	l := newCacheLab(t, giving("text/css", forAll, "old"))
	l.ask("/a/x.css")
	l.older(time.Hour)
	l.answerWith(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(502) })
	l.ask("/a/x.css")
	l.older(6 * time.Second)
	hang := make(chan struct{})
	l.answerWith(func(w http.ResponseWriter, _ *http.Request) { <-hang; w.WriteHeader(502) })
	done := make(chan string)
	go func() { state, _, _ := l.ask("/a/x.css"); done <- state }()
	waitFor(t, "the one who asks", func() bool { return l.people() == 1 })
	start := time.Now()
	if state, _, _ := l.ask("/a/x.css"); state != "stale" || time.Since(start) > patience/4 {
		t.Errorf("%s after %s", state, time.Since(start))
	}
	close(hang)
	if state := <-done; state != "stale" {
		t.Errorf("the one who asked: %s", state)
	}
}

// ---- Asking again ----------------------------------------------------------------------------

func TestCacheAnswersConditions(t *testing.T) {
	const changed = "Tue, 01 Dec 2026 10:00:00 GMT"
	conditions := make(chan string, 99)
	l := newCacheLab(t, func(w http.ResponseWriter, r *http.Request) {
		conditions <- r.Header.Get("If-None-Match") + r.Header.Get("If-Modified-Since")
		giving("text/css", forAll, "text", `ETag: "v1"`, "Last-Modified: "+changed)(w, r)
	})
	for i, c := range []struct {
		name, value string
		status      int
	}{
		{"If-None-Match", `"v1"`, 304}, {"If-None-Match", `W/"v1"`, 304}, {"If-None-Match", `"v0", "v1"`, 304}, {"If-None-Match", "*", 304},
		{"If-None-Match", `"v2"`, 200}, {"If-None-Match", "v1", 200},
		{"If-Modified-Since", changed, 304}, {"If-Modified-Since", "Tue, 01 Dec 2026 11:00:00 GMT", 304},
		{"If-Modified-Since", "Tue, 01 Dec 2026 09:59:59 GMT", 200}, {"If-Modified-Since", "yesterday", 200},
	} {
		path := "/a/" + strconv.Itoa(i) + ".css"
		for n := range 2 { // the first fills the cache, the second is answered from it
			status, body, h := l.do("GET", "a.test", path, nil, c.name, c.value)
			if status != c.status || (status == 200) != (body == "text") || h.Get("Etag") != `"v1"` || status == 304 && h.Get("Content-Type") != "" {
				t.Errorf("%d. %s: %s: %d %q %v", n+1, c.name, c.value, status, body, h)
			}
			waitFor(t, "the flight to end", func() bool { return l.people() == 0 })
		}
		if got := <-conditions; got != "" {
			t.Errorf("the origin was asked with %q, so the cache would have nothing to keep", got)
		}
		l.counts(1, c.value)
	}
	if status, _, _ := l.do("GET", "a.test", "/a/4.css", nil, "If-None-Match", `"v2"`, "If-Modified-Since", changed); status != 200 {
		t.Errorf("If-None-Match counts more: %d", status)
	}
	l.site().purge() // also what somebody asked for who needed no text
	waitFor(t, "the memory", func() bool { return l.memory() == 0 })
	// What cannot be kept is asked for with the condition, so the origin saves the text.
	l.answerWith(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private")
		if r.Header.Get("If-None-Match") == `"p"` {
			w.WriteHeader(304)
			return
		}
		giving("text/css", "private", "text", `ETag: "p"`)(w, r)
	})
	l.ask("/a/p.css")
	if status, _, h := l.do("GET", "a.test", "/a/p.css", nil, "If-None-Match", `"p"`); status != 304 || h.Get(cacheHeader) != "miss" {
		t.Errorf("not kept: %d %v", status, h)
	}
}

// GET is open, PUT needs a sign-in and goes to another origin: it is still the same address.
func TestChangeThroughAnotherRoute(t *testing.T) {
	authLocal(t)
	letIn := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer letIn.Close()
	l := newCacheLab(t, giving("application/json", forAll, "{}"), func(s *site) {
		s.Routes = []siteRoute{
			{Path: "/a", When: routeCondition{Methods: []string{"PUT"}}, Origins: s.Origins, Auth: &routeAuth{External: &externalAuth{URL: letIn.URL}}},
			{Path: "/a", Origins: s.Origins},
		}
	})
	l.ask("/a/x")
	if state, _, _ := l.ask("/a/x"); state != "hit" {
		t.Fatal(state)
	}
	if status, _, _ := l.do("PUT", "a.test", "/a/x", strings.NewReader("{}")); status != 200 {
		t.Fatal(status)
	}
	if state, _, _ := l.ask("/a/x"); state != "miss" {
		t.Errorf("after the change: %s", state)
	}
}

func TestChangeMakesAnswersOutdated(t *testing.T) {
	version := "v1"
	l := newCacheLab(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "PUT":
			version = r.URL.Query().Get("to")
			fallthrough
		case "POST":
			w.WriteHeader(204)
		case "DELETE":
			w.WriteHeader(403)
		default:
			giving("application/json", forAll, version)(w, r)
		}
	})
	l.ask("/a/x")
	l.do("DELETE", "a.test", "/a/x", nil)
	if state, body, _ := l.ask("/a/x"); state != "hit" || body != "v1" {
		t.Errorf("a refused change: %s %s", state, body)
	}
	l.ask("/a/x", "Accept-Language", "id")
	version = "v2"
	l.do("POST", "a.test", "/a/x", strings.NewReader("x"), "Content-Type", "text/x", "Authorization", "Bearer x")
	for _, language := range []string{"en", "id"} {
		if state, body, _ := l.ask("/a/x", "Accept-Language", language); state == "hit" || body != "v2" {
			t.Errorf("after a change: %s %s", state, body)
		}
	}
}

// ---- Emptying ----------------------------------------------------------------------------------

func (l *cacheLab) purge(body string, key ...string) (int, string) {
	r := httptest.NewRequest("POST", "/cache/purge", strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:1"
	for _, k := range key {
		r.Header.Set("X-Aerish-Key", k)
	}
	w := httptest.NewRecorder()
	l.e.controlHandler().ServeHTTP(w, r)
	return w.Code, strings.TrimSpace(w.Body.String())
}

// The address was missing a moment ago, so visitors do not wait for each other there. An
// answer from before a change must not be kept all the same.
func TestChangeWhileNobodyWaits(t *testing.T) {
	var version atomic.Value
	version.Store("v1")
	hold, arrived := make(chan struct{}), make(chan struct{}, 1)
	l := newCacheLab(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) })
	l.ask("/a/x.css")
	l.answerWith(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" {
			version.Store("v2")
			w.WriteHeader(204)
			return
		}
		now := version.Load().(string)
		if now == "v1" {
			arrived <- struct{}{}
			<-hold
		}
		giving("text/css", forAll, now)(w, r)
	})
	first := make(chan string)
	go func() { _, body, _ := l.ask("/a/x.css"); first <- body }()
	<-arrived
	l.do("PUT", "a.test", "/a/x.css", strings.NewReader("x"))
	close(hold)
	if body := <-first; body != "v1" {
		t.Errorf("the first visitor asked before the change: %s", body)
	}
	for _, want := range []string{"miss", "hit"} {
		if state, body, _ := l.ask("/a/x.css"); state != want || body != "v2" {
			t.Errorf("after the change: %s %s", state, body)
		}
	}
}

func TestPurge(t *testing.T) {
	l := newCacheLab(t, giving("text/css", forAll, "x"))
	key := strings.Repeat("k", 40)
	l.e.settings.cur.Store(&engineSettings{ControlKey: key})
	fill := func() {
		for i := range 3 {
			l.ask("/a/" + strconv.Itoa(i) + ".css")
		}
		l.asked.Store(0)
	}
	fill()
	for _, c := range []struct {
		body   string
		status int
		answer string
	}{
		{`{"site":"a.test"}`, 200, `{"purged":3}`}, {`{"site":"A.test."}`, 200, `{"purged":3}`}, {`{}`, 200, `{"purged":3}`},
		{`{"site":"c.test"}`, 404, "no such site"}, {`{"site":""}`, 400, "expected"}, {``, 400, "expected"}, {`{"site":"a.test","path":"/a/"}`, 400, "expected"}, {`[]`, 400, "expected"},
	} {
		fill()
		status, answer := l.purge(c.body, key)
		if status != c.status || !strings.Contains(answer, c.answer) {
			t.Errorf("%s: %d %s", c.body, status, answer)
		}
		state, _, _ := l.ask("/a/1.css")
		if (state == "miss") != (c.status == 200) {
			t.Errorf("%s: then %s", c.body, state)
		}
	}
	if status, _ := l.purge(`{}`, "wrong"); status != 403 {
		t.Errorf("without the key: %d", status)
	}
	l.purge(`{}`, key)
	waitFor(t, "the memory", func() bool { return l.memory() == 0 })
}

func TestPurgeByID(t *testing.T) {
	for raw, want := range map[string]string{`{"id":"s-1","domain":"a.test"}`: "s-1", `{"id":7}`: "7", `{"id":null}`: "", `{}`: "", `[]`: ""} {
		if got := consoleID(json.RawMessage(raw)); got != want {
			t.Errorf("%s: %q", raw, got)
		}
	}
	l := newCacheLab(t, giving("text/css", forAll, "x"))
	l.ask("/a/x.css")
	l.e.current.Load().own("a.test").raw = json.RawMessage(`{"id":"s-1"}`)
	if n, found := l.e.purge("s-1"); n != 1 || !found {
		t.Error(n, found)
	}
}

// An answer that was asked for before the purge does not come back after it.
func TestPurgeWhileAnAnswerIsUnderWay(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	l := newCacheLab(t, func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-release
		giving("text/css", forAll, "old")(w, r)
	})
	done := make(chan string)
	go func() { _, body, _ := l.ask("/a/x.css"); done <- body }()
	<-arrived
	l.site().purge()
	l.answerWith(giving("text/css", forAll, "new"))
	if state, body, _ := l.ask("/a/x.css"); state != "miss" || body != "new" {
		t.Errorf("after the purge: %s %q", state, body)
	}
	close(release)
	if body := <-done; body != "old" {
		t.Errorf("the one who asked before: %q", body)
	}
	if state, body, _ := l.ask("/a/x.css"); state != "hit" || body != "new" {
		t.Errorf("at the end: %s %q", state, body)
	}
}

// An answer that was thrown out does not stand in for the origin either.
func TestPurgeWhileTheOriginFails(t *testing.T) {
	arrived, release := make(chan struct{}, 9), make(chan struct{})
	l := newCacheLab(t, giving("text/css", forAll, "old"))
	l.ask("/a/x.css")
	l.older(time.Hour)
	l.answerWith(func(w http.ResponseWriter, _ *http.Request) { arrived <- struct{}{}; <-release; w.WriteHeader(502) })
	l.store().wait = 10 * time.Millisecond
	done := make(chan int)
	for range 2 { // the second one asks for himself after a while
		go func() { done <- l.get("a.test", "/a/x.css") }()
		<-arrived
	}
	l.site().purge()
	close(release)
	for range 2 {
		if status := <-done; status != 502 {
			t.Errorf("after the purge: %d", status)
		}
	}
}

func TestShortBodyIsBroken(t *testing.T) {
	c := compileCache(site{Cache: caching("/")}, newAnswerCache(1<<20), ignoreReport)
	for length, want := range map[int64]flightState{5: flightComplete, -1: flightComplete, 6: flightBroken} {
		f := &flight{cache: c, length: length, people: 1, more: make(chan struct{}), end: make(chan struct{}),
			res: &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("12345"))}}
		if f.collect(); f.state != want {
			t.Errorf("5 bytes of %d: %d", length, f.state)
		}
	}
	q := cacheQuestion{path: "/x.css", encodings: "identity"}
	for age, want := range map[string]bool{"0": true, "98": true, "99": false, "100": false} {
		res := &http.Response{StatusCode: 200, ProtoMajor: 2, Header: http.Header{"Content-Type": {"text/css"}, "Cache-Control": {forAll}, "Age": {age}}}
		if _, ok := q.keeps(res, 0, time.Second); ok != want {
			t.Errorf("age %s, a second under way: %v", age, ok)
		}
	}
}

func (l *cacheLab) reload(change func(*site)) {
	l.t.Helper()
	var sites []site
	b, err := os.ReadFile(l.e.sitesPath)
	if err == nil {
		err = json.Unmarshal(b, &sites)
	}
	if err != nil {
		l.t.Fatal(err)
	}
	change(&sites[0])
	b, _ = json.Marshal(sites)
	if err := os.WriteFile(l.e.sitesPath, b, 0o644); err != nil {
		l.t.Fatal(err)
	}
	l.e.load(true)
}

func TestReloadAndTheCache(t *testing.T) {
	l := newCacheLab(t, giving("text/css", forAll, "x"))
	other := testOrigin(t, giving("text/css", forAll, "other"))
	for _, c := range []struct {
		title  string
		change func(*site)
		state  string
	}{
		{"nothing", func(*site) {}, "hit"},
		{"a limit for visitors", func(s *site) { s.RateLimit.Rate = 1000 }, "hit"},
		{"health checks", func(s *site) { s.HealthCheck.EjectErrors = ptr(true) }, "hit"},
		{"the paths", func(s *site) { s.Cache.Paths = []string{"/a/", "/b/"} }, "miss"},
		{"a route", func(s *site) { s.Routes = []siteRoute{{Path: "/r", Origins: s.Origins}} }, "miss"},
		{"the origin", func(s *site) { s.Origins = []origin{other} }, "miss"},
	} {
		l.ask("/a/x.css")
		before := l.site()
		l.reload(c.change)
		if state, _, _ := l.ask("/a/x.css"); state != c.state {
			t.Errorf("%s: %s, want %s", c.title, state, c.state)
		}
		if c.state == "miss" {
			waitFor(t, "the old cache to be empty", func() bool { return before.store == l.store() && l.memory() == l.kept() && before.isEmpty() })
		}
	}
	// Checking a file uses the running table and must leave no trace.
	users := l.site().users
	b, _ := os.ReadFile(l.e.sitesPath)
	validateSites(b, l.e.builder, l.e.current.Load(), warningContext{})
	b = bytes.Replace(b, []byte(`"rate":1000`), []byte(`"rate":999`), 1)
	validateSites(b, l.e.builder, l.e.current.Load(), warningContext{})
	if l.site().users != users || l.site().closed {
		t.Errorf("after a check: %d users, before %d", l.site().users, users)
	}
	l.ask("/a/x.css")
	last := l.site()
	l.reload(func(s *site) { s.Cache.Enabled = false })
	waitFor(t, "the cache to close", func() bool { return last.isEmpty() && l.memory() == 0 })
}

// The checks in front of the cache decide first, also about a kept answer.
func TestCacheBehindTheGates(t *testing.T) {
	l := newCacheLab(t, giving("text/css", forAll, "x"))
	l.ask("/a/x.css")
	l.reload(func(s *site) { s.Maintenance.Enabled = true })
	if status := l.get("a.test", "/a/x.css"); status != 503 {
		t.Errorf("during maintenance: %d", status)
	}
	l.reload(func(s *site) { s.Maintenance.Enabled = false })
	l.reload(func(s *site) { s.PathRules = []pathRule{{Path: "/a", Action: "block"}} })
	if status := l.get("a.test", "/a/x.css"); status != 403 {
		t.Errorf("a blocked path: %d", status)
	}
	l.reload(func(s *site) { s.PathRules = nil })
	if state, _, _ := l.ask("/a/x.css"); state != "hit" {
		t.Errorf("afterwards: %s", state)
	}
	l.counts(1, "all together")
}

func TestCacheOverHTTP2(t *testing.T) {
	certs := t.TempDir()
	t.Setenv("CERTS_DIR", certs)
	certPEM, keyPEM := newTestCA(t).issue(t, false, "a.test", "a.test")
	storeCert(t, certs, "a.test", certPEM, keyPEM)
	text := strings.Repeat("0123456789", 30_000)
	l := newCacheLab(t, giving("text/css", forAll, text))
	tr := &http.Transport{ForceAttemptHTTP2: true, DisableCompression: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "a.test"}}
	defer tr.CloseIdleConnections()
	for _, want := range []string{"miss", "hit", "hit"} {
		req, _ := http.NewRequest("GET", "https://"+l.https+"/a/x.css", nil)
		req.Host = "a.test"
		res, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.ProtoMajor != 2 || res.Header.Get(cacheHeader) != want || string(body) != text || err != nil {
			t.Errorf("%s: %s with %d bytes, %v", res.Proto, res.Header.Get(cacheHeader), len(body), err)
		}
	}
}

func (c *siteCache) isEmpty() bool {
	c.store.mu.Lock()
	defer c.store.mu.Unlock()
	return c.used == 0 && c.closed && len(c.answers) == 0
}

// ---- Memory ------------------------------------------------------------------------------------

func TestCacheStaysInItsLimit(t *testing.T) {
	text := strings.Repeat("x", 100_000)
	one := 1
	l := newCacheLab(t, giving("text/css", forAll, text), func(s *site) { s.Cache.MaxMB = &one })
	most := int64(0)
	for i := range 40 {
		l.ask("/a/" + strconv.Itoa(i%20) + ".css")
		l.ask("/a/0.css") // asked for often, so it stays
		most = max(most, l.memory())
	}
	if most > 1<<20+100_000 || l.store().evictions.Load() == 0 || most < 900_000 {
		t.Errorf("%d bytes at most, %d thrown out", most, l.store().evictions.Load())
	}
	if state, _, _ := l.ask("/a/0.css"); state != "hit" {
		t.Errorf("what everybody asks for was thrown out")
	}
	// Two sites share the limit of the engine.
	s := newAnswerCache(1 << 20)
	var sites []*siteCache
	for range 2 {
		sites = append(sites, compileCache(site{Cache: caching("/")}, s, ignoreReport))
	}
	put := func(c *siteCache, name string, size int64) *keptAnswer {
		s.mu.Lock()
		defer s.mu.Unlock()
		a := &keptAnswer{site: c, want: cacheQuestion{key: name, place: name}, size: size, sent: time.Now(), bounds: freshness{life: time.Hour}}
		if !c.put(a) {
			return nil
		}
		return a
	}
	for i := range 50 {
		if put(sites[i%2], strconv.Itoa(i), 100<<10) == nil || s.used > s.limit || sites[0].used+sites[1].used != s.used {
			t.Fatalf("%d: %d bytes in all, %d and %d", i, s.used, sites[0].used, sites[1].used)
		}
	}
	// What is being read stays and counts; then nothing new fits.
	for e := s.recent.Front(); e != nil; e = e.Next() {
		e.Value.(*keptAnswer).users++
	}
	if n := s.recent.Len(); put(sites[0], "new", 500<<10) != nil || s.recent.Len() != n {
		t.Errorf("%d bytes with everything in use, %d answers of %d are left", s.used, s.recent.Len(), n)
	}
	sites[0].purge()
	sites[1].purge()
	if s.used == 0 {
		t.Error("readers still have it")
	}
}

func TestSlowReadersKeepTheirMemory(t *testing.T) {
	text := strings.Repeat("0123456789", 100_000)
	l := newCacheLab(t, giving("application/octet-stream", forAll, text))
	l.ask("/a/x.bin")
	c, err := net.Dial("tcp", l.http)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.(*net.TCPConn).SetReadBuffer(4 << 10)
	_, _ = io.WriteString(c, "GET /a/x.bin HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
	waitFor(t, "the reader", func() bool { return l.store().results[cacheHit].Load() == 1 })
	l.site().purge()
	if l.memory() < int64(len(text)) {
		t.Skip("the system took all of it at once")
	}
	all, _ := io.ReadAll(c)
	if !strings.HasSuffix(string(all), text[len(text)-1000:]) || len(all) < len(text) {
		t.Errorf("%d bytes after the purge", len(all))
	}
	waitFor(t, "the memory", func() bool { return l.memory() == 0 })
}

func TestFlightsHaveALimit(t *testing.T) {
	s := newAnswerCache(8 << 20)
	c := compileCache(site{Cache: caching("/")}, s, ignoreReport)
	held := 0
	for range 10 {
		if s.hold(&flight{cache: c}, 1<<20) {
			held++
		}
	}
	if held != 2 || s.filling != 2<<20 {
		t.Errorf("%d flights with %d bytes", held, s.filling)
	}
}

func TestAddressesHaveFewVariants(t *testing.T) {
	l := newCacheLab(t, giving("application/json", forAll, "{}"))
	for i := range 3 * maxVariants {
		l.ask("/a/x", "Accept-Language", "x-"+strconv.Itoa(i))
	}
	s := l.store()
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := s.recent.Len(); n != maxVariants {
		t.Errorf("%d variants", n)
	}
}

// Whoever makes up languages does not push out those that people use.
func TestVariantsInUseStay(t *testing.T) {
	l := newCacheLab(t, giving("text/html", forAll, "x"))
	l.ask("/a/x", "Accept-Language", "id")
	for i := range 2 * maxVariants {
		l.ask("/a/x", "Accept-Language", "x-"+strconv.Itoa(i))
		if state, _, _ := l.ask("/a/x", "Accept-Language", "id"); state != "hit" {
			t.Fatalf("after %d other languages: %s", i+1, state)
		}
	}
}

func TestRandomQueriesAreNotKept(t *testing.T) {
	l := newCacheLab(t, giving("text/css", forAll, "x"))
	for i := range 50 {
		l.ask("/a/x.css?" + strconv.Itoa(i))
	}
	if n := l.kept(); n != 0 {
		t.Errorf("%d bytes are kept", n)
	}
	for i, want := range []string{"miss", "miss", "hit"} {
		if state, _, _ := l.ask("/a/x.css?v=1"); state != want {
			t.Errorf("visit %d: %s", i+1, state)
		}
	}
}

func TestRecentHashesForget(t *testing.T) {
	var k recentHashes
	now := time.Now()
	k.add(1, now)
	for after, want := range map[time.Duration]bool{0: true, 59 * time.Second: true} {
		if k.has(1, now.Add(after)) != want {
			t.Errorf("after %s", after)
		}
	}
	if !k.has(1, now.Add(70*time.Second)) || k.has(1, now.Add(3*time.Minute)) {
		t.Error("one to two minutes")
	}
	for i := range uint64(5 * hashesHalf) {
		k.add(i, now.Add(4*time.Minute))
	}
	if n := len(k.now) + len(k.before); n > 2*hashesHalf {
		t.Errorf("%d entries", n)
	}
}

// ---- With everything else ------------------------------------------------------------------------

func TestCacheWithRoutesAndSignIn(t *testing.T) {
	name := func(who string) origin {
		return testOrigin(t, func(w http.ResponseWriter, r *http.Request) { giving("text/css", forAll, who)(w, r) })
	}
	authLocal(t)
	letIn := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer letIn.Close()
	l := newCacheLab(t, giving("text/css", forAll, "site"), func(s *site) {
		s.Cache.Paths = []string{"/"}
		s.Routes = []siteRoute{
			{Path: "/shop", Origins: []origin{name("shop")}, ReplacePrefix: ptr("/x")},
			{Path: "/blog", Origins: []origin{name("blog")}, ReplacePrefix: ptr("/x")},
			{Path: "/team", Origins: []origin{name("team")}, Auth: &routeAuth{External: &externalAuth{URL: letIn.URL}}},
			{Path: "/split", Backends: []routeBackend{{Weight: 1, Origins: []origin{name("old")}}, {Weight: 1, Origins: []origin{name("new")}}}},
		}
	})
	for range 2 {
		for path, want := range map[string]string{"/shop/a.css": "shop", "/blog/a.css": "blog", "/x/a.css": "site"} {
			if _, body, _ := l.ask(path); body != want {
				t.Errorf("%s: %q", path, body)
			}
		}
	}
	proxy := l.e.current.Load().own("a.test").proxy.(*routedProxy)
	for i, want := range []bool{true, true, false, true} {
		if k := proxy.routes[i].split.backends[0].proxy.Handler.(*httputil.ReverseProxy).Transport.(*cachedOrigins); k.closed == want {
			t.Errorf("route %d: closed %v", i, k.closed)
		}
	}
	for range 2 { // the cookie lets him in
		if status, _, h := l.do("GET", "a.test", "/team/a.css", nil, "Cookie", "s=1"); status != 200 || h.Get(cacheHeader) != "" {
			t.Errorf("behind a sign-in: %d %v", status, h)
		}
	}
	// Each side of a split has its own answers, so both keep their share.
	seen := map[string]int{}
	for range 100 {
		_, body, _ := l.ask("/split/a.css")
		seen[body]++
	}
	if seen["old"] < 20 || seen["new"] < 20 || len(seen) != 2 {
		t.Errorf("split: %v", seen)
	}
}

// A token is a sign-in too, also when it comes in a cookie.
func TestCacheWithTokens(t *testing.T) {
	l := newCacheLab(t, func(w http.ResponseWriter, r *http.Request) {
		who := ""
		if c, err := r.Cookie("sesi"); err == nil {
			who = c.Value
		}
		giving("application/json", forAll, `"`+who+`"`)(w, r)
	}, func(s *site) {
		s.Cache.Paths = []string{"/"}
		s.ApiSecurity.JWT = jwtCfg{Mode: "block", Cookie: "sesi", JWKS: keysOf("ed"), ExemptPaths: []string{"/open"}}
	})
	for _, mode := range []string{"block", "monitor"} {
		l.reload(func(s *site) { s.ApiSecurity.JWT.Mode = mode })
		for _, sub := range []string{"budi", "sari"} {
			token := testSigners()["ed"].token(strings.Replace(goodClaims(), `"10234"`, `"`+sub+`"`, 1))
			if status, body, h := l.do("GET", "a.test", "/me", nil, "Cookie", "sesi="+token); status != 200 || body != `"`+token+`"` || h.Get(cacheHeader) != "" {
				t.Errorf("%s: %s got %d %s %v", mode, sub, status, body, h)
			}
		}
	}
	l.ask("/open/x")
	if state, _, _ := l.ask("/open/x", "Cookie", "sesi=x"); state != "hit" {
		t.Errorf("a page that needs no token: %s", state)
	}
	l.reload(func(s *site) { s.ApiSecurity.JWT.Mode = "off" })
	if state, _, _ := l.ask("/me"); state != "miss" {
		t.Errorf("without tokens: %s", state)
	}
}

// A visitor who stays with one origin gets the answers of that origin.
func TestCacheWithSticky(t *testing.T) {
	name := func(who string) origin {
		return testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
			control := "private"
			if strings.HasPrefix(r.URL.Path, "/a/") {
				control = forAll
			}
			giving("text/css", control, who)(w, r)
		})
	}
	l := newCacheLab(t, nil, func(s *site) {
		s.Sticky.Mode = "cookie"
		s.Origins = []origin{name("one"), name("two")}
	})
	cookies := map[string]string{}
	for range 20 {
		if _, who, h := l.ask("/start"); cookies[who] == "" {
			cookies[who], _, _ = strings.Cut(h.Get("Set-Cookie"), ";")
		}
	}
	if len(cookies) != 2 {
		t.Fatal(cookies)
	}
	for range 5 {
		for who, cookie := range cookies {
			if state, body, h := l.ask("/a/x.css", "Cookie", cookie); body != who || h.Get("Set-Cookie") != "" {
				t.Errorf("bound to %s: %s from %q", who, state, body)
			}
		}
		l.ask("/a/x.css")
	}
	if n := l.store().results[cacheMiss].Load(); n != 3 {
		t.Errorf("%d questions for two origins and those without a cookie", n)
	}
}

// Each of these is also stopped by something else on an ordinary way through the engine.
func TestJudgeStandsAlone(t *testing.T) {
	c := compileCache(site{Cache: caching("/a")}, newAnswerCache(1<<20), ignoreReport)
	for _, x := range []struct {
		method, target string
		length         int64
		want           cacheAsk
	}{
		{"GET", "/a/x.css", 0, cacheLook}, {"GET", "/a", 0, cacheLook}, {"GET", "/b", 0, cacheUnlisted}, {"POST", "/b", 0, cacheUnlisted},
		{"GET", "/a/x.css", -1, cachePast}, {"GET", "/a/x.css", 4, cachePast}, // HTTP/2 needs no Content-Length for a body
		{"GET", "/a/%2e%2e/b", 0, cachePast}, {"GET", "/a/x%2fy", 0, cachePast}, {"GET", "/a/x;y", 0, cachePast},
		{"HEAD", "/a/x.css", 0, cachePast}, {"OPTIONS", "/a/x.css", 0, cachePast}, {"PUT", "/a/x.css", 4, cacheChange}, {"PURGE", "/a/x.css", 0, cacheChange},
	} {
		r := httptest.NewRequest(x.method, x.target, nil)
		r.ContentLength = x.length
		if got := c.judge(r); got != x.want {
			t.Errorf("%+v: %d", x, got)
		}
	}
}

// The origin of a visitor breaks down: what another one answers is not kept under its name.
func TestCacheWithStickyAndAFault(t *testing.T) {
	one := httptest.NewServer(giving("text/css", "private", "one"))
	l := newCacheLab(t, nil, func(s *site) {
		s.Sticky.Mode = "cookie"
		s.Origins = []origin{originEntry(one.URL), testOrigin(t, giving("text/css", forAll, "two"))}
	})
	cookie := ""
	for range 9 {
		if _, who, h := l.ask("/start"); who == "one" && cookie == "" {
			cookie, _, _ = strings.Cut(h.Get("Set-Cookie"), ";")
		}
	}
	one.CloseClientConnections()
	one.Close()
	if _, who, _ := l.ask("/a/x.css", "Cookie", cookie); who != "two" || cookie == "" {
		t.Fatalf("%q with %q", who, cookie)
	}
	s := l.store()
	s.mu.Lock()
	defer s.mu.Unlock()
	for e := s.recent.Front(); e != nil; e = e.Next() {
		if a := e.Value.(*keptAnswer); a.want.bound != "" {
			t.Errorf("kept for %s", a.want.bound)
		}
	}
}

func TestCacheAndClientCertificates(t *testing.T) {
	c := compileCache(site{Cache: caching("/")}, newAnswerCache(1<<20), ignoreReport)
	r := httptest.NewRequest("GET", "https://a.test/x.css", nil)
	r.TLS = &tls.ConnectionState{}
	if c.judge(r) != cacheLook {
		t.Error("without a certificate")
	}
	r.TLS.PeerCertificates = []*x509.Certificate{{}}
	if c.judge(r) != cachePast {
		t.Error("the origin is told who it is")
	}
}

// Everything around the cache still works on a kept answer.
func TestCacheWithDLPScriptAndCompression(t *testing.T) {
	const nik = "3173051206900001"
	page := "<html><head><title>x</title></head><body>" + nik + " " + longText + "</body></html>"
	l := newCacheLab(t, nil, func(s *site) {
		s.Mode, s.Dynamic.Enabled = "block", true
		s.Dlp = dlpCfg{Enabled: true, Mode: "redact", Detectors: dlpDetectors{NIK: true}}
		s.Compression = compressionCfg{Enabled: true, HTML: true}
	})
	browser := []string{"User-Agent", "Mozilla/5.0", "Accept", "text/html", "Accept-Encoding", "gzip, br"}
	l.answerWith(giving("text/html", forAll, page))
	for i, want := range []string{"miss", "hit", "hit"} {
		state, body, h := l.ask("/a/page", browser...)
		if body = unzip(t, body); state != want || strings.Contains(body, nik) || !strings.Contains(body, "317305********01") || !strings.Contains(body, string(scriptTag)) || !strings.HasSuffix(body, "</html>") {
			t.Errorf("%d: %s %v %.300s", i, state, h, body)
		}
	}
	// An attack is stopped although the answer is there.
	if status, _, _ := l.do("GET", "a.test", "/a/page", nil, append(browser, "Cookie", "id=1' UNION SELECT password FROM users--")...); status != 403 {
		t.Errorf("an attack on a kept page: %d", status)
	}
	// One packed copy serves everybody, with the tag of a packed answer.
	l.answerWith(giving("application/json", forAll, `"`+longText+`"`, `ETag: "v1"`))
	for i := range 4 {
		_, body, h := l.ask("/a/data", "Accept-Encoding", "gzip", "Cookie", "s=1", "Sec-Fetch-Site", "same-origin")
		if unzip(t, body) != `"`+longText+`"` || h.Get("Etag") != `W/"v1-wgz"` || h.Get("Vary") != "Accept-Encoding" || i > 0 && h.Get("Age") == "" {
			t.Errorf("%d: %v", i, h)
		}
	}
	if status, _, h := l.do("GET", "a.test", "/a/data", nil, "Accept-Encoding", "gzip", "If-None-Match", `W/"v1-wgz"`); status != 304 || h.Get("Etag") != `W/"v1-wgz"` {
		t.Errorf("asked again: %d %v", status, h)
	}
	if _, body, h := l.ask("/a/data"); body != `"`+longText+`"` || h.Get("Content-Encoding") != "" || h.Get("Etag") != `"v1"` {
		t.Errorf("who does not want it packed: %v", h)
	}
	if l.memory() != l.kept() {
		t.Errorf("%d bytes counted, %d kept", l.memory(), l.kept())
	}
}

// The packed copy is made once, without DLP in between.
func TestPackedCopyIsMadeOnce(t *testing.T) {
	l := newCacheLab(t, giving("text/css", forAll, longText), func(s *site) { s.Compression.Enabled = true })
	for range 5 {
		if _, body, _ := l.ask("/a/x.css", "Accept-Encoding", "gzip"); unzip(t, body) != longText {
			t.Fatal("wrong text")
		}
	}
	s := l.store()
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.recent.Front().Value.(*keptAnswer)
	if s.recent.Len() != 1 || len(a.packed) == 0 || a.size < int64(len(a.body)+len(a.packed)) || s.used != a.size {
		t.Errorf("%d answers, %d bytes packed, size %d, used %d", s.recent.Len(), len(a.packed), a.size, s.used)
	}
}

func TestCacheWarnings(t *testing.T) {
	for _, c := range []struct {
		cfg    cacheCfg
		change func(*site)
		field  string
		works  bool
	}{
		{cacheCfg{Enabled: true, Paths: []string{"/a/"}}, nil, "", true},
		{cacheCfg{Paths: []string{"*"}, MaxMB: ptr(-1)}, nil, "", false},
		{cacheCfg{Enabled: true}, nil, "cache.paths", false},
		{cacheCfg{Enabled: true, Paths: []string{" "}}, nil, "cache.paths[0]", false},
		{cacheCfg{Enabled: true, Paths: []string{"/a/", "/b/*"}}, nil, "cache.paths[1]", true},
		{cacheCfg{Enabled: true, Paths: []string{"https://a.test/a/"}}, nil, "cache.paths[0]", false},
		{cacheCfg{Enabled: true, Paths: []string{"/open", "/a/"}}, func(s *site) {
			s.ApiSecurity.JWT = jwtCfg{Mode: "monitor", ExemptPaths: []string{"/open/x"}}
		}, "cache.paths[1]", true},
		{cacheCfg{Enabled: true, Paths: []string{"/a/"}, MaxMB: ptr(0)}, nil, "cache.max_mb", true},
		{cacheCfg{Enabled: true, Paths: []string{"/a/"}, MaxMB: ptr(mostCacheMB)}, nil, "cache.max_mb", true},
		{cacheCfg{Enabled: true, Paths: []string{"/a/"}, StaleIfError: ptr(-1)}, nil, "cache.stale_if_error", true},
		{cacheCfg{Enabled: true, Paths: []string{"/a/"}}, func(s *site) { s.Mtls.Enabled = true }, "cache.enabled", false},
	} {
		s := site{Domain: "a.test", Cache: c.cfg}
		if c.change != nil {
			c.change(&s)
		}
		var fields []string
		for _, w := range gateWarnings(s) {
			if strings.HasPrefix(w.Field, "cache") {
				fields = append(fields, w.Field)
			}
		}
		got := compileCache(s, newAnswerCache(responseCacheBytes()), ignoreReport)
		if (got != nil) != c.works || c.field == "" && len(fields) > 0 || c.field != "" && (len(fields) == 0 || fields[0] != c.field) {
			t.Errorf("%+v: works %v, warnings %v", c.cfg, got != nil, fields)
		}
		if got != nil && (got.limit < 1<<20 || got.stale < 0) {
			t.Errorf("%+v: %+v", c.cfg, got)
		}
	}
	if compileCache(site{Cache: caching("/")}, newAnswerCache(0), ignoreReport) != nil {
		t.Error("RESPONSE_CACHE_MB=0")
	}
	for limit, want := range map[int64]int{0: 128, 512 << 20: 64, 2 << 30: 256, 64 << 30: 512} {
		if got := defaultResponseCacheMB(limit); got != want {
			t.Errorf("limit %d MB: %d MB for answers", limit>>20, got)
		}
	}
}

func TestCacheMetrics(t *testing.T) {
	l := newCacheLab(t, giving("text/css", forAll, "x"))
	l.ask("/a/x.css")
	l.ask("/a/x.css")
	l.ask("/a/x.css", "Range", "bytes=0-1")
	l.ask("/other")
	text := metricsText(l.e)
	for _, want := range []string{`cache_requests_total{result="hit"} 1`, `cache_requests_total{result="miss"} 1`, `cache_requests_total{result="bypass"} 1`,
		`cache_requests_total{result="stale"} 0`, "cache_evictions_total 0", "cache_bytes " + strconv.FormatInt(l.kept(), 10)} {
		if !strings.Contains(text, "\naerish_"+want+"\n") {
			t.Errorf("no %s", want)
		}
	}
}

func TestCacheLeavesNoGoroutines(t *testing.T) {
	l := newCacheLab(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "bad"):
			rawAnswer("Content-Length: 9", "x")(w, r)
		case strings.Contains(r.URL.Path, "large"):
			giving("text/css", forAll, strings.Repeat("x", 2*maxKept))(w, r)
		case strings.Contains(r.URL.Path, "private"):
			giving("text/css", "private", "x")(w, r)
		default:
			giving("text/css", forAll, "x", `ETag: "1"`)(w, r)
		}
	})
	visit := func(i int) {
		for _, kind := range []string{"bad", "large", "private", "good"} {
			req, _ := http.NewRequest("GET", fmt.Sprintf("http://%s/a/%s%d.css", l.http, kind, i), nil)
			req.Host = "a.test"
			if i%3 == 0 {
				req.Header.Set("If-None-Match", `"1"`)
			}
			c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: patience}
			if res, err := c.Do(req); err == nil {
				if i%2 == 0 {
					_, _ = io.Copy(io.Discard, res.Body)
				}
				_ = res.Body.Close()
			}
		}
	}
	var all sync.WaitGroup
	for i := range 40 {
		all.Go(func() { visit(i % 10) })
	}
	all.Wait()
	waitFor(t, "the goroutines to end", func() bool {
		stacks := make([]byte, 4<<20)
		stacks = stacks[:runtime.Stack(stacks, true)]
		return !bytes.Contains(stacks, []byte("coraza-waf.(*flight)")) && !bytes.Contains(stacks, []byte("coraza-waf.(*cacheTurn)")) && l.people() == 0
	})
	if l.memory() != l.kept() {
		t.Errorf("%d bytes counted, %d kept", l.memory(), l.kept())
	}
}

// A visitor who has the answer already leaves its rest to a timer. The timer holds his
// request with all its headers, so it has to end together with the answer.
func TestTimerEndsWithTheAnswer(t *testing.T) {
	release := make(chan struct{})
	end := sync.OnceFunc(func() { close(release) })
	defer end()
	l := newCacheLab(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Cache-Control", forAll)
		w.(http.Flusher).Flush()
		<-release
	})
	if status, body, _ := l.do("GET", "a.test", "/a/x.css", nil, "If-None-Match", "*"); status != 304 {
		t.Fatal(status, body)
	}
	s := l.store()
	s.mu.Lock()
	var f *flight
	for _, f = range l.site().flights {
	}
	s.mu.Unlock()
	if f == nil || f.limit.Load() == nil {
		t.Fatal("nothing ends an answer that nobody waits for")
	}
	end()
	<-f.end
	waitFor(t, "the answer to be kept", func() bool { return l.kept() > 0 })
	time.Sleep(20 * time.Millisecond)
	if f.limit.Load().Stop() {
		t.Error("the timer runs on")
	}
	// The answer may also end first.
	late := &flight{cache: &siteCache{store: newAnswerCache(1 << 20)}, cancel: func() {}, end: f.end, people: 1, over: true}
	takeSeat(t.Context(), late).leaveItRunning()
	if late.limit.Load().Stop() {
		t.Error("a timer for an answer that is over")
	}
}

// Everything at the same time, for the race detector: visitors, purges, changes, reloads,
// faults and a memory that is too small.
func TestCacheUnderPressure(t *testing.T) {
	var n atomic.Int64
	one := 1
	l := newCacheLab(t, func(w http.ResponseWriter, r *http.Request) {
		switch i := n.Add(1); {
		case r.Method == "POST":
			w.WriteHeader(204)
		case i%7 == 0:
			w.WriteHeader(502)
		case i%11 == 0:
			rawAnswer("Content-Length: 99999", "x")(w, r)
		case i%13 == 0:
			giving("text/css", "private", r.URL.Path)(w, r)
		default:
			giving("text/css", "public, max-age=1", r.URL.Path+strings.Repeat(" ", 50_000))(w, r)
		}
	}, func(s *site) { s.Cache.MaxMB, s.Compression.Enabled = &one, true })
	var all sync.WaitGroup
	for g := range 8 {
		all.Go(func() {
			for i := range 150 {
				path := "/a/" + strconv.Itoa((i*7+g)%40) + ".css"
				switch {
				case i%50 == 49 && g == 0:
					l.site().purge()
				case i%40 == 39 && g == 1:
					l.reload(func(s *site) { s.Cache.StaleIfError = ptr(i) })
				case i%30 == 29:
					l.do("POST", "a.test", path, nil)
				default:
					req, _ := http.NewRequest("GET", "http://"+l.http+path, nil)
					req.Host = "a.test"
					res, err := http.DefaultTransport.RoundTrip(req) // asks for gzip and unpacks it
					if err != nil {
						continue
					}
					body, err := io.ReadAll(res.Body)
					_ = res.Body.Close()
					if err == nil && res.StatusCode == 200 && strings.TrimSpace(string(body)) != path {
						t.Errorf("%s got the answer for %.40s", path, body)
					}
				}
			}
		})
	}
	all.Wait()
	waitFor(t, "the memory", func() bool { return l.memory() == l.kept() })
	if got := l.memory(); got > 1<<20 {
		t.Errorf("%d bytes for a site that may have 1 MB", got)
	}
}

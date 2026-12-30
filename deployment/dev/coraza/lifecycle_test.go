package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// writeSites replaces the site file of a lab and gives it a new time stamp.
func (l *originLab) writeSites(content string) {
	l.t.Helper()
	if err := os.WriteFile(l.e.sitesPath, []byte(content), 0o644); err != nil {
		l.t.Fatal(err)
	}
	later := time.Now().Add(time.Duration(stampCounter.Add(1)) * time.Second)
	_ = os.Chtimes(l.e.sitesPath, later, later)
}

var stampCounter atomic.Int64

func (l *originLab) control(method, path, key, body string) (int, string) {
	l.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Aerish-Key", key)
	rec := httptest.NewRecorder()
	l.e.controlHandler().ServeHTTP(rec, r)
	return rec.Code, rec.Body.String()
}

func siteJSON(t *testing.T, sites ...site) string {
	t.Helper()
	for i := range sites {
		if sites[i].Mode == "" {
			sites[i].Mode = "off"
		}
	}
	b, err := json.Marshal(sites)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// conssites1: a change that does not compile keeps the last good settings; other changes
// in the same file go live; unchanged sites keep their handler with all its state.
func TestReloadCannotHurt(t *testing.T) {
	o := []origin{testOrigin(t, answer("ok"))}
	lab := startOriginLab(t, site{Domain: "same.test", Origins: o}, site{Domain: "breaks.test", Origins: o})
	same, breaks := lab.e.siteFor("same.test"), lab.e.siteFor("breaks.test")
	lab.writeSites(siteJSON(t, site{Domain: "same.test", Origins: o}, site{Domain: "breaks.test"}, site{Domain: "new.test", Origins: o}))
	lab.e.load(false)
	if lab.e.siteFor("same.test") != same || lab.e.siteFor("breaks.test") != breaks {
		t.Error("handlers were replaced")
	}
	for _, host := range []string{"same.test", "breaks.test", "new.test"} {
		if s := lab.get(host, "/"); s != 200 {
			t.Errorf("%s: %d", host, s)
		}
	}
	st := lab.e.status()
	if len(st.Config.SiteErrors) != 1 || st.Config.SiteErrors[0].Domain != "breaks.test" || st.Config.SiteErrors[0].Serving != "last_good" {
		t.Errorf("site errors = %+v", st.Config.SiteErrors)
	}
	lab.writeSites("[{ damaged")
	lab.e.load(false)
	if s := lab.get("same.test", "/"); s != 200 {
		t.Errorf("after a damaged file: %d", s)
	}
	if st := lab.e.status(); !strings.Contains(st.Config.LastError, "sites.json could not be read") {
		t.Errorf("last_error = %q", st.Config.LastError)
	}
	lab.writeSites(`["same.test","new.test"]`) // a list, but not of sites
	lab.e.load(false)
	if s := lab.get("same.test", "/"); s != 200 {
		t.Errorf("after a list of names: %d", s)
	}
	lab.writeSites(siteJSON(t, site{Domain: "new.test", Origins: o}))
	lab.e.load(false)
	if s := lab.get("same.test", "/"); s != 404 {
		t.Errorf("a removed site answers %d", s)
	}
	if same.refs.Load() != 0 {
		t.Errorf("the removed handler is still held %d times", same.refs.Load())
	}
}

// gotls12, deploydocs7: a node that cannot serve says so, and starts from the previous
// good version when it can.
func TestStartWithDamagedSites(t *testing.T) {
	good := siteJSON(t, site{Domain: "a.test", Origins: []origin{{Addr: "127.0.0.1:1"}}})
	for name, c := range map[string]struct {
		file, bak string
		code      int
		health    string
	}{
		"nothing yet":       {"", "", 200, "ok sites=0\n"},
		"damaged":           {good[:20], "", 503, "not ready: sites.json could not be loaded\n"},
		"damaged, with bak": {good[:20], good, 200, "ok sites=1\n"},
		"missing, with bak": {"", good, 200, "ok sites=1\n"},
		"no site compiles":  {`[{"domain":"a.test"}]`, "", 503, "not ready: none of the configured sites can be served\n"},
		"empty list":        {`[]`, "", 200, "ok sites=0\n"},
	} {
		path := filepath.Join(t.TempDir(), "sites.json")
		if c.file != "" {
			_ = os.WriteFile(path, []byte(c.file), 0o644)
		}
		if c.bak != "" {
			_ = os.WriteFile(path+".bak", []byte(c.bak), 0o644)
		}
		e := newEngine(path, "standard", "")
		rec := httptest.NewRecorder()
		e.serveHealth(rec, httptest.NewRequest("GET", "/healthz", nil))
		if rec.Code != c.code || rec.Body.String() != c.health {
			t.Errorf("%s: %d %q", name, rec.Code, rec.Body.String())
		}
		if name == "damaged" { // repaired later: ready without a restart
			_ = os.WriteFile(path, []byte(good), 0o644)
			e.load(false)
			if e.siteFor("a.test") == nil || e.notReady() != "" {
				t.Error("a repaired file was not loaded")
			}
		}
		e.close()
	}
}

func TestAliases(t *testing.T) {
	a, b := []origin{testOrigin(t, answer("a"))}, []origin{testOrigin(t, answer("b"))}
	lab := startOriginLab(t,
		site{Domain: "a.test", Aliases: []string{"www.a.test", "*.a.test", "b.test"}, Origins: a},
		site{Domain: "b.test", Origins: b},
		site{Domain: "x.a.test", Aliases: []string{"www.a.test"}, Origins: b})
	for host, want := range map[string]string{
		"a.test": "a", "WWW.A.test:8080": "a", "any.a.test": "a", "a.test.": "a",
		"x.a.test": "b", "b.test": "b", "two.levels.a.test": "", "other.test": "",
	} {
		status, body, _ := lab.do("GET", host, "/", nil)
		if want == "" && status != 404 || want != "" && body != want {
			t.Errorf("%s: %d %.40q, want %q", host, status, body, want)
		}
	}
	if n := len(lab.e.status().Config.SiteErrors); n != 2 {
		t.Errorf("%d problems reported, want the two aliases that belong to others", n)
	}
}

// gopath19, gotls14: the origin receives the path exactly as it was sent.
func TestPathsAreNotTouched(t *testing.T) {
	var got string
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got = r.Method + " " + r.RequestURI + " " + string(body)
	})}})
	for _, path := range []string{"//a", "/img/https://x.test/y", "/a//b%20c", "/a%2F%2Fb", "/a/../b", "/a/./b/", "/%7Euser", "/?a=%2F;b=1&&", "/a?"} {
		answer := lab.raw(2*time.Second, "POST "+path+" HTTP/1.1\r\nHost: a.test\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc")
		if !strings.HasPrefix(answer, "HTTP/1.1 200") || got != "POST "+path+" abc" {
			t.Errorf("%s: %.30q, origin saw %q", path, answer, got)
		}
	}
}

func timingLab(t *testing.T, h http.HandlerFunc) *originLab {
	t.Setenv("CLIENT_IDLE_SECONDS", "1")
	return startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, h)}})
}

// gopath14, gotls6: what moves may last, what stands still is ended.
func TestSlowTransfersAreNotCut(t *testing.T) {
	lab := timingLab(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stream" {
			w.Header().Set("Content-Type", "text/event-stream")
			for i := range 8 {
				fmt.Fprintf(w, "data: %d\n\n", i)
				_ = http.NewResponseController(w).Flush()
				time.Sleep(300 * time.Millisecond)
			}
			return
		}
		n, err := io.Copy(io.Discard, r.Body)
		fmt.Fprintf(w, "%d %v", n, err)
	})
	upload := func(pieces int, pause time.Duration) string {
		c, err := net.Dial("tcp", lab.http)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", pieces*2000)
		for range pieces {
			if _, err := c.Write(bytes.Repeat([]byte("x"), 2000)); err != nil {
				break
			}
			time.Sleep(pause)
		}
		_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
		b, _ := io.ReadAll(c)
		return string(b)
	}
	t.Run("upload", func(t *testing.T) {
		t.Parallel()
		if a := upload(8, 300*time.Millisecond); !strings.HasSuffix(a, "16000 <nil>") {
			t.Errorf("a slow but steady upload: %q", a)
		}
	})
	t.Run("stream", func(t *testing.T) {
		t.Parallel()
		if s, body, _ := lab.do("GET", "a.test", "/stream", nil); s != 200 || strings.Count(body, "data:") != 8 {
			t.Errorf("event stream: %d %q", s, body)
		}
	})
	t.Run("stalled", func(t *testing.T) {
		t.Parallel()
		start := time.Now()
		c, err := net.Dial("tcp", lab.http)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_, _ = io.WriteString(c, "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 100\r\n\r\nabc")
		_ = c.SetReadDeadline(time.Now().Add(6 * time.Second))
		b, err := io.ReadAll(c)
		if err != nil || time.Since(start) > 4*time.Second {
			t.Errorf("a silent upload was kept for %s: %v", time.Since(start), err)
		}
		if !strings.HasPrefix(string(b), "HTTP/1.1 408") {
			t.Errorf("answer to a silent upload: %.60q", b)
		}
	})
}

// gopath10: closing the connection during the answer does not hide the attack.
func TestDisconnectIsStillRecorded(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "monitor", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		for range 800 {
			if _, err := w.Write(make([]byte, 64<<10)); err != nil {
				return
			}
		}
	})}})
	c, err := net.Dial("tcp", lab.http)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, "GET /?id=1%27%20OR%201=1--%20- HTTP/1.1\r\nHost: a.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n")
	_, _ = io.ReadFull(c, make([]byte, 32<<10))
	_ = c.Close()
	path := filepath.Join(logs, "detected-"+time.Now().UTC().Format(logDayLayout)+".jsonl")
	for i := 0; ; i++ {
		if b, _ := os.ReadFile(path); bytes.Contains(b, []byte("sql_injection")) {
			if n := bytes.Count(b, []byte("\n")); n != 1 {
				t.Errorf("%d events", n)
			}
			return
		}
		if i > 50 {
			t.Fatal("no event for the attack")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// CRS 950100 reports an application that answers 500. By then the visitor has the answer, so
// nothing was blocked: the log must not say so, and it is no reason for a ban.
func TestRulesOnAnswersOnlyRecord(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/rapor" {
			w.WriteHeader(http.StatusInternalServerError)
		}
		_, _ = io.WriteString(w, "from the application")
	})}})
	settings := &engineSettings{}
	settings.AutoBan.Enabled, settings.AutoBan.Blocks = true, 3
	lab.e.settings.cur.Store(settings)
	visit := func(path string) (int, string) {
		status, body, _ := lab.do("GET", "a.test", path, nil, "X-Forwarded-For", "203.0.113.8", "User-Agent", "Mozilla/5.0", "Accept", "*/*")
		return status, body
	}
	for range 5 {
		if status, body := visit("/rapor"); status != 500 || body != "from the application" {
			t.Fatalf("the answer of the application did not arrive: %d %.80q", status, body)
		}
	}
	if status, _ := visit("/"); status != 200 {
		t.Errorf("the visitor was banned for errors of the application: %d", status)
	}
	if status, _ := visit("/?id=1%27%20OR%201=1--%20-"); status != 403 {
		t.Errorf("attack: %d", status)
	}
	day := "-" + time.Now().UTC().Format(logDayLayout) + ".jsonl"
	if rows := waitAuditRows(t, filepath.Join(logs, "detected"+day), 1); rows[0].RuleID != "950100" || rows[0].StatusCode != 500 || rows[0].Action != "detected" {
		t.Errorf("recorded: %+v", rows[0])
	}
	for _, row := range waitAuditRows(t, filepath.Join(logs, "blocked"+day), 1) {
		if row.StatusCode != 403 || row.Threat != "sql_injection" {
			t.Errorf("not blocked, but the log says so: %+v", row)
		}
	}
}

// gopath11, conssites23: only a listed proxy can say that the visitor used HTTPS.
func TestRedirectCannotBeSkipped(t *testing.T) {
	o := []origin{testOrigin(t, answer("ok"))}
	t.Setenv("TRUSTED_PROXIES", "192.0.2.1")
	lab := startOriginLab(t, site{Domain: "a.test", Redirect: true, Origins: o})
	status, _, h := lab.do("GET", "a.test:8080", "/x//y?a=b", nil, "X-Forwarded-Proto", "https")
	if status != 301 || h.Get("Location") != "https://a.test/x//y?a=b" || h.Get("Strict-Transport-Security") != "" {
		t.Errorf("%d %q", status, h.Get("Location"))
	}
	t.Setenv("TRUSTED_PROXIES", "127.0.0.1")
	lab = startOriginLab(t, site{Domain: "a.test", Redirect: true, Origins: o})
	if s := lab.get("a.test", "/", "X-Forwarded-Proto", "https"); s != 200 {
		t.Errorf("through a listed proxy: %d", s)
	}
}

// gopath25: a page for people, JSON for programs, always with the reference.
func TestAnswersToBlockedVisitors(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{closedOrigin(t)}, PathRules: []pathRule{{Path: "/closed", Action: "block"}}})
	settings := &engineSettings{}
	settings.BlockPage.OrgName, settings.BlockPage.Contact = "Sekolah <Contoh>", "admin@a.test"
	lab.e.settings.cur.Store(settings)
	for _, c := range []struct {
		name, host, path string
		status           int
		headers          []string
		want             []string
	}{
		{"Indonesian page", "a.test", "/closed", 403, []string{"Accept", "text/html", "Accept-Language", "id-ID,id;q=0.9,en;q=0.8"}, []string{"Permintaan ditolak", "nggak kena!", "Dilindungi <b>Aerish WAF</b>", "Sekolah &lt;Contoh&gt;", "admin@a.test"}},
		{"English page", "a.test", "/closed", 403, []string{"Accept", "text/html", "Accept-Language", "en-US"}, []string{"Request blocked", "missed me!", "Protected by <b>Aerish WAF</b>"}},
		{"JSON", "a.test", "/closed", 403, []string{"Accept", "application/json"}, []string{`"error":"blocked"`, `"reference":"`}},
		{"form posted by a script", "a.test", "/closed", 403, []string{"Content-Type", "application/json", "Accept", "*/*"}, []string{`"error":"blocked"`}},
		{"origin down", "a.test", "/", 502, []string{"Accept", "text/html", "Accept-Language", "en"}, []string{"Site unavailable"}},
		{"unknown name", "zzz.test", "/", 404, []string{"Accept", "text/html", "Accept-Language", "en"}, []string{"Site not found"}},
	} {
		status, body, h := lab.do("GET", c.host, c.path, nil, c.headers...)
		if status != c.status || h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %v", c.name, status, h)
		}
		for _, want := range append(c.want, h.Get("X-Aerish-Request-Id")) {
			if want == "" || !strings.Contains(body, want) {
				t.Errorf("%s: %q is missing in %.300s", c.name, want, body)
			}
		}
		if secret := regexp.MustCompile(`path_rule|\b10\.\d+\.\d|127\.0\.0\.1|/closed`).FindString(body); secret != "" {
			t.Errorf("%s: the answer reveals %q", c.name, secret)
		}
		if s, b, _ := lab.do("HEAD", c.host, c.path, nil, c.headers...); s != c.status || b != "" {
			t.Errorf("%s HEAD: %d %q", c.name, s, b)
		}
	}
}

// Many programs send no Accept-Language. They get the language of the installation, everybody else keeps his own.
func TestLanguageOfVisitorsWhoNameNone(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{closedOrigin(t)}, Challenge: challengeCfg{Enabled: true}, PathRules: []pathRule{{Path: "/closed", Action: "block"}}})
	settings := &engineSettings{}
	lab.e.settings.cur.Store(settings)
	defer func() { defaultLang = "id" }()
	const id, en = "Permintaan ditolak", "Request blocked"
	for _, c := range []struct{ of, owner, accept, want string }{
		{"id", "auto", "", id}, {"en", "auto", "", en}, {"en", "auto", "*", en}, {"en", "", "", en},
		{"en", "auto", "id-ID,id;q=0.9", id}, {"id", "auto", "en-US", en}, {"id", "auto", "fr", en},
		{"en", "id", "", id}, {"id", "en", "", en},
	} {
		defaultLang, settings.BlockPage.Language = c.of, c.owner
		headers := []string{"Accept", "text/html"}
		if c.accept != "" {
			headers = append(headers, "Accept-Language", c.accept)
		}
		if _, page, _ := lab.do("GET", "a.test", "/closed", nil, headers...); !strings.Contains(page, c.want) {
			t.Errorf("%+v: %.300s", c, page)
		}
	}
	defaultLang, settings.BlockPage.Language = "en", "auto"
	for path, want := range map[string]string{"/closed": "The security system of this site refused your request.", "/": `<html lang="en">`} {
		accept := "application/json"
		if path == "/" { // the browser check
			accept = "text/html"
		}
		if _, body, h := lab.do("GET", "a.test", path, nil, "Accept", accept); !strings.Contains(body, want) || h.Get("Content-Language") != "en" {
			t.Errorf("%s: %q in %.300s", path, h.Get("Content-Language"), body)
		}
	}
}

// The Console shows the owner what a blocked visitor sees. UPDATE_PICTURES=1 writes the files again.
func TestConsoleShowsTheSamePicture(t *testing.T) {
	for _, lang := range []string{"id", "en"} {
		name := filepath.Join("..", "..", "local", "console", "public", "img", "blocked-"+lang+".svg")
		want := strings.Replace(pageScene(http.StatusForbidden, lang), `<svg class="scene"`, `<svg xmlns="http://www.w3.org/2000/svg"`, 1) + "\n"
		if os.Getenv("UPDATE_PICTURES") != "" {
			if err := os.WriteFile(name, []byte(want), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := os.ReadFile(name); err != nil || string(got) != want {
			t.Errorf("%s is not the picture of the block page (%v)", name, err)
		}
	}
}

// consui27
func TestHSTS(t *testing.T) {
	number := func(n int) *int { return &n }
	for want, c := range map[string]hstsCfg{
		"max-age=0":        {MaxAge: number(0), Preload: true},
		"max-age=31536000": {},
		"max-age=300; includeSubDomains; preload":      {MaxAge: number(300), IncludeSubdomains: true, Preload: true},
		"max-age=31536000; includeSubDomains; preload": {MaxAge: number(-5), IncludeSubdomains: true, Preload: true},
	} {
		if got := buildHSTS(c); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

// In a cluster many people write origins, and to the control port every gateway is a neighbour. So
// it matters who asks, whatever address led there: this gateway, another one or a Service.
func TestControlPortThroughASite(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ingress.json")
	t.Setenv("INGRESS_SITES_JSON", file)
	lab := startOriginLab(t, site{Domain: "secret.test", Origins: []origin{testOrigin(t, answer("ok"))}})
	control := testOrigin(t, lab.e.controlHandler().ServeHTTP)
	other := siteRoute{Path: "/logs", Origins: []origin{control}, RequestHeaders: &headerChanges{Set: []headerValue{{Name: "X-Own", Value: "1"}}}}
	tenant := func(name string) site {
		return site{Domain: name, Mode: "off", Routes: []siteRoute{other, {Path: "/", Origins: []origin{control}}}}
	}
	writeSites(t, file, tenant("tenant.test"), tenant("*"))
	lab.e.load(false)
	logged := authCaptureLog(t)
	for _, path := range []string{"/status", "/metrics", "/logs", "/bans"} {
		status, body, _ := lab.do("GET", "tenant.test", path, nil, "Connection", "X-Real-IP, X-Forwarded-Host, X-Request-Id", "X-Forwarded-Port", "443")
		if status != 404 || strings.Contains(body, "secret.test") {
			t.Errorf("%s through a site: %d %.200s", path, status, body)
		}
		if status, _ := lab.control("GET", path, "", ""); status == 404 {
			t.Errorf("%s asked directly: 404", path)
		}
	}
	if !strings.Contains(logged.String(), "control port") {
		t.Errorf("nobody is told: %s", logged.String())
	}
	// Without a name in the request there is none to pass on.
	if got := lab.raw(time.Second, "GET /status HTTP/1.0\r\n\r\n"); !strings.Contains(got, " 404 ") || strings.Contains(got, "secret.test") {
		t.Errorf("HTTP/1.0 without a host: %.300s", got)
	}
	if status := lab.get("tenant.test", "/healthz"); status != 200 {
		t.Errorf("/healthz is for everybody: %d", status)
	}
	// A proxy of the owner in front of the metrics is not a site of this WAF.
	for name, headers := range map[string][]string{
		"none": nil, "nginx": {"X-Real-IP", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host"},
		"ingress-nginx": {"X-Real-IP", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Request-Id", "X-Forwarded-Port"},
	} {
		r := httptest.NewRequest("GET", "/metrics", nil)
		r.RemoteAddr = "10.0.0.7:1"
		for _, h := range headers {
			r.Header.Set(h, "10.0.0.8")
		}
		rec := httptest.NewRecorder()
		if lab.e.controlHandler().ServeHTTP(rec, r); rec.Code != 200 {
			t.Errorf("behind %s: %d", name, rec.Code)
		}
	}
	if requestHeaderProblem("x-forwarded-port") == "" {
		t.Error("a site can pretend to be such a proxy")
	}
}

// Contract section 3: who may use the control port, and what validate and reload say.
func TestControlPort(t *testing.T) {
	o := []origin{testOrigin(t, answer("ok"))}
	lab := startOriginLab(t, site{Domain: "a.test", Origins: o})
	key := strings.Repeat("k", 40)
	settingsPath := filepath.Join(filepath.Dir(lab.e.sitesPath), "engine-settings.json")
	if err := os.WriteFile(settingsPath, []byte(`{"control_key":"`+key+`"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, peer := range []string{"8.8.8.8:1", "[2001:4860::1]:1"} {
		r := httptest.NewRequest("GET", "/status", nil)
		r.RemoteAddr = peer
		rec := httptest.NewRecorder()
		lab.e.controlHandler().ServeHTTP(rec, r)
		if rec.Code != 404 {
			t.Errorf("%s got %d", peer, rec.Code)
		}
	}
	for _, path := range []string{"/validate", "/reload"} {
		if code, _ := lab.control("POST", path, "wrong", "[]"); code != 403 {
			t.Errorf("%s with a wrong key: %d", path, code)
		}
	}
	code, body := lab.control("GET", "/status", "", "")
	var st map[string]any
	if code != 200 || json.Unmarshal([]byte(body), &st) != nil {
		t.Fatalf("status: %d %s", code, body)
	}
	for _, field := range []string{"engine", "version", "node", "started_at", "draining", "crs_version", "config", "origins", "security_log", "clickhouse", "geoip"} {
		if _, ok := st[field]; !ok {
			t.Errorf("/status has no %q", field)
		}
	}
	if st["crs_version"] != "4.25.3" {
		t.Errorf("crs_version = %v", st["crs_version"])
	}

	candidate := siteJSON(t,
		site{Domain: "a.test", Origins: o, GeoBlock: geoBlockCfg{Mode: "allow", Countries: []string{"ID"}}, CustomRules: []customRule{{Field: "uri", Op: "regex", Value: "(?=x)"}}},
		site{Domain: "bad.test"})
	code, body = lab.control("POST", "/validate", key, candidate)
	var v verdict
	if code != 200 || json.Unmarshal([]byte(body), &v) != nil {
		t.Fatalf("validate: %d %s", code, body)
	}
	if v.OK || v.Sites != 2 || len(v.Errors) != 1 || v.Errors[0].Domain != "bad.test" {
		t.Errorf("verdict = %+v", v)
	}
	fields := ""
	for _, w := range v.Warnings {
		fields += w.Field + " "
	}
	if !strings.Contains(fields, "geo_block") || !strings.Contains(fields, "custom_rules[0].value") {
		t.Errorf("warnings = %+v", v.Warnings)
	}
	if lab.e.siteFor("bad.test") != nil || lab.e.siteCount() != 1 {
		t.Error("a validation changed what is served")
	}

	lab.writeSites(siteJSON(t, site{Domain: "b.test", Origins: o}))
	if code, body := lab.control("POST", "/reload", key, ""); code != 200 || !strings.Contains(body, `"sites":1`) || lab.e.siteFor("b.test") == nil {
		t.Errorf("reload: %d %s", code, body)
	}
}

// Contract section 3: the self-test inspects and tells, and leaves no trace.
func TestSelftest(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	asked := false
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Origins: []origin{testOrigin(t, func(http.ResponseWriter, *http.Request) { asked = true })}})
	settings, key := &engineSettings{}, strings.Repeat("s", 40)
	settings.Selftest.Key, settings.Selftest.ExpiresAt = key, time.Now().Add(time.Minute).Unix()
	lab.e.settings.cur.Store(settings)
	ask := func(path string) (a selftestAnswer) {
		status, body, _ := lab.do("GET", "a.test", path, nil, "X-Aerish-Selftest", key, "User-Agent", "Mozilla/5.0", "Accept", "*/*")
		if status != 200 || json.Unmarshal([]byte(body), &a) != nil {
			t.Fatalf("%s: %d %s", path, status, body)
		}
		return a
	}
	if a := ask("/__aerish-selftest/?q=1%27%20OR%201=1--%20-"); a.Action != "blocked" || a.Status != 403 || a.Threat != "sql_injection" || a.RuleID == "" {
		t.Errorf("attack: %+v", a)
	}
	if a := ask("/__aerish-selftest/?q=halo"); a.Action != "allowed" || a.Status != 200 {
		t.Errorf("normal request: %+v", a)
	}
	if asked {
		t.Error("the origin was asked")
	}
	if files, _ := os.ReadDir(logs); len(files) != 0 {
		t.Errorf("the self-test was recorded: %v", files)
	}
	settings.Selftest.ExpiresAt = time.Now().Add(-time.Minute).Unix()
	if lab.get("a.test", "/__aerish-selftest/", "X-Aerish-Selftest", key, "User-Agent", "Mozilla/5.0", "Accept", "*/*"); !asked {
		t.Error("with an expired key it must be an ordinary request")
	}
}

// gotls11, gotls20: while draining, visitors are served and WebSockets get their time.
func TestDrainServesUntilTheEnd(t *testing.T) {
	t.Setenv("DRAIN_SECONDS", "5") // a slow computer needs its time for the two questions below
	t.Setenv("SHUTDOWN_TIMEOUT_SECONDS", "2")
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			return
		}
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = rw.Flush()
		_, _ = io.Copy(c, rw)
	})}})
	srv := lab.e.dataServer("")
	addr := lab.serve(srv, func(l net.Listener) net.Listener { return l })
	ws, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	_, _ = io.WriteString(ws, "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(ws)
	for line := ""; line != "\r\n"; {
		if line, err = br.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
	}
	echo := func(text string) error {
		_ = ws.SetDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(ws, text)
		_, err := io.ReadFull(br, make([]byte, len(text)))
		return err
	}
	start := time.Now()
	done := make(chan struct{})
	go func() { lab.e.shutdown(srv); close(done) }()
	for !lab.e.draining.Load() && time.Since(start) < 5*time.Second {
		time.Sleep(10 * time.Millisecond)
	}
	res, err := http.Get("http://" + addr + "/healthz")
	if err != nil || res.StatusCode != 503 {
		t.Errorf("health while draining: %v %v", res, err)
	}
	req, _ := http.NewRequest("GET", "http://"+addr+"/", nil)
	req.Host = "a.test"
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != 200 || !res.Close {
		t.Errorf("a visitor while draining: %+v %v", res, err)
	}
	time.Sleep(time.Until(start.Add(5300 * time.Millisecond)))
	if err := echo("still here"); err != nil {
		t.Errorf("the WebSocket was cut right after the drain: %v", err)
	}
	<-done
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("shutdown took %s", d)
	}
	if echo("x") == nil {
		t.Error("the WebSocket survived the shutdown")
	}
}

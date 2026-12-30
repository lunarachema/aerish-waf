package main

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCDPInjectorInjectsHTMLAndClearsAcceptEncoding(t *testing.T) {
	var acceptEncoding string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acceptEncoding = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("ETag", `"origin"`)
		page := "<!doctype html><html><head></head><body>ok</body></html>"
		w.Header().Set("Content-Length", strconv.Itoa(len(page)))
		_, _ = w.Write([]byte(page))
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	req.Header.Set("Accept-Encoding", "gzip")

	cdpInjector(next).ServeHTTP(rec, req)

	if acceptEncoding != "" {
		t.Fatalf("origin Accept-Encoding = %q, want empty", acceptEncoding)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `<script src="/__aerish/cdp.js" defer></script></head>`) {
		t.Fatalf("CDP script not injected before </head>: %s", body)
	}
	if got := rec.Header().Get("ETag"); got != "" {
		t.Fatalf("ETag = %q, want stripped after body rewrite", got)
	}
	if got, want := rec.Header().Get("Content-Length"), strconv.Itoa(len(body)); got != want {
		t.Fatalf("Content-Length = %q, want %q", got, want)
	}
}

func TestCDPInjectorLeavesNonHTMLAlone(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"head":"</head>"}`))
	})

	rec := httptest.NewRecorder()
	cdpInjector(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.test/api", nil))

	if strings.Contains(rec.Body.String(), "/__aerish/cdp.js") {
		t.Fatalf("CDP script injected into non-HTML response: %s", rec.Body.String())
	}
}

func TestCDPInjectorBuffersChunkedHTMLAcrossFlush(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><html><head>"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		_, _ = w.Write([]byte("</head><body>ok</body></html>"))
	})

	rec := httptest.NewRecorder()
	cdpInjector(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.test/", nil))

	body := rec.Body.String()
	if !strings.Contains(body, `<script src="/__aerish/cdp.js" defer></script></head>`) {
		t.Fatalf("CDP script not injected across flush: %s", body)
	}
}

// packingOrigin serves the same body packed or plain, as the visitor asks.
func packingOrigin(contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Vary", "Accept-Encoding")
		if !acceptsGzip(r) {
			_, _ = io.WriteString(w, body)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		_, _ = io.WriteString(z, body)
		_ = z.Close()
	}
}

// Only a page has to come unpacked. Everything else keeps the compression of the origin.
func TestInjectorKeepsCompressionOfTheOrigin(t *testing.T) {
	const page = "<!doctype html><html><head><title>Rapor</title></head><body>ok</body></html>"
	script := strings.Repeat("function tambah(a,b){return a+b}\n", 1000)
	for _, c := range []struct {
		title, dest, accept, kind, body string
		injected, packed                bool
	}{
		{"navigation", "document", "text/html,*/*;q=0.8", "text/html", page, true, false},
		{"iframe", "iframe", "text/html,*/*;q=0.8", "text/html", page, true, false},
		{"frame", "frame", "text/html,*/*;q=0.8", "text/html", page, true, false},
		{"old browser", "", "text/html,application/xhtml+xml,*/*;q=0.8", "text/html", page, true, false},
		{"service worker", "empty", "text/html,*/*;q=0.8", "text/html", page, true, false},
		{"script", "script", "*/*", "text/javascript", script, false, true},
		{"style", "style", "text/css,*/*;q=0.1", "text/css", script, false, true},
		{"script of an old browser", "", "*/*", "text/javascript", script, false, true},
		{"api", "empty", "application/json", "application/json", script, false, true},
	} {
		lab := startOriginLab(t, site{Domain: "a.test", Dynamic: dynamicProtectionCfg{Enabled: true}, Origins: []origin{testOrigin(t, packingOrigin(c.kind, c.body))}})
		headers := []string{"Accept-Encoding", "gzip, deflate, br", "Accept", c.accept}
		if c.dest != "" {
			headers = append(headers, "Sec-Fetch-Dest", c.dest)
		}
		_, body, h := lab.do("GET", "a.test", "/", nil, headers...)
		if got := h.Get("Content-Encoding") == "gzip"; got != c.packed {
			t.Errorf("%s: packed %v, want %v", c.title, got, c.packed)
		}
		if got := strings.Contains(body, string(scriptTag)); got != c.injected {
			t.Errorf("%s: script in the page %v, want %v", c.title, got, c.injected)
		}
		if c.packed && len(body) > len(c.body)/3 {
			t.Errorf("%s: %d of %d bytes were sent", c.title, len(body), len(c.body))
		}
	}
}

// Nobody inspects the paths under /__aerish/, so they must not be the way around the limits
// and the lists: who gets no page of the site gets nothing here either.
func TestOwnPathsCountForLimitsAndLists(t *testing.T) {
	o := []origin{testOrigin(t, answer("the site"))}
	check := challengeCfg{Enabled: true}
	lab := maintenanceLab(t,
		site{Domain: "a.test", Challenge: check, Origins: o, AccessRules: accessRules{BlockIPs: []string{"203.0.113.8"}, TrustedIPs: []string{"203.0.113.9"}},
			// For this visitor the owner's own rules must not break the check itself.
			CustomRules: []customRule{{Field: "method", Op: "equals", Value: "POST"}}},
		site{Domain: "rate.test", Challenge: check, Origins: o, RateLimit: rateLimitCfg{Enabled: true, Rate: 1, Burst: 3}, AccessRules: accessRules{TrustedIPs: []string{"203.0.113.9"}}},
		site{Domain: "few.test", Challenge: check, Origins: o, ConnLimit: 1})
	settings := &engineSettings{}
	settings.AutoBan.Enabled, settings.AutoBan.Blocks = true, 1
	lab.e.settings.cur.Store(settings)
	for _, ip := range []string{"203.0.113.7", "203.0.113.9"} {
		lab.e.bans.attack(settings, net.ParseIP(ip), "sqli")
	}
	paths := []string{"/__aerish/challenge", "/__aerish/cdp.js", "/__aerish/cdp/report", "/__aerish/challenge/solve"}
	for ip, want := range map[string]int{"203.0.113.5": 200, "203.0.113.7": 403, "203.0.113.8": 403, "203.0.113.9": 200} {
		for _, path := range paths[:2] {
			if s, _, _ := lab.from(ip, "GET", "a.test", path); s != want {
				t.Errorf("%s from %s: %d, want %d", path, ip, s, want)
			}
		}
	}

	// A visitor solves the check although the owner refuses POST.
	_, page, _ := lab.from("203.0.113.5", "GET", "a.test", "/", asBrowser...)
	cfg := pageSettings(t, page)
	if s, _ := lab.sendSolution("a.test", cfg.Ticket, solve(cfg.Ticket, cfg.Puzzles, cfg.Bits), "X-Forwarded-For", "203.0.113.5"); s != 200 {
		t.Errorf("the solution was refused: %d", s)
	}

	refused := map[string]int{}
	for i := range 40 {
		for _, ip := range []string{"203.0.113.5", "203.0.113.9"} {
			if s, _, _ := lab.from(ip, "GET", "rate.test", paths[i%len(paths)]); s == http.StatusTooManyRequests {
				refused[ip]++
			}
		}
	}
	if refused["203.0.113.5"] < 25 || refused["203.0.113.9"] != 0 {
		t.Errorf("a flood was refused %d times, the trusted visitor %d times", refused["203.0.113.5"], refused["203.0.113.9"])
	}

	limit := lab.e.siteFor("few.test").connLimit
	if !limit.acquire("203.0.113.5") {
		t.Fatal("no place")
	}
	if s, _, _ := lab.from("203.0.113.5", "GET", "few.test", paths[1]); s != http.StatusTooManyRequests {
		t.Errorf("beside the open request: %d", s)
	}
	limit.release("203.0.113.5")
	if s, _, _ := lab.from("203.0.113.5", "GET", "few.test", paths[1]); s != 200 {
		t.Errorf("after it: %d", s)
	}
}

// The tokens of the script cost nothing. Somebody who fills the memory for used ones with
// them must not shut everybody else out of the sites with the browser check.
func TestUsedTokensShutNobodyOut(t *testing.T) {
	lab := challengeLab(t)
	b := lab.e.check
	q := &reqInfo{site: lab.e.siteFor("a.test"), ip: net.ParseIP("203.0.113.5")}
	for range mostUsedTickets + 10 {
		body, _ := json.Marshal(map[string]any{"token": b.issue("form", q, time.Hour), "filled": true})
		b.filledTrap(request("POST", "/__aerish/cdp/verify", string(body)), q)
	}
	if n := len(b.used); n > mostUsedTickets {
		t.Errorf("%d tokens are kept", n)
	}
	_, page, _ := lab.do("GET", "a.test", "/", nil, asBrowser...)
	cfg := pageSettings(t, page)
	if s, cookie := lab.sendSolution("a.test", cfg.Ticket, solve(cfg.Ticket, cfg.Puzzles, cfg.Bits)); s != 200 || cookie == "" {
		t.Errorf("an honest visitor after the flood: %d", s)
	}
	// The expired ones are looked for once a second, not at every request of the flood.
	later := time.Now().Add(ticketTime + time.Second)
	b.swept, b.now = later, func() time.Time { return later }
	if b.useOnce("x"); len(b.used) != mostUsedTickets {
		t.Errorf("%d tokens are left, all were looked at again", len(b.used))
	}
	b.swept = later.Add(-time.Second)
	if b.useOnce("x"); len(b.used) != 1 || b.useOnce("x") {
		t.Errorf("%d tokens after the flood, or one counts twice", len(b.used))
	}
}

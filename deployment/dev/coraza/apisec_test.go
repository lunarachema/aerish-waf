package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestAPISecurity(t *testing.T) {
	rules := func(text string) *apiRules {
		var cfg apiSecurityCfg
		if err := json.Unmarshal([]byte(text), &cfg); err != nil {
			t.Fatal(err)
		}
		return compileAPISecurity(cfg, ignoreReport)
	}
	if rules(`{"enabled":true,"require_auth":{"enabled":false},"allowed_methods":[]}`) != nil {
		t.Error("nothing is switched on")
	}
	auth := `{"require_auth":{"enabled":true,"header":"X-Api-Key"}}`
	methods := `{"allowed_methods":["get","POST"]}`
	onlyJSON := `{"json_only":true}`
	spec := `{"openapi":{"enabled":true,"rules":[{"method":"GET","pathRegex":"^\\/users\\/[^/]+/?(\\?.*)?$"},{"method":"POST","pathRegex":"^\\/users/?(\\?.*)?$"}]}}`
	jsonBody := []string{"Content-Type", "application/json; charset=utf-8"}
	for _, c := range []struct {
		name, rules string
		r           *http.Request
		ok          bool
	}{
		{"with key", auth, request("GET", "/", "", "X-Api-Key", "1"), true},
		{"without key", auth, request("GET", "/", ""), false},
		{"empty key", auth, request("GET", "/", "", "X-Api-Key", " "), false},
		{"preflight carries no key", auth, request("OPTIONS", "/", "", "Origin", "https://b.test", "Access-Control-Request-Method", "GET"), true},
		{"OPTIONS that is no preflight", auth, request("OPTIONS", "/", ""), false},
		{"certificate validation", auth, request("GET", acmeChallengePrefix+"x", ""), true},

		{"allowed", methods, request("GET", "/", ""), true},
		{"HEAD like GET", methods, request("HEAD", "/", ""), true},
		{"not allowed", methods, request("DELETE", "/", ""), false},
		{"hidden behind POST", methods, request("POST", "/", "", "X-HTTP-Method-Override", "DELETE"), false},
		{"preflight for DELETE", methods, request("OPTIONS", "/", "", "Origin", "x", "Access-Control-Request-Method", "DELETE"), false},

		{"JSON", onlyJSON, request("POST", "/", "{}", jsonBody...), true},
		{"JSON of a kind", onlyJSON, request("POST", "/", "{}", "Content-Type", "application/vnd.api+json"), true},
		{"nothing sent", onlyJSON, request("POST", "/logout", ""), true},
		{"form", onlyJSON, request("POST", "/", "a=1", "Content-Type", "application/x-www-form-urlencoded"), false},
		{"no type", onlyJSON, request("POST", "/", "{}"), false},
		{"only looks like JSON", onlyJSON, request("POST", "/", "a=1", "Content-Type", "application/jsonx"), false},
		{"two types", onlyJSON, request("POST", "/", "a=1", "Content-Type", "application/json", "Content-Type", "text/xml"), false},
		{"two types in one", onlyJSON, request("POST", "/", "a=1", "Content-Type", "application/json, text/xml"), false},

		{"in the file", spec, request("GET", "/users/5?x=1", ""), true},
		{"slash at the end", spec, request("GET", "/users/5/", ""), true},
		{"other method", spec, request("DELETE", "/users/5", ""), false},
		{"other page", spec, request("GET", "/admin", ""), false},
		{"below", spec, request("GET", "/users/5/roles", ""), false},
		{"dots", spec, request("GET", "/users/..%2fadmin", ""), false},
		{"path parameter", spec, request("GET", "/users/..;/admin", ""), false},
		{"rewritten", spec, request("GET", "/users/5", "", "X-Original-URL", "/admin"), false},
		{"in the query", spec, request("GET", "/admin?/users/5", ""), false},

		{"no entry works", `{"openapi":{"enabled":true,"rules":[{"method":"GET","pathRegex":"^/(?=a)"}]}}`, request("GET", "/a", ""), false},
	} {
		if no := rules(c.rules).check(c.r); (no == nil) != c.ok {
			t.Errorf("%s: %+v", c.name, no)
		}
	}
}

func TestParseBodySize(t *testing.T) {
	for text, want := range map[string]int64{"50m": 50 << 20, " 1G ": 1 << 30, "500 k": 500 << 10, "1048576": 1 << 20, "0": 0, "": -1, "-1": -1, "5x": -1, "m": -1, "99999999999g": -1} {
		n, ok := parseBodySize(text)
		if ok != (want >= 0) || ok && n != want {
			t.Errorf("%q: %d %v", text, n, ok)
		}
	}
	if n := compileBodyLimit(bodyLimitCfg{}, 7, ignoreReport); n != 7 {
		t.Errorf("missing: %d", n)
	}
	if n := compileBodyLimit(bodyLimitCfg{MaxBodySize: "0"}, 7, ignoreReport); n != 0 {
		t.Errorf("no limit: %d", n)
	}
}

// gotls18: always 413, an event, and the origin is not blamed.
func TestBodyLimit(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	finished := 0
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if n, err := io.Copy(io.Discard, r.Body); err == nil && r.Method == "POST" {
			finished = int(n)
		}
	})
	lab := startOriginLab(t,
		site{Domain: "block.test", Mode: "block", Origins: []origin{o}, BodyLimit: bodyLimitCfg{MaxBodySize: "1k"}},
		site{Domain: "off.test", Mode: "off", Origins: []origin{o}, BodyLimit: bodyLimitCfg{MaxBodySize: "1k"}},
		site{Domain: "bypass.test", Mode: "block", Origins: []origin{o}, BodyLimit: bodyLimitCfg{MaxBodySize: "1k"}, BypassRules: []bypassRule{{Path: "/"}}})
	head := "POST / HTTP/1.1\r\nHost: %\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nContent-Type: application/x-www-form-urlencoded\r\n"
	chunk := "100\r\n" + strings.Repeat("x", 256) + "\r\n"
	for _, host := range []string{"block.test", "off.test", "bypass.test"} {
		h := strings.Replace(head, "%", host, 1)
		for name, message := range map[string]string{
			"announced": h + "Content-Length: 1025\r\n\r\n",
			"expect":    h + "Content-Length: 1025\r\nExpect: 100-continue\r\n\r\n",
			"chunked":   h + "Transfer-Encoding: chunked\r\n\r\n" + strings.Repeat(chunk, 4) + "1\r\nx\r\n0\r\n\r\n",
		} {
			if a := lab.raw(time.Second, message); !strings.HasPrefix(a, "HTTP/1.1 413") {
				t.Errorf("%s, %s: %.60q", host, name, a)
			}
		}
		if a := lab.raw(3*time.Second, h+"Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n"+strings.Repeat(chunk, 4)+"0\r\n\r\n"); !strings.HasPrefix(a, "HTTP/1.1 200") || finished != 1024 {
			t.Errorf("%s, exactly the limit: %.60q, origin read %d", host, a, finished)
		}
		finished = 0
	}
	for _, h := range lab.e.originHealth() {
		if !h.Healthy {
			t.Errorf("the origin was blamed: %+v", h)
		}
	}
	rows := waitAuditRows(t, logs+"/blocked-"+time.Now().UTC().Format(logDayLayout)+".jsonl", 9)
	n := 0
	for _, row := range rows {
		if row.Threat == "body_limit" && row.StatusCode == 413 {
			n++
		}
	}
	if n != 9 {
		t.Errorf("%d events, want 9: %+v", n, rows)
	}
}

// An upload is passed on while it arrives, not collected first.
func TestLargeUploadStreams(t *testing.T) {
	arrived := make(chan struct{})
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadFull(r.Body, make([]byte, 1<<20))
		close(arrived)
		_, _ = io.Copy(io.Discard, r.Body)
	})
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "monitor", Origins: []origin{o}})
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(make([]byte, 4<<20))
		select {
		case <-arrived:
		case <-time.After(5 * time.Second):
			_ = pw.CloseWithError(io.ErrUnexpectedEOF)
		}
		_ = pw.Close()
	}()
	if s, _, _ := lab.do("POST", "a.test", "/", pr, "Content-Type", "text/plain", "User-Agent", "Mozilla/5.0", "Accept", "*/*"); s != 200 {
		t.Errorf("status %d", s)
	}
}

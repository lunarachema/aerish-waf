package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCORSOrigins(t *testing.T) {
	allow := func(origins ...string) *compiledCORS {
		c, err := (&routeCORS{Origins: origins, Credentials: true}).compile()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, c := range []struct {
		list        []string
		origin      string
		ok, trusted bool
	}{
		{[]string{"https://a.test"}, "https://a.test", true, true},
		{[]string{"HTTPS://A.test"}, "https://a.TEST", true, true},
		{[]string{"https://a.test"}, "http://a.test", false, false},
		{[]string{"https://a.test"}, "https://a.test.evil.test", false, false},
		{[]string{"https://a.test"}, "https://xa.test", false, false},
		{[]string{"https://a.test"}, "https://b.a.test", false, false},
		{[]string{"https://a.test"}, "https://a.test:8443", false, false},
		{[]string{"https://a.test:443"}, "https://a.test", true, true},
		{[]string{"http://a.test:8080"}, "http://a.test:8080", true, true},
		{[]string{"https://*.a.test"}, "https://b.a.test", true, true},
		{[]string{"https://*.a.test"}, "https://a.test", false, false},
		{[]string{"https://*.a.test"}, "https://.a.test", false, false},
		{[]string{"https://*.a.test"}, "https://c.b.a.test", false, false},
		{[]string{"https://*.a.test"}, "https://b-a.test", false, false},
		{[]string{"https://*.a.test"}, "https://xa.test", false, false},
		{[]string{"https://*.a.test"}, "https://evil.test/.a.test", false, false},
		{[]string{"https://*.a.test"}, "https://evil.test?.a.test", false, false},
		{[]string{"https://*.a.test"}, "https://evil.test#.a.test", false, false},
		{[]string{"https://*.a.test"}, "https://x@b.a.test", false, false},
		{[]string{"https://*.a.test:8443"}, "https://b.a.test:8443", true, true},
		{[]string{"https://*.a.test:8443"}, "https://b.a.test", false, false},
		{[]string{"https://**.a.test"}, "https://c.b.a.test", true, true},
		{[]string{"https://**.a.test"}, "https://b.a.test", true, true},
		{[]string{"https://**.a.test"}, "https://a.test", false, false},
		{[]string{"https://*"}, "https://any.test", true, true},
		{[]string{"https://*"}, "http://any.test", false, false},
		{[]string{"*"}, "https://any.test", true, false},
		{[]string{"*", "https://a.test"}, "https://a.test", true, true},
		{[]string{"*"}, "null", true, false},
		{[]string{"null"}, "null", true, false},
		{[]string{"https://a.test"}, "null", false, false},
		{[]string{"http://[2001:db8::1]:81"}, "http://[2001:db8::1]:81", true, true},
		{[]string{"a.test", "https://", "https://a*.test", "https://x.*.test"}, "https://a.test", false, false},
		{nil, "https://a.test", false, false},
		{[]string{"*"}, "nonsense", false, false},
		{[]string{"*"}, "https://a.test\"", false, false},
	} {
		origin, trusted := allow(c.list...).allows([]string{c.origin})
		if (origin != "") != c.ok || trusted != c.trusted || c.ok && origin != c.origin {
			t.Errorf("%v, %s: got %q %v", c.list, c.origin, origin, trusted)
		}
	}
	if origin, _ := allow("https://a.test").allows([]string{"https://a.test", "https://b.test"}); origin != "" {
		t.Error("two Origin headers")
	}
	if n := len((&routeCORS{Origins: []string{"a.test", "*"}, Credentials: true, Headers: []string{"X A"}}).warnings()); n != 3 {
		t.Errorf("%d warnings", n)
	}
	if c, err := (*routeCORS)(nil).compile(); c != nil || err != nil {
		t.Error("CORS without settings")
	}
}

func corsHas(h http.Header) (out []string) {
	for name := range h {
		if strings.HasPrefix(name, "Access-Control-") {
			out = append(out, name)
		}
	}
	return out
}

func TestCORSOnRoutes(t *testing.T) {
	reached := 0
	app := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		reached++
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", "https://of-the-app.test")
		h.Set("Access-Control-Allow-Credentials", "true")
		h.Set("Vary", "Accept-Encoding")
		h.Set("Trailer", "X-End")
		_, _ = io.WriteString(w, "ok")
		_ = http.NewResponseController(w).Flush()
		h.Set("X-End", "done")
	})
	some := 60
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{
		{Path: "/one", Origins: []origin{app}, CORS: &routeCORS{Origins: []string{"https://b.test"}, Credentials: true, Expose: []string{"X-One", "X-Two"}}},
		{Path: "/all", Origins: []origin{app}, CORS: &routeCORS{Origins: []string{"*"}, Methods: []string{"*"}, Headers: []string{"*"}, Expose: []string{"*"}, MaxAge: &some}},
		{Path: "/ask", Origins: []origin{app}, CORS: &routeCORS{Origins: []string{"https://b.test"}, Methods: []string{"*"}, Headers: []string{"*"}, Expose: []string{"*"}, Credentials: true}},
		{Path: "/risky", Origins: []origin{app}, CORS: &routeCORS{Origins: []string{"*"}, Credentials: true}},
		{Path: "/locked", Origins: []origin{app}, CORS: &routeCORS{Origins: []string{"https://b.test"}, Credentials: true}, Auth: &routeAuth{Basic: authUsers("r", "ana", authSHA)}},
		{Path: "/down", Origins: []origin{closedOrigin(t)}, CORS: &routeCORS{Origins: []string{"https://b.test"}}},
		{Path: "/", Origins: []origin{app}},
	}})
	expect := func(what string, h http.Header, want map[string]string) {
		t.Helper()
		for name, value := range want {
			if got := strings.Join(h.Values(name), "|"); got != value {
				t.Errorf("%s: %s %q, want %q", what, name, got, value)
			}
		}
	}
	preflight := func(path, from string) (int, http.Header) {
		status, body, h := lab.do("OPTIONS", "a.test", path, nil, "Origin", from, "Access-Control-Request-Method", "PUT", "Access-Control-Request-Headers", "authorization,x-tenant")
		if body != "" {
			t.Errorf("preflight %s: body %q", path, body)
		}
		return status, h
	}

	status, h := preflight("/one", "https://b.test")
	expect("preflight", h, map[string]string{
		"Access-Control-Allow-Origin": "https://b.test", "Access-Control-Allow-Credentials": "true", "Access-Control-Allow-Methods": corsDefaultMethods,
		"Access-Control-Allow-Headers": corsDefaultHeaders, "Access-Control-Max-Age": "1728000", "Vary": "Origin",
	})
	denied, h2 := preflight("/one", "https://evil.test")
	if status != 204 || denied != 204 || len(corsHas(h2)) != 0 || h2.Get("Vary") != "Origin" {
		t.Errorf("preflight: %d, %d %v", status, denied, h2)
	}
	_, h = preflight("/all", "https://any.test")
	expect("preflight for all", h, map[string]string{"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "", "Access-Control-Allow-Methods": "*",
		"Access-Control-Allow-Headers": "*", "Access-Control-Max-Age": "60", "Vary": ""})
	_, h = preflight("/ask", "https://b.test")
	expect("preflight with credentials", h, map[string]string{"Access-Control-Allow-Methods": "PUT", "Access-Control-Allow-Headers": "authorization,x-tenant", "Access-Control-Expose-Headers": "",
		"Vary": "Origin|Access-Control-Request-Method|Access-Control-Request-Headers"})
	// A browser sends no password with a preflight request.
	if status, h = preflight("/locked", "https://b.test"); status != 204 || h.Get("Access-Control-Allow-Origin") == "" {
		t.Errorf("preflight of a route with a sign-in: %d %v", status, h)
	}
	if reached != 0 {
		t.Errorf("a preflight request reached the application")
	}

	_, body, h := lab.do("GET", "a.test", "/one", nil, "Origin", "https://b.test")
	expect("request", h, map[string]string{"Access-Control-Allow-Origin": "https://b.test", "Access-Control-Allow-Credentials": "true", "Access-Control-Expose-Headers": "X-One,X-Two", "Vary": "Accept-Encoding|Origin"})
	if body != "ok" {
		t.Errorf("body %q", body)
	}
	for _, headers := range [][]string{{"Origin", "https://evil.test"}, nil} {
		if _, _, h = lab.do("GET", "a.test", "/one", nil, headers...); len(corsHas(h)) != 0 || !strings.Contains(strings.Join(h["Vary"], ","), "Origin") {
			t.Errorf("%v: %v", headers, h)
		}
	}
	_, _, h = lab.do("GET", "a.test", "/risky", nil, "Origin", "https://evil.test")
	expect("* with credentials", h, map[string]string{"Access-Control-Allow-Origin": "https://evil.test", "Access-Control-Allow-Credentials": ""})
	_, _, h = lab.do("GET", "a.test", "/", nil, "Origin", "https://evil.test")
	expect("without cors", h, map[string]string{"Access-Control-Allow-Origin": "https://of-the-app.test"})

	// Our own pages have the headers too, so that a script can read the status.
	for path, want := range map[string]int{"/locked": 401, "/down": 502} {
		status, _, h := lab.do("GET", "a.test", path, nil, "Origin", "https://b.test")
		if status != want || h.Get("Access-Control-Allow-Origin") != "https://b.test" {
			t.Errorf("%s: %d %v", path, status, h)
		}
	}
	// OPTIONS that is no preflight request is one for the application, behind the sign-in.
	if status, _, _ = lab.do("OPTIONS", "a.test", "/locked", nil, "Origin", "https://b.test"); status != 401 {
		t.Errorf("OPTIONS without a password: %d", status)
	}
}

func TestCORSKeepsTheWriter(t *testing.T) {
	c, _ := (&routeCORS{Origins: []string{"*"}}).compile()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w, _ = c.handle(w, r)
		control := http.NewResponseController(w)
		if err := control.EnableFullDuplex(); err != nil {
			t.Error(err)
		}
		w.Header().Set("Trailer", "X-End")
		if err := control.Flush(); err != nil { // sends the headers
			t.Error(err)
		}
		_, _ = io.WriteString(w, "ok")
		w.Header().Set("X-End", "done")
	}))
	defer srv.Close()
	res, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	_, _ = io.ReadAll(res.Body)
	if res.Header.Get("Access-Control-Allow-Origin") != "*" || res.Trailer.Get("X-End") != "done" {
		t.Errorf("%v, trailer %v", res.Header, res.Trailer)
	}
}

func TestCORSCostsNothingWithout(t *testing.T) {
	c, _ := (&routeCORS{Origins: []string{"https://a.test", "https://*.b.test"}, Credentials: true}).compile()
	lines := []string{"https://x.b.test"}
	if n := testing.AllocsPerRun(100, func() { c.allows(lines) }); n != 0 {
		t.Errorf("%v allocations", n)
	}
}

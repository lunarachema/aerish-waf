package main

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// The first lines are the table of the Gateway API (HTTPPathModifier.replacePrefixMatch).
func TestReplacePrefix(t *testing.T) {
	for _, c := range [][4]string{
		{"/foo/bar", "/foo", "/xyz", "/xyz/bar"},
		{"/foo/bar", "/foo", "/xyz/", "/xyz/bar"},
		{"/foo/bar", "/foo/", "/xyz", "/xyz/bar"},
		{"/foo/bar", "/foo/", "/xyz/", "/xyz/bar"},
		{"/foo", "/foo", "/xyz", "/xyz"},
		{"/foo/", "/foo", "/xyz", "/xyz/"},
		{"/foo/bar", "/foo", "", "/bar"},
		{"/foo/", "/foo", "", "/"},
		{"/foo", "/foo", "", "/"},
		{"/foo/", "/foo", "/", "/"},
		{"/foo", "/foo", "/", "/"},
		{"/foo/a%2Fb%20c", "/foo", "/x%2Fy", "/x%2Fy/a%2Fb%20c"},
		{"/%66oo/a%20b", "/foo", "/x%20y", "/x%20y/a%20b"},
		{"/%66oo/a%2Fb", "/foo", "/x", "refused"},
		{"/caf%C3%A9/a", "/café", "/x", "/x/a"},
		{"/a", "/", "/xyz", "/xyz/a"},
		{"/foo/%252e%252e/a", "/foo", "/x", "/x/%252e%252e/a"},
	} {
		cr, err := compileRoute(site{Domain: "a.test"}, siteRoute{Path: c[1], ReplacePrefix: &c[2]}, nil)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", c[0]+"?q=%2F", nil)
		got := "refused"
		if out, ok := cr.rewritten(r); ok {
			got = out.URL.EscapedPath()
			if out.URL.RawQuery != "q=%2F" || r.URL.EscapedPath() != c[0] {
				t.Errorf("%v: query %q, the request itself now has %q", c, out.URL.RawQuery, r.URL.EscapedPath())
			}
		}
		if got != c[3] {
			t.Errorf("%s with %s -> %q: got %s, want %s", c[0], c[1], c[2], got, c[3])
		}
	}
}

func TestRewritePathAndHost(t *testing.T) {
	lab := startOriginLab(t, matchSite(t, `[
		{"path":"/full","rewrite_path":"/one%2Ftwo","origins":$1},
		{"path":"/exact","match":"exact","rewrite_path":"","origins":$1},
		{"path":"/host","rewrite_host":"Inner.test:81","origins":$1},
		{"path":"/host-origin","rewrite_host":"inner.test","origin_options":{"host_header":"origin"},"origins":$1},
		{"path":"/split","rewrite_host":"inner.test","backends":[{"weight":1,"origins":$1},{"weight":1,"origins":$1}]},
		{"path":"/","origins":$1}]`, testOrigin(t, echoHeaders)))
	for path, want := range map[string][2]string{
		"/full/x?a=1":  {"/one%2Ftwo?a=1", ""},
		"/exact":       {"/", ""},
		"/host":        {"/host", "inner.test:81"},
		"/host-origin": {"/host-origin", "inner.test"},
		"/split":       {"/split", "inner.test"},
		"/":            {"/", ""},
	} {
		_, body, _ := lab.do("GET", "a.test", path, nil)
		h := seenHeaders(t, body)
		if h.Get("Url") != want[0] || want[1] != "" && h.Get("Host") != want[1] || want[1] == "" && strings.HasPrefix(h.Get("Host"), "inner") {
			t.Errorf("%s: %s on %s, want %v", path, h.Get("Url"), h.Get("Host"), want)
		}
		if h.Get("X-Forwarded-Host") != "a.test" {
			t.Errorf("%s: X-Forwarded-Host %q", path, h.Get("X-Forwarded-Host"))
		}
	}
}

func TestRouteRedirect(t *testing.T) {
	for _, c := range []struct {
		route, ask, want string
		tls              bool
	}{
		{`{"redirect":{}}`, "http://a.test/x?a=%2F&b", "302 http://a.test/x?a=%2F&b", false},
		{`{"redirect":{}}`, "http://a.test:8080/x", "302 http://a.test:8080/x", false},
		{`{"redirect":{}}`, "http://a.test:80/x", "302 http://a.test/x", false},
		{`{"redirect":{}}`, "https://a.test:443/x", "302 https://a.test/x", true},
		{`{"redirect":{"scheme":"https"}}`, "http://a.test:8080/x", "302 https://a.test/x", false},
		{`{"redirect":{"scheme":"http"}}`, "https://a.test:8443/x", "302 http://a.test/x", true},
		{`{"redirect":{"scheme":"HTTPS","port":8443,"status":308}}`, "http://a.test/x", "308 https://a.test:8443/x", false},
		{`{"redirect":{"scheme":"https","port":443}}`, "http://a.test/x", "302 https://a.test/x", false},
		{`{"redirect":{"port":443}}`, "http://a.test/x", "302 http://a.test:443/x", false},
		{`{"redirect":{"port":80}}`, "http://a.test:8080/x", "302 http://a.test/x", false},
		{`{"redirect":{"host":"B.test","status":301}}`, "http://a.test:8080/x", "301 http://b.test:8080/x", false},
		{`{"redirect":{"host":"2001:db8::1"}}`, "http://a.test/x", "302 http://[2001:db8::1]/x", false},
		{`{"redirect":{}}`, "http://[2001:db8::1]:81/x", "302 http://[2001:db8::1]:81/x", false},
		{`{"path":"/x","redirect":{"path":"/new"}}`, "http://a.test/x/y?q=1", "302 http://a.test/new?q=1", false},
		{`{"path":"/x","redirect":{"path":""}}`, "http://a.test/x/y", "302 http://a.test/", false},
		{`{"path":"/x","redirect":{"path":"/new?own=1#part"}}`, "http://a.test/x/y?q=1", "302 http://a.test/new?own=1#part", false},
		{`{"path":"/x","redirect":{"path":"/new?"}}`, "http://a.test/x/y?q=1", "302 http://a.test/new", false},
		{`{"path":"/x","redirect":{"replace_prefix":"/y"}}`, "http://a.test/x", "302 http://a.test/y", false},
		{`{"path":"/x","redirect":{"replace_prefix":"/"}}`, "http://a.test/x/evil.test/%2F", "302 http://a.test/evil.test/%2F", false},
		// Nothing in the path leads to another host.
		{`{"redirect":{}}`, "http://a.test//evil.test/x", "302 http://a.test//evil.test/x", false},
		{`{"redirect":{}}`, `http://a.test/\evil.test`, "302 http://a.test/%5Cevil.test", false},
		{`{"path":"/x","redirect":{"replace_prefix":"/"}}`, "http://a.test/x//evil.test", "302 http://a.test//evil.test", false},
		{`{"redirect":{}}`, "http://a.test/%0d%0aSet-Cookie:x", "302 http://a.test/%0d%0aSet-Cookie:x", false},
	} {
		s := matchSite(t, "["+c.route+"]")
		if s.Routes[0].Path == "" {
			s.Routes[0].Path = "/"
		}
		cr, err := compileRoute(s, s.Routes[0], nil)
		if err != nil {
			t.Fatalf("%s: %v", c.route, err)
		}
		r := httptest.NewRequest("GET", "/", nil)
		u, err := url.Parse(c.ask)
		if err != nil {
			t.Fatal(err)
		}
		r.Host, u.Scheme, u.Host = u.Host, "", ""
		if r.URL = u; c.tls {
			r.TLS = &tls.ConnectionState{}
		}
		for _, method := range []string{"GET", "HEAD"} {
			w := httptest.NewRecorder()
			r.Method = method
			cr.redirect.serve(w, r)
			if got := itoa(w.Code) + " " + w.Header().Get("Location"); got != c.want {
				t.Errorf("%s, asked %s: got %s, want %s", c.route, c.ask, got, c.want)
			}
			if (method == "HEAD") != (w.Body.Len() == 0) {
				t.Errorf("%s: a body of %d bytes", method, w.Body.Len())
			}
		}
	}
	// A host nobody can have is not sent back.
	cr, _ := compileRoute(site{}, siteRoute{Path: "/", Redirect: &routeRedirect{}}, nil)
	r := httptest.NewRequest("GET", "/x", nil)
	for _, host := range []string{"", "a.test@evil.test", "a.test/evil", "a b", "*.test", "a.test\r\nX: y"} {
		r.Host = host
		w := httptest.NewRecorder()
		if cr.redirect.serve(w, r); w.Code != 400 || w.Header().Get("Location") != "" {
			t.Errorf("host %q: %d %q", host, w.Code, w.Header().Get("Location"))
		}
	}
}

func TestRouteChangeErrors(t *testing.T) {
	header := func(field, name, value string) string {
		return `"` + field + `":{"set":[{"name":"` + name + `","value":"` + value + `"}]}`
	}
	for text, want := range map[string]string{
		`"redirect":{"scheme":"ftp"}`:                             "not http or https",
		`"redirect":{"host":"b.test:80"}`:                         "goes into port",
		`"redirect":{"host":"b.test/x"}`:                          "not a name",
		`"redirect":{"host":"*.b.test"}`:                          "not a name",
		`"redirect":{"port":70000}`:                               "does not exist",
		`"redirect":{"status":200}`:                               "no redirect",
		`"redirect":{"path":"//evil","replace_prefix":"/"}`:       "only one of",
		`"redirect":{"path":"https://evil.test"}`:                 "must start with /",
		`"match":"exact","redirect":{"replace_prefix":"/"}`:       "needs a prefix route",
		`"rewrite_path":"x"`:                                      "must start with /",
		`"rewrite_path":"/x?a=1"`:                                 "only a path",
		`"rewrite_path":"/%zz"`:                                   "cannot be read",
		`"rewrite_path":"/a/../b"`:                                "as a folder",
		`"rewrite_path":"/x","replace_prefix":"/"`:                "only one of",
		`"match":"regex","rewrite":"/$1","rewrite_path":"/x"`:     "already the whole",
		`"replace_prefix":"/%2e%2e"`:                              "as a folder",
		`"rewrite_host":"a b"`:                                    "rewrite_host",
		`"rewrite_host":"a.test/x"`:                               "rewrite_host",
		`"rewrite_host":"*.a.test"`:                               "rewrite_host",
		`"rewrite_host":"a.test:x"`:                               "rewrite_host",
		header("request_headers", "Host", "x"):                    "use rewrite_host",
		header("request_headers", "content-length", "1"):          "belongs to the connection",
		header("request_headers", "Transfer_Encoding", "chunked"): "belongs to the connection",
		header("request_headers", "Connection", "close"):          "belongs to the connection",
		header("request_headers", "X-Forwarded-For", "1.1.1.1"):   "only the WAF sets it",
		header("request_headers", "x_real_ip", "1.1.1.1"):         "only the WAF sets it",
		header("request_headers", "X-Client-Cert-Subject", "x"):   "only the WAF sets it",
		header("request_headers", "Accept-Encoding", "br"):        "has to read the answer",
		header("request_headers", "X-A", `a\r\nX-B: b`):           "control character",
		header("request_headers", "X A", "a"):                     "not a valid header name",
		header("request_headers", "", "a"):                        "not a valid header name",
		header("response_headers", "Content-Length", "1"):         "belongs to the connection",
		header("response_headers", "Content-Encoding", "gzip"):    "how the body is packed",
		header("response_headers", "X-Aerish-WAF", "x"):           "belongs to the WAF",
		header("response_headers", "X-A", `a\u0000`):              "control character",
		`"request_headers":{"remove":["X-Forwarded-Proto"]}`:      "only the WAF sets it",
		`"request_headers":{"add":[{"name":"Te","value":"x"}]}`:   "belongs to the connection",
	} {
		rt := buildRouter([]site{matchSite(t, `[{"path":"/",`+text+`}]`)}, "standard", "")
		if len(rt.problems) != 1 || !strings.Contains(rt.problems[0].Error, want) {
			t.Errorf("%s: %+v, want %q", text, rt.problems, want)
		}
	}
	for _, c := range []*headerChanges{nil, {}} {
		if out, err := c.compileRequest(); out != nil || err != nil {
			t.Errorf("%v: %v %v", c, out, err)
		}
	}
}

const changeRoute = `[{"path":"/",
	"request_headers":{"set":[{"name":"x-tenant","value":"one"},{"name":"Authorization","value":"Basic eA=="}],
		"add":[{"name":"X-List","value":"b"},{"name":"X-New","value":"n"},{"name":"Cookie","value":"w=1"}],"remove":["x-secret"]},
	"response_headers":{"set":[{"name":"X-Set","value":"s"},{"name":"X-Frame-Options","value":"ALLOWALL"},{"name":"Content-Security-Policy","value":"none"},{"name":"Strict-Transport-Security","value":"max-age=0"}],
		"add":[{"name":"X-Add","value":"2"},{"name":"Set-Cookie","value":"b=2"}],"remove":["Server","X-Content-Type-Options"]},
	"origins":$1}]`

func TestRouteHeaders(t *testing.T) {
	s := matchSite(t, changeRoute, testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Server", "secret/1.0")
		h.Set("X-Set", "app")
		h.Set("X-Add", "1")
		h.Set("Set-Cookie", "a=1")
		echoHeaders(w, r)
	}))
	s.SecurityHeaders.XFrameOptions = "DENY"
	lab := startOriginLab(t, s)
	_, body, h := lab.do("GET", "a.test", "/", nil, "X-Tenant", "evil", "X_Tenant", "evil", "X-Secret", "1", "x_secret", "2",
		"X-List", "a", "Cookie", "v=1", "Connection", "X-Tenant, Authorization, X-Drop", "X-Drop", "1")
	seen := seenHeaders(t, body)
	for name, want := range map[string]string{"X-Tenant": "one", "Authorization": "Basic eA==", "X-List": "a,b", "X-New": "n", "Cookie": "v=1; w=1",
		"X-Secret": "", "X_secret": "", "X_tenant": "", "X-Drop": ""} {
		if got := strings.Join(seen[name], "|"); got != want {
			t.Errorf("the application got %s: %q, want %q", name, got, want)
		}
	}
	for name, want := range map[string]string{"X-Set": "s", "X-Add": "1|2", "Set-Cookie": "a=1|b=2", "Server": "",
		"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY"} {
		if got := strings.Join(h[http.CanonicalHeaderKey(name)], "|"); got != want {
			t.Errorf("the visitor got %s: %q, want %q", name, got, want)
		}
	}
}

func TestRequestHeadersLeaveTheRequestAlone(t *testing.T) {
	c, err := (&headerChanges{Set: []headerValue{{"X-A", "new"}}, Remove: []string{"X-B"}}).compileRequest()
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X-A", "old")
	r.Header.Set("X-B", "old")
	if out := c.request(r); out.Header.Get("X-A") != "new" || out.Header.Get("X-B") != "" || r.Header.Get("X-A") != "old" || r.Header.Get("X-B") != "old" {
		t.Errorf("out %v, request %v", out.Header, r.Header)
	}
}

// A page of ours gets the headers of the route, but never at the expense of its own.
func TestRouteHeadersOnOurPages(t *testing.T) {
	lab := startOriginLab(t, matchSite(t, changeRoute, closedOrigin(t)))
	status, _, h := lab.do("GET", "a.test", "/", nil, "Accept", "text/html")
	if status != 502 || h.Get("X-Set") != "s" || h.Get("Content-Security-Policy") != pageCSP || h.Get("Set-Cookie") != "" || h.Get("Cache-Control") != "no-store" {
		t.Errorf("%d %v", status, h)
	}
}

// Announcements (103), flushing, trailers and WebSockets go through the changed answer.
func TestRouteHeadersOnSpecialAnswers(t *testing.T) {
	lab := startOriginLab(t, matchSite(t, `[{"path":"/","response_headers":{"set":[{"name":"X-Set","value":"s"}],"add":[{"name":"X-Add","value":"2"}],"remove":["Server"]},"origins":$1}]`,
		testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "secret")
			if r.Header.Get("Upgrade") != "" {
				conn, rw, err := http.NewResponseController(w).Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nServer: secret\r\nX-Set: app\r\nX-Add: 1\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
				_ = rw.Flush()
				line, _ := rw.ReadString('\n')
				_, _ = rw.WriteString("echo " + line)
				_ = rw.Flush()
				return
			}
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Set("X-Add", "1")
			w.Header().Set("Trailer", "X-Sum")
			_, _ = io.WriteString(w, "first")
			_ = http.NewResponseController(w).Flush()
			_, _ = io.WriteString(w, "second")
			w.Header().Set("X-Sum", "11")
		})))
	raw := lab.raw(2*time.Second, "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
	if strings.Contains(raw, "secret") || !strings.Contains(raw, " 103 ") || strings.Count(raw, "X-Set: s") != 1 || strings.Count(raw, "X-Add: 2") != 1 ||
		!strings.Contains(raw, "X-Sum: 11") || !strings.Contains(raw, "second") {
		t.Errorf("stream: %s", raw)
	}

	conn, err := net.Dial("tcp", lab.http)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(patience))
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: X-Foo, Upgrade\r\nUpgrade: echo\r\n\r\n")
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 101 || res.Header.Get("Server") != "" || strings.Join(res.Header["X-Set"], "|") != "s" || strings.Join(res.Header["X-Add"], "|") != "1|2" {
		t.Errorf("WebSocket: %d %v", res.StatusCode, res.Header)
	}
	_, _ = io.WriteString(conn, "hello\n")
	if line, _ := br.ReadString('\n'); line != "echo hello\n" {
		t.Errorf("WebSocket: %q", line)
	}
}

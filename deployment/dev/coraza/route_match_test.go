package main

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// matchSite reads a site the way the controller writes it.
func matchSite(t *testing.T, routes string, origins ...origin) site {
	t.Helper()
	for i, o := range origins {
		b, _ := json.Marshal([]origin{o})
		routes = strings.ReplaceAll(routes, "$"+itoa(i+1), string(b))
	}
	s := site{Domain: "a.test", Mode: "off"}
	if err := json.Unmarshal([]byte(routes), &s.Routes); err != nil {
		t.Fatalf("%v in %s", err, routes)
	}
	return s
}

func matchCondition(t *testing.T, text string) *compiledCondition {
	t.Helper()
	var c routeCondition
	if err := json.Unmarshal([]byte(text), &c); err != nil {
		t.Fatal(err)
	}
	out, err := c.compile()
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return out
}

func TestRouteConditions(t *testing.T) {
	if matchCondition(t, `{}`) != nil {
		t.Error("no condition costs something")
	}
	r := httptest.NewRequest("GET", "/x?a=1&a=2&b=x+y%21&bad=%zz&semi=1;2&%6eame=v&empty&=&&u=%u0041", nil)
	r.Host = "A.test:8080"
	r.Header = http.Header{"X-One": {"v1"}, "X-Two": {"a", "b"}, "Cookie": {"c=1; d=x=y", "e=\"q\"; c=2"}, "X-Empty": {""}}
	for _, c := range []struct {
		want bool
		when string
	}{
		{true, `{"methods":["get","POST"]}`},
		{false, `{"methods":["POST"]}`},
		{true, `{"headers":[{"name":"x-one","value":"v1"}]}`},
		{false, `{"headers":[{"name":"x-one","value":"V1"}]}`},
		{false, `{"headers":[{"name":"x-one","value":"v"}]}`},
		{true, `{"headers":[{"name":"X-TWO","value":"a,b"}]}`},
		{false, `{"headers":[{"name":"x-two","value":"a"}]}`},
		{false, `{"headers":[{"name":"x-two","match":"regex","value":"a"}]}`},
		{true, `{"headers":[{"name":"x-two","match":"regex","value":"a.*"}]}`},
		{false, `{"headers":[{"name":"x-one","match":"regex","value":"x|v"}]}`},
		{true, `{"headers":[{"name":"x-one","match":"regex","value":"x|v1"}]}`},
		{false, `{"headers":[{"name":"x-none","match":"regex","value":".*"}]}`},
		{true, `{"headers":[{"name":"x-empty","value":""}]}`},
		{false, `{"headers":[{"name":"x-none","value":""}]}`},
		{true, `{"headers":[{"name":"host","value":"a.TEST:8080"}]}`},
		{false, `{"headers":[{"name":"host","value":"b.test"}]}`},
		{true, `{"headers":[{"name":"Host","match":"regex","value":"a\\.test(:\\d+)?"}]}`},
		{true, `{"query":[{"name":"a","value":"1"}]}`},
		{false, `{"query":[{"name":"a","value":"2"}]}`},
		{false, `{"query":[{"name":"A","value":"1"}]}`},
		{true, `{"query":[{"name":"b","value":"x y!"}]}`},
		{true, `{"query":[{"name":"bad","value":"%zz"}]}`},
		{true, `{"query":[{"name":"semi","value":"1;2"}]}`},
		{true, `{"query":[{"name":"name","value":"v"}]}`},
		{true, `{"query":[{"name":"empty","value":""}]}`},
		{true, `{"query":[{"name":"u","value":"%u0041"}]}`},
		{false, `{"query":[{"name":"none","value":""}]}`},
		{true, `{"cookies":[{"name":"c","value":"1"},{"name":"d","value":"x=y"},{"name":"e","value":"\"q\""}]}`},
		{false, `{"cookies":[{"name":"c","value":"2"}]}`},
		{false, `{"cookies":[{"name":"C","value":"1"}]}`},
		{true, `{"secure":false}`},
		{false, `{"secure":true}`},
		{false, `{"methods":["GET"],"headers":[{"name":"x-one","value":"v1"}],"query":[{"name":"a","value":"9"}]}`},
	} {
		if got := matchCondition(t, c.when).matches(r); got != c.want {
			t.Errorf("%s: %v", c.when, got)
		}
	}
	// Only the connection says that it is HTTPS: it stands for the port of a listener.
	secure := matchCondition(t, `{"secure":true}`)
	r.Header.Set("X-Forwarded-Proto", "https")
	if secure.matches(r) {
		t.Error("a header of the visitor counts as HTTPS")
	}
	if secure.matches(r.WithContext(contextWithReq(r.Context(), &reqInfo{secure: true}))) {
		t.Error("HTTPS that ended at a proxy counts as the HTTPS port")
	}
	r.TLS = &tls.ConnectionState{}
	if !secure.matches(r) {
		t.Error("TLS does not count")
	}
}

func TestRouteConditionErrors(t *testing.T) {
	for text, want := range map[string]string{
		`{"headers":[{"name":"x","match":"regex","value":"("}]}`:           "headers[0]: the expression",
		`{"headers":[{"name":"x","match":"regex","value":"a)|(?:b"}]}`:     "expression",
		`{"headers":[{"name":"x y","value":"a"}]}`:                         "not a valid name",
		`{"headers":[{"name":"","value":"a"}]}`:                            "name is empty",
		`{"query":[{"name":"","value":"a"}]}`:                              "name is empty",
		`{"query":[{"name":"q","value":"a"},{"name":"q","match":"glob"}]}`: "query[1]: unknown kind",
		`{"cookies":[{"name":"a;b","value":"a"}]}`:                         "not a valid name",
		`{"methods":["GET POST"]}`:                                         "not a method",
		`{"methods":[""]}`:                                                 "not a method",
	} {
		rt := buildRouter([]site{matchSite(t, `[{"path":"/","when":`+text+`}]`)}, "standard", "")
		if len(rt.problems) != 1 || !strings.Contains(rt.problems[0].Error, want) {
			t.Errorf("%s: %+v, want %q", text, rt.problems, want)
		}
	}
}

func FuzzRouteQuery(f *testing.F) {
	f.Add("a=1&b", "a")
	f.Add("%&%=%%&&;=+", "%")
	f.Fuzz(func(t *testing.T, query, name string) {
		firstParameter(query, name)
		firstCookie([]string{query}, name)
	})
}

func TestRoutesByCondition(t *testing.T) {
	name := func(n string) origin { return testOrigin(t, answer(n)) }
	lab := startOriginLab(t, matchSite(t, `[
		{"path":"/","when":{"headers":[{"name":"X-Canary","value":"always"}]},"origins":$1},
		{"path":"/","when":{"secure":true},"origins":$2},
		{"path":"/","when":{"methods":["POST"]},"origins":$3},
		{"path":"/","origins":$4}]`, name("canary"), name("https"), name("post"), name("web")))
	for _, c := range []struct {
		method, want string
		headers      []string
	}{
		{"GET", "web", nil},
		{"GET", "canary", []string{"X-Canary", "always"}},
		{"POST", "canary", []string{"X-Canary", "always"}},
		{"POST", "post", []string{"X-Canary", "never"}},
		{"GET", "web", []string{"X-Forwarded-Proto", "https"}}, // the test client is a trusted proxy
	} {
		if _, body, _ := lab.do(c.method, "a.test", "/x", nil, c.headers...); body != c.want {
			t.Errorf("%s %v: %q, want %q", c.method, c.headers, body, c.want)
		}
	}
}

// The address lists and the proxy must speak about the same route, even when a layer in
// between changes a header that the choice depends on.
func TestRouteIsChosenOnce(t *testing.T) {
	proxy, err := buildRoutedProxy(matchSite(t, `[
		{"path":"/","when":{"headers":[{"name":"Accept-Encoding","value":"br"}]},"allow_ips":["192.0.2.1"],"origins":$1},
		{"path":"/","origins":$1}]`, origin{Addr: "127.0.0.1:1"}))
	if err != nil {
		t.Fatal(err)
	}
	sh := &siteHandler{proxy: proxy}
	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(contextWithReq(r.Context(), &reqInfo{}))
	if sh.routeRefusal(r, []byte{127, 0, 0, 1}) != nil {
		t.Fatal("the open route is closed")
	}
	r.Header.Set("Accept-Encoding", "br")
	if proxy.find(r) != &proxy.routes[1] || proxy.search(r) != &proxy.routes[0] {
		t.Fatal("another route after the check of the address lists")
	}
	// Also "no route at all" is a decision.
	empty := &routedProxy{}
	q := &reqInfo{}
	r = r.WithContext(contextWithReq(r.Context(), q))
	if empty.find(r) != nil || q.routed.by != empty {
		t.Fatal("no route was not remembered")
	}
	if proxy.find(r) == nil {
		t.Fatal("the choice of another proxy was used")
	}
}

func TestPreflightFindsTheRouteOfItsMethod(t *testing.T) {
	proxy, err := buildRoutedProxy(matchSite(t, `[
		{"path":"/","when":{"methods":["GET"]},"origins":$1},
		{"path":"/","when":{"methods":["PUT"],"headers":[{"name":"X-Beta","value":"1"}]},"origins":$1},
		{"path":"/","when":{"methods":["PUT"]},"origins":$1}]`, origin{Addr: "127.0.0.1:1"}))
	if err != nil {
		t.Fatal(err)
	}
	proxy.routes[1].cors, proxy.routes[2].cors = &compiledCORS{}, &compiledCORS{}
	ask := func(method, origin, wanted string) int {
		r := httptest.NewRequest(method, "/", nil)
		r.Header.Set("Origin", origin)
		r.Header.Set("Access-Control-Request-Method", wanted)
		cr := proxy.find(r)
		for i := range proxy.routes {
			if cr == &proxy.routes[i] {
				return i
			}
		}
		return -1
	}
	for _, c := range []struct {
		method, origin, wanted string
		want                   int
	}{
		{"OPTIONS", "https://b.test", "PUT", 2},  // not 1: its header is missing
		{"OPTIONS", "https://b.test", "GET", -1}, // no CORS there
		{"OPTIONS", "https://b.test", "", -1},
		{"OPTIONS", "", "PUT", -1},
		{"POST", "https://b.test", "PUT", -1},
	} {
		if got := ask(c.method, c.origin, c.wanted); got != c.want {
			t.Errorf("%+v: route %d", c, got)
		}
	}
}

// The order of siteHandler and compiledRoute.serve, seen from outside.
func TestRouteOrder(t *testing.T) {
	reached := make(chan string, 20)
	app := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		reached <- r.Method + " " + r.URL.Path
		_, _ = io.WriteString(w, "app")
	})
	const closed = `"auth":{"closed":"test"}`
	const cors = `"cors":{"origins":["https://b.test"],"methods":["PUT"]}`
	lab := startOriginLab(t, matchSite(t, `[
		{"path":"/old","redirect":{"scheme":"https","status":301},`+closed+`,`+cors+`},
		{"path":"/old-office","redirect":{"scheme":"https"},"allow_ips":["192.0.2.1"],`+closed+`},
		{"path":"/api",`+cors+`,`+closed+`,"origins":$1},
		{"path":"/api-office",`+cors+`,`+closed+`,"allow_ips":["192.0.2.1"],"origins":$1},
		{"path":"/closed",`+closed+`,"origins":$1},
		{"path":"/","origins":$1}]`, app))
	preflight := []string{"Origin", "https://b.test", "Access-Control-Request-Method", "PUT"}

	status, _, h := lab.do("GET", "a.test", "/old/x?y=1", nil)
	if status != 301 || h.Get("Location") != "https://a.test/old/x?y=1" {
		t.Errorf("redirect before the sign-in: %d %q", status, h.Get("Location"))
	}
	if status, _, h := lab.do("GET", "a.test", "/old-office", nil); status != 403 || h.Get("Location") != "" {
		t.Errorf("address lists before the redirect: %d", status)
	}
	if status, _, h := lab.do("OPTIONS", "a.test", "/api/x", nil, preflight...); status/100 != 2 || h.Get("Access-Control-Allow-Origin") != "https://b.test" {
		t.Errorf("preflight before the sign-in: %d %v", status, h)
	}
	if status, _, h := lab.do("OPTIONS", "a.test", "/api-office/x", nil, preflight...); status != 403 || h.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("address lists before the preflight: %d %v", status, h)
	}
	for _, path := range []string{"/api/x", "/closed"} {
		if status, body, _ := lab.do("GET", "a.test", path, nil); status < 400 || body == "app" {
			t.Errorf("%s is open: %d", path, status)
		}
	}
	if status := lab.get("a.test", "/"); status != 200 {
		t.Errorf("/: %d", status)
	}
	close(reached)
	for request := range reached {
		if request != "GET /" {
			t.Errorf("the application got %s", request)
		}
	}
}

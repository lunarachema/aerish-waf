package main

import (
	"math"
	"net/http/httptest"
	"strings"
	"testing"
)

func splitOf(t *testing.T, backends ...routeBackend) *splitter {
	t.Helper()
	sp, err := compileSplit(site{Domain: "a.test"}, backends)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func TestSplitShares(t *testing.T) {
	sp := splitOf(t, routeBackend{Weight: 90}, routeBackend{}, routeBackend{Weight: 10})
	// Every place belongs to the backend of its weight ...
	places := map[*compiledBackend]int{}
	for n := range sp.total {
		places[sp.at(n)]++
	}
	if places[&sp.backends[0]] != 90 || places[&sp.backends[1]] != 0 || places[&sp.backends[2]] != 10 {
		t.Fatalf("places: %v", places)
	}
	// ... and the places come up equally often (six standard deviations of leeway).
	const n = 100_000
	r, got := httptest.NewRequest("GET", "/", nil), 0
	for range n {
		if sp.pick(r) == &sp.backends[2] {
			got++
		}
	}
	if leeway := 6 * math.Sqrt(n*0.1*0.9); math.Abs(float64(got)-n*0.1) > leeway {
		t.Errorf("10%% of %d requests were %d", n, got)
	}
}

func TestSplitEdges(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if splitOf(t, routeBackend{}, routeBackend{}).pick(r) != nil || splitOf(t, routeBackend{}).pick(r) != nil {
		t.Error("a weight of 0 gets visitors")
	}
	one := splitOf(t, routeBackend{Weight: 1})
	if one.pick(r) != &one.backends[0] {
		t.Error("the only backend was not chosen")
	}
	if n := testing.AllocsPerRun(100, func() { one.pick(r) }); n != 0 {
		t.Errorf("a route with one backend allocates %v times", n)
	}
	// The same request stays where it is when the answer is asked for a second time.
	two := splitOf(t, routeBackend{Weight: 1}, routeBackend{Weight: 1})
	for range 50 {
		again := r.WithContext(contextWithReq(r.Context(), &reqInfo{}))
		//lint:ignore SA4000 the second question has to get the answer of the first
		if two.pick(again) != two.pick(again) {
			t.Fatal("one request, two applications")
		}
	}
	for want, b := range map[string]routeBackend{
		"backends[1]: the weight -1 is below 0": {Weight: -1},
		"weights are too large":                 {Weight: math.MaxInt},
		"fail_status 404":                       {FailStatus: 404},
		"request_headers: the header Host":      {RequestHeaders: &headerChanges{Remove: []string{"Host"}}},
		"response_headers: the header":          {ResponseHeaders: &headerChanges{Remove: []string{"Content-Length"}}},
		"origin scheme":                         {Origins: []origin{{Scheme: "ftp", Addr: "x"}}},
	} {
		if _, err := compileSplit(site{Domain: "a.test"}, []routeBackend{{Weight: 1}, b}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
}

func TestSplitThroughTheEngine(t *testing.T) {
	lab := startOriginLab(t, matchSite(t, `[
		{"path":"/both","response_headers":{"set":[{"name":"X-Who","value":"route"}]},"request_headers":{"set":[{"name":"X-Who","value":"route"}]},"backends":[
			{"weight":1,"origins":$1,"request_headers":{"set":[{"name":"X-Who","value":"one"}]},"response_headers":{"set":[{"name":"X-Which","value":"one"},{"name":"X-Who","value":"one"}]}},
			{"weight":1,"origins":$1,"request_headers":{"set":[{"name":"X-Who","value":"two"}]},"response_headers":{"set":[{"name":"X-Which","value":"two"}]}}]},
		{"path":"/zero","backends":[{"weight":0,"origins":$1}]},
		{"path":"/missing","backends":[{"weight":1,"fail_status":500},{"weight":0,"origins":$1}]},
		{"path":"/empty","response_headers":{"set":[{"name":"X-Who","value":"route"}]},"backends":[{"weight":1,"origins":[]}]}]`,
		testOrigin(t, echoHeaders)))
	seen := map[string]int{}
	for range 60 {
		status, body, h := lab.do("GET", "a.test", "/both", nil)
		if status != 200 {
			t.Fatalf("status %d", status)
		}
		which := h.Get("X-Which")
		seen[which]++
		if who := seenHeaders(t, body).Get("X-Who"); who != which || h.Get("X-Who") != "route" {
			t.Fatalf("the application was told %q by the backend %q; the answer says %q", who, which, h.Get("X-Who"))
		}
	}
	if seen["one"] == 0 || seen["two"] == 0 || len(seen) != 2 {
		t.Errorf("shares: %v", seen)
	}
	for path, want := range map[string]int{"/zero": 500, "/missing": 500, "/empty": 503} {
		status, _, h := lab.do("GET", "a.test", path, nil)
		if status != want || want == 503 && (h.Get("Retry-After") == "" || h.Get("X-Who") != "route") {
			t.Errorf("%s: %d %v, want %d", path, status, h, want)
		}
	}
}

func TestSitePoolsOfSplitRoutes(t *testing.T) {
	proxy, err := buildRoutedProxy(func() site {
		s := matchSite(t, `[
			{"path":"/r","redirect":{"scheme":"https"}},
			{"path":"/a","backends":[{"weight":1,"origins":$1},{"weight":1},{"weight":0,"origins":$2}]},
			{"path":"/b","origins":$3}]`, origin{Addr: "one:1"}, origin{Addr: "two:1"}, origin{Addr: "three:1"})
		s.Origins = []origin{{Addr: "four:1"}}
		return s
	}())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, p := range sitePools(proxy) {
		got = append(got, p.origins[0].addr)
	}
	if want := "one:1 two:1 three:1 four:1"; strings.Join(got, " ") != want {
		t.Errorf("pools %v, want %s", got, want)
	}
}

func TestRouteWarnings(t *testing.T) {
	s := matchSite(t, `[{"path":"/","allow_ips":["office"],"block_ips":["10.0.0.0/8","x"],"backends":[{"weight":0,"origin_options":{"tls_verify":false}}]}]`)
	var fields []string
	for _, w := range gateWarnings(s) {
		fields = append(fields, w.Field)
	}
	want := "routes[0].allow_ips routes[0].allow_ips routes[0].block_ips routes[0].backends[0].origin_options.tls_verify routes[0].backends"
	if strings.Join(fields, " ") != want {
		t.Errorf("warnings %v", fields)
	}
	if w := gateWarnings(matchSite(t, `[{"path":"/","backends":[{"weight":1}]},{"path":"/r","redirect":{}}]`)); len(w) != 0 {
		t.Errorf("warnings without a reason: %v", w)
	}
}

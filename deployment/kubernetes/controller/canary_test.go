package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	networking "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/types"
)

// canaryLab: the main Ingress a/main sends a.test to one, the canary a/next to two.
func canaryLab(main map[string]string, canary ...string) *lab {
	l := newLab().service("a", "one", "10.0.0.1").service("a", "two", "10.0.0.2")
	l.ingress("a", "main", main, "a.test/=one")
	l.ingress("a", "next", canaryAnnotations(canary...), "a.test/=two")
	return l
}

func canaryAnnotations(pairs ...string) map[string]string {
	out := map[string]string{nginxPrefix + "canary": "true"}
	for i := 0; i < len(pairs); i += 2 {
		out[nginxPrefix+pairs[i]] = pairs[i+1]
	}
	return out
}

// canaryLines describes the routes of a host as "condition -> backends with weights".
func canaryLines(t *testing.T, tr translation, host string) []string {
	t.Helper()
	var out []string
	for _, r := range siteOf(t, tr, host)["routes"].([]engineRoute) {
		text := ""
		if r.When != nil {
			for _, m := range r.When.Headers {
				text += "header " + m.Name + " " + m.Match + " " + m.Value + " "
			}
			for _, m := range r.When.Cookies {
				text += "cookie " + m.Name + " " + m.Value + " "
			}
		}
		text += "->"
		for _, o := range r.Origins {
			text += " " + o.Host
		}
		for _, b := range r.Backends {
			text += fmt.Sprintf(" %d of %s", b.Weight, b.Origins[0].Host)
		}
		out = append(out, text)
	}
	return out
}

const canaryOne, canaryTwo = "10.0.0.1", "10.0.0.2"

func TestCanaryOrder(t *testing.T) {
	for name, c := range map[string]struct {
		annotations []string
		want        []string
	}{
		"weight":     {[]string{"canary-weight", "10"}, []string{"-> 90 of " + canaryOne + " 10 of " + canaryTwo}},
		"of a total": {[]string{"canary-weight", "10", "canary-weight-total", "1000"}, []string{"-> 990 of " + canaryOne + " 10 of " + canaryTwo}},
		"everybody":  {[]string{"canary-weight", "100"}, []string{"-> 0 of " + canaryOne + " 100 of " + canaryTwo}},
		"nobody":     {nil, []string{"-> " + canaryOne}},
		"header":     {[]string{"canary-by-header", "X-Next"}, []string{"header X-Next exact always -> " + canaryTwo, "-> " + canaryOne}},
		"value": {[]string{"canary-by-header", "X-Next", "canary-by-header-value", "yes", "canary-by-header-pattern", "no"},
			[]string{"header X-Next exact yes -> " + canaryTwo, "-> " + canaryOne}},
		"pattern": {[]string{"canary-by-header", "X-Next", "canary-by-header-pattern", "^(de|fr)", "canary-weight", "5"},
			[]string{"header X-Next regex .*(?:^(de|fr)).* -> " + canaryTwo, "-> 95 of " + canaryOne + " 5 of " + canaryTwo}},
		"cookie": {[]string{"canary-by-cookie", "next"}, []string{"cookie next always -> " + canaryTwo, "-> " + canaryOne}},
		"all": {[]string{"canary-by-header", "X-Next", "canary-by-cookie", "next", "canary-weight", "10"}, []string{
			"header X-Next exact always -> " + canaryTwo, "header X-Next exact never -> " + canaryOne,
			"cookie next always -> " + canaryTwo, "cookie next never -> " + canaryOne, "-> 90 of " + canaryOne + " 10 of " + canaryTwo}},
		"never beats the cookie": {[]string{"canary-by-header", "X-Next", "canary-by-cookie", "next"}, []string{
			"header X-Next exact always -> " + canaryTwo, "header X-Next exact never -> " + canaryOne, "cookie next always -> " + canaryTwo, "-> " + canaryOne}},
	} {
		tr := canaryLab(nil, c.annotations...).run()
		expect(t, name, canaryLines(t, tr, "a.test"), c.want)
		expect(t, name+" notes", reasons(tr), []string{})
	}
}

func TestCanaryMistakesStayWithTheMainOne(t *testing.T) {
	for name, annotations := range map[string][]string{
		"weight": {"canary-weight", "ten"}, "too much": {"canary-weight", "101"}, "below 0": {"canary-weight", "-1"},
		"header name": {"canary-by-header", "X Next"}, "cookie name": {"canary-by-cookie", "a;b"}, "value alone": {"canary-by-header-value", "x"},
		"pattern": {"canary-by-header", "X-Next", "canary-by-header-pattern", "(?!x)"}, "on or off": {"canary", "yes", "canary-weight", "100"},
	} {
		tr := canaryLab(nil, annotations...).run()
		expect(t, name, canaryLines(t, tr, "a.test"), []string{"-> " + canaryOne})
		expect(t, name+" notes", reasons(tr), []string{"a/next InvalidAnnotation"})
	}
}

func TestCanaryHasTheProtectionOfTheMainOne(t *testing.T) {
	l := canaryLab(map[string]string{
		nginxPrefix + "auth-type": "basic", nginxPrefix + "auth-secret": "staff", nginxPrefix + "whitelist-source-range": "10.0.0.0/8",
		nginxPrefix + "enable-cors": "true", nginxPrefix + "cors-allow-origin": "https://b.test", nginxPrefix + "rewrite-target": "/x", nginxPrefix + "proxy-read-timeout": "7",
	}, "canary-by-header", "X-Next", "canary-weight", "10", "backend-protocol", "HTTPS", "proxy-read-timeout", "9", "auth-type", "basic", "auth-secret", "missing")
	l.accessSecret("a", "staff", map[string]string{"auth": "ana:" + accessSHA})
	tr := l.run()
	routes := siteOf(t, tr, "a.test")["routes"].([]engineRoute)
	expect(t, "routes", len(routes), 3)
	for i, r := range routes {
		expect(t, fmt.Sprint("route ", i), []any{r.Auth.Basic.Users[0].Name, r.AllowIPs, r.CORS.Origins, r.Rewrite, r.Match, r.Path},
			[]any{"ana", []string{"10.0.0.0/8"}, []string{"https://b.test"}, "/x", "regex", "(?:/|$)"})
	}
	to := routes[0]
	expect(t, "the canary", []any{to.Origins[0].Scheme, to.OriginOptions.ServerName, *to.OriginOptions.ResponseTimeout}, []any{"https", "two.a.svc", 7})
	expect(t, "the main one", routes[1].Origins[0].Scheme, "http")
	expect(t, "notes", reasons(tr), []string{})
}

// Its pods would be open to everybody without what the canary asks for.
func TestCanaryDoesNotLoseItsProtection(t *testing.T) {
	for name, annotations := range map[string][]string{
		"sign-in": {"auth-url", "http://auth.test/"}, "addresses": {"whitelist-source-range", "10.0.0.0/8"}, "certificate": {"auth-tls-secret", "x"},
		"typing mistake": {"auth-type", "basci"}, "blocked": {"denylist-source-range", "192.0.2.0/24"},
	} {
		tr := canaryLab(nil, append(annotations, "canary-weight", "50")...).run()
		expect(t, name, canaryLines(t, tr, "a.test"), []string{"-> " + canaryOne})
		if len(tr.notes) != 1 || !strings.Contains(tr.notes[0].message, "gets no visitors") {
			t.Errorf("%s: %v", name, tr.notes)
		}
	}
	l := canaryLab(nil, "canary-weight", "50")
	l.policy("a", "p", `{}`, "next").Spec.Auth = &PolicyAuth{External: &PolicyExternal{URL: "http://auth.test/"}}
	tr := l.run()
	expect(t, "policy", canaryLines(t, tr, "a.test"), []string{"-> " + canaryOne})
	if tr.policies[types.NamespacedName{Namespace: "a", Name: "p"}] == "" {
		t.Error("a policy for nothing but a canary seems to be in use")
	}
	// A closed main Ingress is not opened by its canary.
	tr = canaryLab(map[string]string{nginxPrefix + "auth-tls-secret": "x"}, "canary-weight", "100").run()
	expect(t, "closed main one", canaryLines(t, tr, "a.test"), []string{"->"})
	expect(t, "notes", reasons(tr), []string{"a/main NotServed", "a/next CanaryNotUsed"})
}

func TestCanaryNeedsItsMainOne(t *testing.T) {
	l := newLab().service("a", "one", "10.0.0.1").service("a", "two", "10.0.0.2").service("b", "two", "10.0.0.3")
	l.ingress("a", "main", nil, "a.test/=one", "=a.test/exact=one", "a.test/api/=one")
	weight := canaryAnnotations("canary-weight", "100")
	l.ingress("b", "namespace", weight, "a.test/=two")
	l.ingress("a", "host", weight, "b.test/=two")
	l.ingress("a", "path", weight, "a.test/other=two")
	l.ingress("a", "kind", weight, "a.test/exact=two")
	l.ingress("a", "good", weight, "a.test/api=two")
	tr := l.run()
	expect(t, "notes", reasons(tr), []string{"b/namespace CanaryWithoutMain", "a/host CanaryWithoutMain", "a/path CanaryWithoutMain", "a/kind CanaryWithoutMain"})
	expect(t, "routes", canaryLines(t, tr, "a.test"), []string{"-> " + canaryOne, "-> 0 of " + canaryOne + " 100 of " + canaryTwo, "-> " + canaryOne})
	expect(t, "sites", len(tr.sites), 1)
}

func TestOneCanaryForAPath(t *testing.T) {
	l := canaryLab(map[string]string{nginxPrefix + "server-alias": "www.a.test"}, "canary-weight", "10")
	l.service("a", "three", "10.0.0.3").ingress("a", "third", canaryAnnotations("canary-weight", "50"), "a.test/=three")
	tr := l.run()
	want := []string{"-> 90 of " + canaryOne + " 10 of " + canaryTwo}
	expect(t, "the older one", canaryLines(t, tr, "a.test"), want)
	expect(t, "the alias", canaryLines(t, tr, "www.a.test"), want)
	expect(t, "notes", reasons(tr), []string{"a/third PathTaken"})
}

// As in ingress-nginx: without a pod that is ready there is no canary.
func TestCanaryWithoutPods(t *testing.T) {
	l := canaryLab(nil, "canary-weight", "100", "canary-by-header", "X-Next")
	l.service("a", "gone")
	l.ingresses[1].Spec.Rules[0].HTTP.Paths[0].Backend = backend("gone")
	tr := l.run()
	expect(t, "routes", canaryLines(t, tr, "a.test"), []string{"-> " + canaryOne})
	expect(t, "notes", reasons(tr), []string{"a/next CanaryNotReady"})
	if !tr.uses["service/a/gone"] {
		t.Error("nobody would notice that the canary is ready")
	}
}

func TestCanaryWithGRPC(t *testing.T) {
	grpc := map[string]string{nginxPrefix + "backend-protocol": "GRPC"}
	routes := func(l *lab) []engineRoute { return siteOf(t, l.run(), "a.test")["routes"].([]engineRoute) }
	r := routes(canaryLab(grpc, "canary-weight", "10"))
	expect(t, "as the main one", []any{r[0].GRPC, r[0].Backends[1].Origins[0].Scheme}, []any{true, "h2c"})
	l := canaryLab(grpc, "canary-weight", "10", "backend-protocol", "HTTP", "canary-by-header", "X-Next")
	r = routes(l)
	expect(t, "one of them", []any{len(r), r[0].GRPC, r[0].Origins[0].Scheme, r[1].GRPC, len(r[2].Backends)}, []any{3, false, "http", true, 0})
	expect(t, "notes", reasons(l.run()), []string{"a/next CanaryNotUsed"})
}

func TestCanaryKeepsTheConditionOfTheMainRoute(t *testing.T) {
	yes := true
	main := &engineCondition{Secure: &yes, Headers: []engineMatch{{Name: "A", Value: "1"}}}
	got := bothConditions(main, engineCondition{Headers: []engineMatch{{Name: "B", Value: "2"}}, Cookies: []engineMatch{{Name: "C", Value: "3"}}})
	expect(t, "both", got, &engineCondition{Secure: &yes, Headers: []engineMatch{{Name: "A", Value: "1"}, {Name: "B", Value: "2"}}, Cookies: []engineMatch{{Name: "C", Value: "3"}}})
	expect(t, "the main one", len(main.Headers), 1)
}

func TestCanaryWithoutRules(t *testing.T) {
	l := newLab().service("a", "two", "10.0.0.2")
	b := backend("two")
	l.ingress("a", "next", canaryAnnotations("canary-weight", "5")).Spec = networking.IngressSpec{DefaultBackend: &b}
	tr := l.run()
	expect(t, "sites", len(tr.sites), 0)
	expect(t, "notes", reasons(tr), []string{"a/next CanaryNotUsed"})
	first, _ := json.Marshal(tr.sites)
	expect(t, "json", string(first), "null")
}

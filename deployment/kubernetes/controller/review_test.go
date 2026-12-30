package main

// Mistakes that a review found: most of these once left an application open, or let one
// object stop the changes of everybody.

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
)

func reviewRoute(name, more, rules string) string {
	return `
kind: HTTPRoute
metadata: {name: ` + name + more + `}
spec: {parentRefs: [{name: gw}], hostnames: [a.test], rules: [` + rules + `]}
---`
}

// The engine refuses the whole host when one route has a setting it does not take. So such a
// setting must close only its own rule.
func TestWhatTheEngineRefusesStaysInItsRule(t *testing.T) {
	filter := func(kind, field, value string) string {
		return `{matches: [{path: {value: /bad}}], filters: [{type: ` + kind + `, ` + field + `: ` + value + `}], backendRefs: [{name: api, port: 80}]}`
	}
	request := func(value string) string { return filter("RequestHeaderModifier", "requestHeaderModifier", value) }
	response := func(value string) string { return filter("ResponseHeaderModifier", "responseHeaderModifier", value) }
	rewrite := func(value string) string { return filter("URLRewrite", "urlRewrite", value) }
	for _, rule := range []string{
		request(`{set: [{name: X-Forwarded-Proto, value: https}]}`),
		request(`{add: [{name: x_real_ip, value: 10.0.0.1}]}`),
		request(`{remove: [X-Request-Id]}`),
		request(`{remove: [Connection]}`),
		request(`{set: [{name: Accept-Encoding, value: gzip}]}`),
		request(`{set: [{name: X-A, value: "a\nb"}]}`),
		request(`{set: [{name: Host, value: "a b"}]}`),
		response(`{remove: [Content-Encoding]}`),
		response(`{set: [{name: X-Aerish-WAF, value: "off"}]}`),
		rewrite(`{hostname: a..b}`),
		rewrite(`{path: {type: ReplaceFullPath, replaceFullPath: "/x?y=1"}}`),
		rewrite(`{path: {type: ReplaceFullPath, replaceFullPath: /a/../b}}`),
		rewrite(`{path: {type: ReplaceFullPath, replaceFullPath: /a%zz}}`),
		rewrite(`{path: {type: ReplacePrefixMatch, replacePrefixMatch: "/x#y"}}`),
		`{matches: [{path: {value: /bad}}], filters: [{type: RequestRedirect, requestRedirect: {path: {type: ReplaceFullPath, replaceFullPath: /a/../b}}}]}`,
		`{matches: [{path: {value: /bad}}], backendRefs: [{name: api, port: 80, filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: Forwarded, value: for=x}]}}]}]}`,
	} {
		tr := newGWLab(t, gwHTTP+reviewRoute("r", "", rule+", {backendRefs: [{name: web, port: 80}]}")).run()
		expect(t, rule, gwAnswer(tr, gwAsk{url: "http://a.test/bad"}), "500")
		expect(t, "the other rule", gwAnswer(tr, gwAsk{url: "http://a.test/"}), "http://10.0.0.1")
		expect(t, "bad rules", gwVerdict(t, tr, kindHTTP, "a/r").bad, 1)
		text, _ := json.Marshal(siteOf(t, tr, "a.test")["routes"])
		for _, word := range []string{"request_headers", "response_headers", "rewrite", "redirect", "replace_prefix"} {
			if strings.Contains(string(text), `"`+word) {
				t.Errorf("%s: the engine still gets %s: %s", rule, word, text)
			}
		}
	}
	for _, rule := range []string{
		request(`{set: [{name: X-Tenant, value: "a\tb"}, {name: Accept-Encoding, value: identity}, {name: Host, value: "b.test:8080"}], remove: [X-Aerish-Poll]}`),
		response(`{set: [{name: Cache-Control, value: no-store}]}`),
		rewrite(`{hostname: b.test, path: {type: ReplaceFullPath, replaceFullPath: /a%20b}}`),
	} {
		expect(t, rule, gwAnswer(newGWLab(t, gwHTTP+reviewRoute("r", "", rule)).run(), gwAsk{url: "http://a.test/bad"}), "http://10.0.0.2")
	}
	for _, value := range []string{"/x?y", "/a/../b", "/a%zz", "/x#y"} {
		l := newLab().service("a", "web", "10.0.0.1")
		l.ingress("a", "i", map[string]string{ownPrefix + "replace-prefix": value}, "a.test/p=web")
		tr := l.run()
		expect(t, value, siteOf(t, tr, "a.test")["routes"].([]engineRoute)[0].ReplacePrefix == nil, true)
		expect(t, value, reasons(tr), []string{"a/i InvalidAnnotation"})
	}
}

// nginx makes a query of it, this engine does not: the owner has to hear about it.
func TestRewriteTargetWithAQuery(t *testing.T) {
	l := newLab().service("a", "web", "10.0.0.1")
	l.ingress("a", "i", map[string]string{nginxPrefix + "rewrite-target": "/x?y=$1"}, "a.test/p/(.*)=web")
	expect(t, "notes", reasons(l.run()), []string{"a/i InvalidAnnotation"})
}

// A path expression that does not work must not hand its requests to a wider route: that one
// may have no sign-in.
func TestABrokenExpressionStaysClosed(t *testing.T) {
	secret := map[string]string{ownPrefix + "allow-ips": "10.0.0.0/8", ownPrefix + "use-regex": "true"}
	l := newLab().service("a", "web", "10.0.0.1")
	l.ingress("a", "public", nil, "a.test/=web", "a.test/admin/public=web")
	l.ingress("a", "admin", secret, "a.test/admin/(?!public)=web", `a.test/v1\.0/(?=x)=web`, "a.test/b*(?!c)=web", "a.test/(?!public)=web", "a.test/x|/y(?=z)=web")
	l.gateways.httpPort, l.gateways.httpsPort = 80, 443
	tr := l.run()
	ask := func(path string) string {
		for _, r := range siteOf(t, tr, "a.test")["routes"].([]engineRoute) {
			if reviewMatches(r, path) {
				return fmt.Sprint(len(r.Origins))
			}
		}
		return "404"
	}
	for path, want := range map[string]string{"/admin/x": "0", "/ADMIN/x": "0", "/admin/public": "1", "/v1.0/x": "0", "/v1x0/": "1", "/": "1", "/other": "1"} {
		expect(t, path, ask(path), want)
	}
	gw := newGWLab(t, gwHTTP+
		reviewRoute("admin", ", annotations: {waf.aerish.com/allow-ips: 10.0.0.0/8}", `{matches: [{path: {type: RegularExpression, value: "/admin/(?!public).*"}}], backendRefs: [{name: web, port: 80}]}`)+
		reviewRoute("public", "", `{backendRefs: [{name: web, port: 80}]}`)).run()
	expect(t, "HTTPRoute", gwAnswer(gw, gwAsk{url: "http://a.test/admin/x"}), "500")
	expect(t, "HTTPRoute", gwAnswer(gw, gwAsk{url: "http://a.test/"}), "http://10.0.0.1")
}

// The same for an expression of a header or a parameter: the engine must not see it, and
// everybody who sends the header at all is meant.
func TestABrokenConditionStaysInItsRule(t *testing.T) {
	for _, match := range []string{
		`{headers: [{type: RegularExpression, name: X-A, value: "(?!b).*"}]}`,
		`{queryParams: [{type: RegularExpression, name: a, value: "(?!b).*"}]}`,
		`{headers: [{type: Soon, name: X-A, value: b}]}`,
	} {
		tr := newGWLab(t, gwHTTP+reviewRoute("r", "", `{matches: [`+match+`], backendRefs: [{name: api, port: 80}]}, {backendRefs: [{name: web, port: 80}]}`)).run()
		expect(t, match, gwAnswer(tr, gwAsk{url: "http://a.test/?a=c", header: map[string]string{"x-a": "c"}}), "500")
		expect(t, match, gwAnswer(tr, gwAsk{url: "http://a.test/"}), "http://10.0.0.1")
		if text, _ := json.Marshal(tr.sites); strings.Contains(string(text), "(?!") {
			t.Errorf("%s: the engine gets the expression: %s", match, text)
		}
	}
	tr := newGWLab(t, gwHTTP+reviewRoute("r", "", `{matches: [{headers: [{name: "x y", value: b}]}], backendRefs: [{name: api, port: 80}]}, {backendRefs: [{name: web, port: 80}]}`)).run()
	expect(t, "a name nobody can send", gwAnswer(tr, gwAsk{url: "http://a.test/"}), "http://10.0.0.1")
	if text, _ := json.Marshal(tr.sites); strings.Contains(string(text), "x y") {
		t.Errorf("the engine gets the name: %s", text)
	}
}

// A host without one usable path answers 404. The engine would refuse a site without routes
// and keep serving what was there before.
func TestAHostWithoutPathsIsClosed(t *testing.T) {
	l := newLab().service("a", "web", "10.0.0.1")
	l.ingress("a", "i", map[string]string{ownPrefix + "use-regex": "true"}, "a.test/(?!x)=web")
	l.ingress("a", "empty", nil, "b.test/=web").Spec.Rules[0].HTTP = nil
	tr := l.run()
	for _, host := range []string{"a.test", "b.test"} {
		routes := siteOf(t, translation{sites: sitesForEngine(tr.sites)}, host)["routes"].([]engineRoute)
		expect(t, host, len(routes) == 1 && routes[0].Path == noPath && len(routes[0].Origins) == 0, true)
	}
}

func TestLiteralStart(t *testing.T) {
	for expression, want := range map[string]string{
		"/admin/(?!public)": "/admin/", "^/admin/(?!a|b)": "/admin/", `/v1\.0/(`: "/v1.0/", `/a\d(`: "/a", "/ab*(": "/a", "/ab?(": "/a", "/ab{2}(": "/a",
		"/ab+(": "/ab", "/a.c(": "/a", "/a|/b(": "", "/a(b)|/c(?=x)": "", "(?=/a)": "", "": "", "/a[(|]b(": "/a", `/a\|b(`: "/a|b",
	} {
		expect(t, expression, literalStart(expression), want)
	}
}

func reviewMatches(r engineRoute, path string) bool {
	return gwAnswer(translation{sites: []map[string]any{{"domain": "a.test", "routes": []engineRoute{{Match: r.Match, Path: r.Path, Backends: []engineBackend{{FailStatus: 500}}}}}}}, gwAsk{url: "http://a.test" + path}) == "500"
}

// "allow-ip" for "allow-ips": who asks for a list of addresses must not get an open path.
func TestMisspeltListsStayClosed(t *testing.T) {
	for _, name := range []string{
		ownPrefix + "allow-ip", ownPrefix + "allow-list", ownPrefix + "block-ip", ownPrefix + "whitelist-source-range", ownPrefix + "allowlist-source-range", ownPrefix + "denylist-source-range",
		nginxPrefix + "whitelist-source-ranges", nginxPrefix + "allowlist-source-ip", nginxPrefix + "denylist-source", nginxPrefix + "allow-ips",
	} {
		l := newLab().service("a", "web", "10.0.0.1")
		l.ingress("a", "i", map[string]string{name: "10.0.0.0/8"}, "a.test/=web")
		tr := l.run()
		r := siteOf(t, tr, "a.test")["routes"].([]engineRoute)[0]
		expect(t, name, []any{len(r.Origins), reasons(tr)}, []any{0, []string{"a/i NotServed"}})
	}
}

// A redirect to port 80 on a gateway whose listener has another port: without the port the
// engine would keep the one the visitor came to, and send him in a circle.
func TestRedirectToTheUsualPort(t *testing.T) {
	l := newGWLab(t, strings.Replace(gwHTTP, "port: 80", "port: 8080", 1)+reviewRoute("r", "", `{filters: [{type: RequestRedirect, requestRedirect: {port: 80}}]}`))
	l.gateways.httpPort = 8080
	expect(t, "port", gwAnswer(l.run(), gwAsk{url: "http://a.test/"}), "302 ://:80")
}

// The cache hands out objects in any order. A list of sites that changes with it would make
// the engine load again and again.
func TestOrderOfTheObjectsDoesNotMatter(t *testing.T) {
	l := newGWLab(t, gwHTTP+`
kind: Gateway
metadata: {name: second, namespace: b}
spec: {gatewayClassName: aerish, listeners: [{name: http, port: 80, protocol: HTTP, hostname: "*.test", allowedRoutes: {namespaces: {from: All}}}]}
---
kind: WafPolicy
metadata: {name: one}
spec: {targetRefs: [{kind: Gateway, name: gw}], settings: {mode: block}, cors: {allowOrigins: ["https://b.test"]}}
---
kind: WafPolicy
metadata: {name: two}
spec: {targetRefs: [{kind: Gateway, name: gw}, {kind: HTTPRoute, name: r1}], settings: {mode: monitor}, auth: {external: {url: "http://auth.a.svc/"}}}
---
kind: Ingress
metadata: {name: i1}
spec: {rules: [{host: a.test, http: {paths: [{path: /i, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}]}}]}
---`+reviewRoute("r1", "", `{matches: [{path: {value: /x}}, {path: {value: /y}, method: GET}], backendRefs: [{name: web, port: 80}, {name: gone, port: 80}]}`)+
		reviewRoute("r2", "", `{matches: [{path: {value: /x}}, {path: {value: /y}, headers: [{name: A, value: b}]}], backendRefs: [{name: api, port: 80}]}`)+`
kind: HTTPRoute
metadata: {name: r3, namespace: b}
spec: {parentRefs: [{name: second}, {name: gw, namespace: a}], rules: [{backendRefs: [{name: web, port: 80}]}]}
---
kind: GRPCRoute
metadata: {name: g1}
spec: {parentRefs: [{name: gw}], hostnames: [a.test, g.test], rules: [{backendRefs: [{name: api, port: 80}]}]}
`)
	l.ingress("b", "i2", nil, "a.test/i=web", "z.test/=web")
	first := ""
	for range 40 {
		shuffle := func(n int, swap func(i, j int)) { rand.Shuffle(n, swap) }
		o := &l.gateways
		shuffle(len(l.ingresses), func(i, j int) { l.ingresses[i], l.ingresses[j] = l.ingresses[j], l.ingresses[i] })
		shuffle(len(l.snapshot.policies), func(i, j int) { p := l.snapshot.policies; p[i], p[j] = p[j], p[i] })
		shuffle(len(o.gateways), func(i, j int) { o.gateways[i], o.gateways[j] = o.gateways[j], o.gateways[i] })
		shuffle(len(o.http), func(i, j int) { o.http[i], o.http[j] = o.http[j], o.http[i] })
		tr := l.run()
		sites, _ := json.Marshal(tr.sites)
		var status []any
		for _, rt := range tr.gateways.routes {
			for i := range rt.parentStatus(nil, gwName) {
				c := rt.parentStatus(nil, gwName)[i]
				for k := range c.Conditions {
					c.Conditions[k].LastTransitionTime.Reset()
				}
				status = append(status, nameOf(rt.object), c)
			}
		}
		text, _ := json.Marshal(status)
		if now := string(sites) + fmt.Sprint(reasons(tr)) + string(text); first == "" {
			first = now
		} else if now != first {
			t.Fatalf("another order gives another result:\n%s\n%s", first, now)
		}
	}
}

// A kind whose definition was removed: a read that is still on its way must fail. The cache
// would otherwise start to watch the kind again and wait for it for ever, and with it every
// pass, those for the Ingresses too.
func TestReadingARemovedKindDoesNotHang(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) }))
	defer api.Close()
	o := cacheOptions(config{})
	o.Scheme = newScheme()
	mapper := apimeta.NewDefaultRESTMapper(nil)
	mapper.Add(core.SchemeGroupVersion.WithKind("Secret"), apimeta.RESTScopeNamespace)
	//lint:ignore SA1019 the new GroupVersion has another type, which a mapper does not take
	mapper.Add(gwapi.SchemeGroupVersion.WithKind(kindHTTP), apimeta.RESTScopeNamespace)
	o.Mapper = mapper
	c, err := cache.New(&rest.Config{Host: api.URL}, o)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = c.Start(ctx) }()
	c.WaitForCacheSync(ctx)
	limited, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	err = c.List(limited, &gwapi.HTTPRouteList{})
	if err == nil || limited.Err() != nil {
		t.Errorf("the read waited: %v", err)
	}
}

func TestExamplesOfSignInAndCanary(t *testing.T) {
	for file, want := range map[string][]string{"auth": {"shop/admin SignInClosed", "shop/admin CertificateNotUsable"}, "canary": {}} {
		text, err := os.ReadFile("../examples/" + file + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		l := newGWLab(t, string(text))
		for _, ing := range l.ingresses {
			for _, r := range ing.Spec.Rules {
				for _, p := range r.HTTP.Paths {
					l.service(ing.Namespace, p.Backend.Service.Name, "10.0.0.1")
				}
			}
		}
		expect(t, file, reasons(l.run()), want) // there are no Secrets here
	}
}

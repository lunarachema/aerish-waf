package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
)

const gwName = "waf.aerish.com/gateway-controller"

// gwLab is a cluster with the Gateway API. Objects come from YAML, each a second younger
// than the one before; a name without a namespace is in "a".
type gwLab struct {
	*lab
	t       *testing.T
	objects []client.Object
}

func newGWLab(t *testing.T, manifest string) *gwLab {
	l := &gwLab{lab: newLab(), t: t}
	l.gateways = gatewayObjects{
		controller: gwName, httpPort: 80, httpsPort: 443, hasGRPC: true,
		namespaces: map[string]labels.Set{"a": {"team": "a"}, "b": {"team": "b"}, "infra": {}},
		bundles:    map[types.NamespacedName]*core.ConfigMap{},
	}
	for _, name := range []string{"web", "api", "v2"} {
		l.service("a", name, map[string]string{"web": "10.0.0.1", "api": "10.0.0.2", "v2": "10.0.0.3"}[name])
	}
	l.service("a", "empty").service("b", "web", "10.0.1.1")
	l.apply(`
kind: GatewayClass
metadata: {name: aerish}
spec: {controllerName: ` + gwName + `}`)
	l.apply(manifest)
	return l
}

func (l *gwLab) apply(manifest string) {
	l.t.Helper()
	d := yaml.NewYAMLOrJSONDecoder(strings.NewReader(manifest), 4096)
	for {
		var raw json.RawMessage
		if err := d.Decode(&raw); errors.Is(err, io.EOF) {
			return
		} else if err != nil {
			l.t.Fatal(err)
		}
		if len(bytes.TrimSpace(raw)) == 0 || string(raw) == "null" {
			continue
		}
		var kind struct{ Kind string }
		_ = json.Unmarshal(raw, &kind)
		into := func(o client.Object) {
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(o); err != nil {
				l.t.Fatalf("%s: %v", raw, err)
			}
			if o.GetNamespace() == "" && kind.Kind != kindClass {
				o.SetNamespace("a")
			}
			o.SetCreationTimestamp(meta.NewTime(testStart.Add(time.Duration(len(l.objects)) * time.Second)))
			o.SetUID(types.UID(kind.Kind + nameOf(o)))
			o.SetGeneration(1)
			l.objects = append(l.objects, o)
		}
		o := &l.gateways
		switch kind.Kind {
		case kindClass:
			c := &gwapi.GatewayClass{}
			into(c)
			o.classes = append(o.classes, c)
		case kindGW:
			g := &gwapi.Gateway{}
			into(g)
			g.Spec.GatewayClassName = "aerish"
			o.gateways = append(o.gateways, g)
		case kindHTTP:
			r := &gwapi.HTTPRoute{}
			into(r)
			o.http = append(o.http, r)
		case kindGRPC:
			r := &gwapi.GRPCRoute{}
			into(r)
			o.grpc = append(o.grpc, r)
		case kindGrant:
			g := &gwapi.ReferenceGrant{}
			into(g)
			o.grants = append(o.grants, g)
		case kindTLS:
			p := &gwapi.BackendTLSPolicy{}
			into(p)
			o.policies = append(o.policies, p)
		case "WafPolicy":
			p := &WafPolicy{}
			into(p)
			l.snapshot.policies = append(l.snapshot.policies, p)
		case "Ingress":
			i := &networking.Ingress{}
			into(i)
			l.ingresses = append(l.ingresses, i)
		default:
			l.t.Fatalf("unknown kind %q", kind.Kind)
		}
	}
}

func gwPair(t *testing.T, names ...string) (chain, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: testStart.Add(-time.Hour), NotAfter: testStart.Add(24 * 365 * 20 * time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := x509.MarshalECPrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: secret})
}

func (l *gwLab) certificate(ns, name string, hosts ...string) []byte {
	l.t.Helper()
	chain, key := gwPair(l.t, hosts...)
	l.secrets[types.NamespacedName{Namespace: ns, Name: name}] = &core.Secret{ObjectMeta: meta.ObjectMeta{Namespace: ns, Name: name}, Type: core.SecretTypeTLS, Data: map[string][]byte{core.TLSCertKey: chain, core.TLSPrivateKeyKey: key}}
	return chain
}

// gwAsk is a request; "https://a.test/x" with method and headers as "GET", "k: v".
type gwAsk struct {
	url    string
	method string
	header map[string]string
}

// gwAnswer finds the route as the engine does, and describes what it leads to.
func gwAnswer(tr translation, a gwAsk) string {
	scheme, rest, _ := strings.Cut(a.url, "://")
	host, path, _ := strings.Cut(rest, "/")
	path, query, _ := strings.Cut("/"+path, "?")
	sites := map[string]map[string]any{}
	for _, s := range tr.sites {
		sites[s["domain"].(string)] = s
	}
	var site map[string]any
	for i, name := range hostChain(host) {
		s := sites[name]
		if s == nil || i > 1 && name != anyHost && s["wildcard_deep"] != true {
			continue
		}
		site = s
		break
	}
	if site == nil {
		return "no site"
	}
	if site["redirect"] == true && scheme == "http" {
		return "site redirect"
	}
	fits := func(m engineMatch, value string, there bool) bool {
		if m.Match == "regex" {
			return there && regexp.MustCompile("^(?:"+m.Value+")$").MatchString(value)
		}
		return there && value == m.Value
	}
	for _, r := range site["routes"].([]engineRoute) {
		switch r.Match {
		case "exact":
			if path != r.Path {
				continue
			}
		case "prefix":
			if path != r.Path && !strings.HasPrefix(path, strings.TrimSuffix(r.Path, "/")+"/") {
				continue
			}
		default:
			if !regexp.MustCompile("^(?:" + r.Path + ")").MatchString(path) {
				continue
			}
		}
		if w := r.When; w != nil {
			if w.Secure != nil && *w.Secure != (scheme == "https") || len(w.Methods) > 0 && !slices.Contains(w.Methods, a.method) {
				continue
			}
			ok := true
			for _, h := range w.Headers {
				v, there := a.header[strings.ToLower(h.Name)]
				ok = ok && fits(h, v, there)
			}
			for _, q := range w.Query {
				name, v, there := strings.Cut(query, "=")
				ok = ok && fits(q, v, there && name == q.Name)
			}
			if !ok {
				continue
			}
		}
		return gwDescribe(r)
	}
	return "404"
}

func gwDescribe(r engineRoute) string {
	if d := r.Redirect; d != nil {
		out := fmt.Sprintf("%d %s://%s:%d", d.Status, d.Scheme, d.Host, d.Port)
		if d.Path != nil {
			out += " path " + *d.Path
		}
		if d.ReplacePrefix != nil {
			out += " prefix " + *d.ReplacePrefix
		}
		return out
	}
	var out []string
	for _, b := range r.Backends {
		s := ""
		switch {
		case len(b.Origins) > 0:
			for _, o := range b.Origins {
				s += o.Scheme + "://" + o.Host
			}
		case b.FailStatus > 0:
			s = fmt.Sprint(b.FailStatus)
		default:
			s = "503"
		}
		if len(r.Backends) > 1 {
			s = fmt.Sprintf("%d*%s", b.Weight, s)
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

const gwHTTP = `
kind: Gateway
metadata: {name: gw}
spec: {gatewayClassName: aerish, listeners: [{name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}]}
---
`

func gwVerdict(t *testing.T, tr translation, kind, name string) *apiRoute {
	t.Helper()
	for _, rt := range tr.gateways.routes {
		if rt.kind == kind && nameOf(rt.object) == name {
			return rt
		}
	}
	t.Fatalf("no %s %s", kind, name)
	return nil
}

func gwListener(t *testing.T, tr translation, gateway, name string) *listenerState {
	t.Helper()
	for _, gw := range tr.gateways.gateways {
		for _, l := range gw.listeners {
			if nameOf(gw.object) == gateway && string(l.spec.Name) == name {
				return l
			}
		}
	}
	t.Fatalf("no listener %s of %s", name, gateway)
	return nil
}

func TestGatewayPrecedence(t *testing.T) {
	route := func(name, matches string, svc string) string {
		return fmt.Sprintf(`
kind: HTTPRoute
metadata: {name: %s}
spec:
  parentRefs: [{name: gw}]
  hostnames: [shop.test]
  rules: [{matches: [%s], backendRefs: [{name: %s, port: 80}]}]
---`, name, matches, svc)
	}
	tr := newGWLab(t, gwHTTP+
		route("root", "", "web")+
		route("prefix", "{path: {value: /api/}}", "api")+
		route("exact", "{path: {type: Exact, value: /api/v1}}", "v2")+
		route("header", "{path: {value: /api}, headers: [{name: X-A, value: '1'}]}", "v2")+
		route("two", "{path: {value: /api}, headers: [{name: X-A, value: '1'}, {name: x-b, value: '2'}, {name: X-B, value: ignored}]}", "web")+
		route("method", "{path: {value: /api}, method: POST}", "web")+
		route("query", "{path: {value: /api}, queryParams: [{name: q, value: '1'}]}", "v2")+
		route("younger", "{path: {value: /api}}", "web")+
		route("regex", "{path: {type: RegularExpression, value: '/img/[0-9]+'}}", "api")).run()
	for _, c := range []struct {
		ask  gwAsk
		want string
	}{
		{gwAsk{url: "http://shop.test/"}, "http://10.0.0.1"},
		{gwAsk{url: "http://shop.test/apix"}, "http://10.0.0.1"},
		{gwAsk{url: "http://shop.test/api"}, "http://10.0.0.2"},
		{gwAsk{url: "http://shop.test/api/v1"}, "http://10.0.0.3"},
		{gwAsk{url: "http://shop.test/api/v1/x"}, "http://10.0.0.2"},
		{gwAsk{url: "http://shop.test/api", header: map[string]string{"x-a": "1"}}, "http://10.0.0.3"},
		{gwAsk{url: "http://shop.test/api", header: map[string]string{"x-a": "1", "x-b": "2"}}, "http://10.0.0.1"},
		{gwAsk{url: "http://shop.test/api", method: "POST", header: map[string]string{"x-a": "1", "x-b": "2"}}, "http://10.0.0.1"},
		{gwAsk{url: "http://shop.test/api?q=1", method: "GET"}, "http://10.0.0.3"},
		{gwAsk{url: "http://shop.test/img/12"}, "http://10.0.0.2"},
		{gwAsk{url: "http://shop.test/img/12/x"}, "http://10.0.0.1"},
		{gwAsk{url: "https://shop.test/"}, "404"}, // only on the listener for plain HTTP
		{gwAsk{url: "http://other.test/"}, "no site"},
	} {
		expect(t, fmt.Sprint(c.ask), gwAnswer(tr, c.ask), c.want)
	}
	expect(t, "attached", len(gwListener(t, tr, "a/gw", "http").attached), 9)
	expect(t, "notes", reasons(tr), []string{"a/younger PathTaken"})
	expect(t, "redirect", siteOf(t, tr, "shop.test")["redirect"], false)
}

func TestGatewayHostnames(t *testing.T) {
	for host, want := range map[string][]string{
		"a.b.test": {"a.b.test", "*.b.test", "*.test", "*"}, "*.b.test": {"*.b.test", "*.test", "*"}, "test": {"test", "*"}, "*": {"*"},
	} {
		expect(t, host, hostChain(host), want)
	}
	for _, c := range []struct{ a, b, want string }{
		{"*.a.test", "x.a.test", "x.a.test"}, {"*.a.test", "x.y.a.test", "x.y.a.test"}, {"*.a.test", "a.test", ""}, {"*.test", "*.a.test", "*.a.test"},
		{"*", "a.test", "a.test"}, {"a.test", "b.test", ""}, {"*.a.test", "*.b.test", ""},
	} {
		got, _ := commonHost(c.a, c.b)
		expect(t, c.a+" and "+c.b, got, c.want)
	}

	tr := newGWLab(t, `
kind: Gateway
metadata: {name: gw}
spec:
  gatewayClassName: aerish
  listeners:
  - {name: exact, port: 80, protocol: HTTP, hostname: very.specific.test}
  - {name: wild, port: 80, protocol: HTTP, hostname: "*.wild.test"}
  - {name: closer, port: 80, protocol: HTTP, hostname: "empty.wild.test"}
  - {name: any, port: 80, protocol: HTTP}
---
kind: HTTPRoute
metadata: {name: wide}
spec:
  parentRefs: [{name: gw, sectionName: exact}, {name: gw, sectionName: wild}]
  hostnames: ["*.specific.test", "*.wild.test", "no.test"]
  rules: [{matches: [{path: {value: /}}], backendRefs: [{name: web, port: 80}]}]
---
kind: HTTPRoute
metadata: {name: narrow}
spec:
  parentRefs: [{name: gw, sectionName: wild}]
  hostnames: ["foo.wild.test"]
  rules: [{matches: [{path: {value: /foo}}], backendRefs: [{name: api, port: 80}]}]
---
kind: HTTPRoute
metadata: {name: none}
spec:
  parentRefs: [{name: gw, sectionName: exact}]
  hostnames: ["other.test"]
  rules: [{backendRefs: [{name: api, port: 80}]}]
---
kind: HTTPRoute
metadata: {name: everywhere}
spec:
  parentRefs: [{name: gw, sectionName: any}]
  rules: [{backendRefs: [{name: v2, port: 80}]}]
`).run()
	for url, want := range map[string]string{
		"http://very.specific.test/": "http://10.0.0.1",
		"http://other.specific.test": "http://10.0.0.3", // the listener is narrower than the route
		"http://bar.wild.test/":      "http://10.0.0.1",
		"http://foo.wild.test/foo/1": "http://10.0.0.2",
		"http://foo.wild.test/bar":   "http://10.0.0.1", // back to the wider name
		"http://x.y.wild.test/":      "http://10.0.0.1", // any number of labels
		"http://empty.wild.test/":    "404",             // its own listener has no routes
		"http://wild.test/":          "http://10.0.0.3",
		"http://no.test/":            "http://10.0.0.3",
	} {
		expect(t, url, gwAnswer(tr, gwAsk{url: url}), want)
	}
	expect(t, "no common name", gwVerdict(t, tr, kindHTTP, "a/none").parents[0].refused.reason, "NoMatchingListenerHostname")
	expect(t, "deep", siteOf(t, tr, "*.wild.test")["wildcard_deep"], true)
}

func TestGatewayListeners(t *testing.T) {
	l := newGWLab(t, `
kind: Gateway
metadata: {name: gw}
spec:
  gatewayClassName: aerish
  listeners:
  - {name: http, port: 80, protocol: HTTP}
  - {name: port, port: 8080, protocol: HTTP}
  - {name: tcp, port: 81, protocol: TCP}
  - {name: same1, port: 80, protocol: HTTP, hostname: a.test}
  - {name: same2, port: 80, protocol: HTTP, hostname: A.test}
  - {name: https, port: 443, protocol: HTTPS, hostname: "*.a.test", tls: {certificateRefs: [{name: wild}, {name: missing}]}}
  - {name: inner, port: 443, protocol: HTTPS, hostname: "x.a.test", tls: {certificateRefs: [{name: wild, namespace: b}]}}
  - {name: granted, port: 443, protocol: HTTPS, hostname: b.test, tls: {certificateRefs: [{name: cert, namespace: b}]}}
  - {name: missing, port: 443, protocol: HTTPS, hostname: c.test, tls: {certificateRefs: [{name: missing}]}}
  - {name: kind, port: 443, protocol: HTTPS, hostname: d.test, tls: {certificateRefs: [{name: x, kind: ConfigMap}]}}
  - {name: through, port: 443, protocol: HTTPS, hostname: e.test, tls: {mode: Passthrough}}
  - {name: kinds, port: 80, protocol: HTTP, hostname: k.test, allowedRoutes: {kinds: [{kind: TCPRoute}, {kind: GRPCRoute}]}}
  - {name: badkind, port: 80, protocol: HTTP, hostname: l.test, allowedRoutes: {kinds: [{kind: HTTPRoute, group: other.test}]}}
---
kind: Gateway
metadata: {name: mixed}
spec:
  gatewayClassName: aerish
  listeners:
  - {name: a, port: 443, protocol: HTTP}
  - {name: b, port: 443, protocol: HTTPS, tls: {certificateRefs: [{name: wild}]}}
---
kind: ReferenceGrant
metadata: {name: one, namespace: b}
spec: {from: [{group: gateway.networking.k8s.io, kind: Gateway, namespace: a}], to: [{group: "", kind: Secret, name: cert}]}
---
kind: HTTPRoute
metadata: {name: all}
spec:
  parentRefs: [{name: gw}]
  rules: [{backendRefs: [{name: web, port: 80}]}]
---
kind: HTTPRoute
metadata: {name: section}
spec:
  parentRefs: [{name: gw, sectionName: port}, {name: gw, sectionName: nope}, {name: gw, port: 443}, {name: gw, sectionName: kinds}, {name: elsewhere}]
  rules: [{backendRefs: [{name: web, port: 80}]}]
`)
	wild, granted := l.certificate("a", "wild", "*.a.test"), l.certificate("b", "cert", "b.test")
	l.certificate("b", "wild", "x.a.test")
	tr := l.run()
	for name, want := range map[string][4]string{ // Accepted, ResolvedRefs, Conflicted, programmed
		"http": {"", "", "", "true"}, "port": {"PortUnavailable", "", "", "false"}, "tcp": {"UnsupportedProtocol", "", "", "false"},
		"same1": {"HostnameConflict", "", "HostnameConflict", "false"}, "same2": {"HostnameConflict", "", "HostnameConflict", "false"},
		"https": {"", "InvalidCertificateRef", "", "true"}, "inner": {"", "RefNotPermitted", "", "false"}, "granted": {"", "", "", "true"},
		"missing": {"", "InvalidCertificateRef", "", "false"}, "kind": {"", "InvalidCertificateRef", "", "false"},
		"through": {"UnsupportedValue", "InvalidCertificateRef", "", "false"}, "kinds": {"", "InvalidRouteKinds", "", "true"}, "badkind": {"", "InvalidRouteKinds", "", "true"},
	} {
		s := gwListener(t, tr, "a/gw", name)
		expect(t, name, [4]string{s.refused.reason, s.unresolved.reason, s.conflict.reason, fmt.Sprint(s.programmed)}, want)
	}
	expect(t, "kinds", len(gwListener(t, tr, "a/gw", "kinds").kinds), 1)
	expect(t, "no kinds", gwListener(t, tr, "a/gw", "badkind").kinds, []gwapi.RouteGroupKind{})
	expect(t, "overlap", []bool{gwListener(t, tr, "a/gw", "https").overlaps, gwListener(t, tr, "a/gw", "inner").overlaps, gwListener(t, tr, "a/gw", "granted").overlaps}, []bool{true, true, false})
	expect(t, "protocols", []string{gwListener(t, tr, "a/mixed", "a").conflict.reason, tr.gateways.gateways[1].refused.reason}, []string{"ProtocolConflict", "ListenersNotValid"})
	var parents []string
	for _, p := range gwVerdict(t, tr, kindHTTP, "a/section").parents {
		parents = append(parents, p.refused.reason)
	}
	expect(t, "parents", parents, []string{"NoMatchingParent", "NoMatchingParent", "", "NotAllowedByListeners"})
	// Also counted where the certificate is missing, as the API wants it.
	expect(t, "attached", len(gwListener(t, tr, "a/gw", "missing").attached), 2)

	for url, want := range map[string]string{
		"http://any.test/": "http://10.0.0.1", "https://any.test/": "404", "https://w.a.test/": "http://10.0.0.1", "https://b.test/": "http://10.0.0.1",
		"https://x.a.test/": "404", // its listener has no certificate; the wider one must not take over
		"https://c.test/":   "404",
	} {
		expect(t, url, gwAnswer(tr, gwAsk{url: url}), want)
	}
	expect(t, "wildcard certificate", string(tr.certs["_.a.test"].chain), string(wild))
	expect(t, "granted certificate", string(tr.certs["b.test"].chain), string(granted))
	if !tr.uses["secret/a/missing"] || tr.uses["secret/b/wild"] {
		t.Errorf("uses: %v", tr.uses)
	}
}

func TestGatewayAllowedNamespaces(t *testing.T) {
	route := `
---
kind: HTTPRoute
metadata: {name: r, namespace: b}
spec:
  parentRefs: [{name: gw, namespace: a}]
  hostnames: [b.test]
  rules: [{backendRefs: [{name: web, port: 80}]}]
`
	for from, want := range map[string]string{
		"{from: Same}": "NotAllowedByListeners", "{from: All}": "", "{}": "NotAllowedByListeners",
		"{from: Selector, selector: {matchLabels: {team: b}}}": "", "{from: Selector, selector: {matchLabels: {team: a}}}": "NotAllowedByListeners",
		"{from: Selector}": "NotAllowedByListeners", "{from: None}": "NotAllowedByListeners",
	} {
		l := newGWLab(t, "kind: Gateway\nmetadata: {name: gw}\nspec: {gatewayClassName: aerish, listeners: [{name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: "+from+"}}]}"+route)
		tr := l.run()
		expect(t, from, gwVerdict(t, tr, kindHTTP, "b/r").parents[0].refused.reason, want)
		expect(t, from+" served", len(tr.sites) > 0, want == "")
	}
}

func TestGatewayBackends(t *testing.T) {
	l := newGWLab(t, gwHTTP+`
kind: ReferenceGrant
metadata: {name: web, namespace: b}
spec: {from: [{group: gateway.networking.k8s.io, kind: HTTPRoute, namespace: a}], to: [{group: "", kind: Service, name: web}]}
---
kind: HTTPRoute
metadata: {name: r}
spec:
  parentRefs: [{name: gw}]
  hostnames: [a.test]
  rules:
  - matches: [{path: {value: /split}}]
    backendRefs: [{name: web, port: 80, weight: 9}, {name: api, port: 80}, {name: none, port: 80, weight: 0}]
  - {matches: [{path: {value: /empty}}], backendRefs: [{name: empty, port: 80}]}
  - {matches: [{path: {value: /missing}}], backendRefs: [{name: none, port: 80}]}
  - {matches: [{path: {value: /port}}], backendRefs: [{name: web, port: 81}]}
  - {matches: [{path: {value: /noport}}], backendRefs: [{name: web}]}
  - {matches: [{path: {value: /kind}}], backendRefs: [{name: web, port: 80, kind: Thing, group: x.test}]}
  - {matches: [{path: {value: /granted}}], backendRefs: [{name: web, namespace: b, port: 80}]}
  - {matches: [{path: {value: /denied}}], backendRefs: [{name: other, namespace: b, port: 80}]}
  - {matches: [{path: {value: /nothing}}]}
  - {matches: [{path: {value: /h2c}}], backendRefs: [{name: h2c, port: 80}]}
  - {matches: [{path: {value: /tls}}], backendRefs: [{name: tls, port: 80}]}
`)
	h2c, https := "kubernetes.io/h2c", "https"
	l.service("a", "h2c", "10.0.0.8").service("a", "tls", "10.0.0.9").service("b", "other", "10.0.1.2")
	l.services[types.NamespacedName{Namespace: "a", Name: "h2c"}].Spec.Ports[0].AppProtocol = &h2c
	l.services[types.NamespacedName{Namespace: "a", Name: "tls"}].Spec.Ports[0].AppProtocol = &https
	tr := l.run()
	for path, want := range map[string]string{
		"split": "9*http://10.0.0.1 1*http://10.0.0.2 0*500", "empty": "503", "missing": "500", "port": "500", "noport": "500", "kind": "500",
		"granted": "http://10.0.1.1", "denied": "500", "nothing": "500", "h2c": "h2c://10.0.0.8", "tls": "https://10.0.0.9",
	} {
		expect(t, path, gwAnswer(tr, gwAsk{url: "http://a.test/" + path}), want)
	}
	rt := gwVerdict(t, tr, kindHTTP, "a/r")
	expect(t, "first reason", rt.unresolved.reason, "BackendNotFound")
	for _, part := range []string{"ReferenceGrant", "Thing web is not a Service", "a/none", "port of the Service web is missing"} {
		if !strings.Contains(rt.unresolved.message, part) {
			t.Errorf("%q is not in %q", part, rt.unresolved.message)
		}
	}
	expect(t, "accepted all the same", rt.parents[0].refused, verdict{})
	if tr.uses["service/b/other"] {
		t.Error("a Service nobody may use is looked at")
	}
}

func TestGatewayFilters(t *testing.T) {
	tr := newGWLab(t, gwHTTP+`
kind: Gateway
metadata: {name: tls}
spec: {gatewayClassName: aerish, listeners: [{name: https, port: 443, protocol: HTTPS, tls: {certificateRefs: [{name: cert}]}}]}
---
kind: HTTPRoute
metadata: {name: r}
spec:
  parentRefs: [{name: gw}]
  hostnames: [a.test]
  rules:
  - matches: [{path: {value: /headers}}]
    filters:
    - {type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: X-A, value: "1"}, {name: x-a, value: "2"}, {name: Host, value: in.test}], add: [{name: X-B, value: "3"}], remove: [X-C]}}
    - {type: ResponseHeaderModifier, responseHeaderModifier: {set: [{name: X-R, value: "1"}]}}
    backendRefs: [{name: web, port: 80, filters: [{type: RequestHeaderModifier, requestHeaderModifier: {add: [{name: X-D, value: "4"}]}}]}]
  - matches: [{path: {value: /rewrite}}]
    filters: [{type: URLRewrite, urlRewrite: {hostname: new.test, path: {type: ReplacePrefixMatch, replacePrefixMatch: ""}}}]
    backendRefs: [{name: web, port: 80}]
  - matches: [{path: {type: RegularExpression, value: "/full.*"}}, {path: {type: Exact, value: "/full"}}]
    filters: [{type: URLRewrite, urlRewrite: {path: {type: ReplaceFullPath, replaceFullPath: "/new$1"}}}]
    backendRefs: [{name: web, port: 80}]
  - matches: [{path: {value: /cors}}]
    filters: [{type: CORS, cors: {allowOrigins: ["https://b.test", "https://*.c.test:8443"], allowMethods: [PUT], allowCredentials: true}}]
    backendRefs: [{name: web, port: 80}]
  - {matches: [{path: {value: /mirror}}], filters: [{type: RequestMirror, requestMirror: {backendRef: {name: api, port: 80}}}], backendRefs: [{name: web, port: 80}]}
  - {matches: [{path: {value: /auth}}], filters: [{type: ExternalAuth, externalAuth: {protocol: HTTP, backendRef: {name: api, port: 80}}}], backendRefs: [{name: web, port: 80}]}
  - {matches: [{path: {value: /ext}}], filters: [{type: ExtensionRef, extensionRef: {group: x.test, kind: Thing, name: z}}], backendRefs: [{name: web, port: 80}]}
  - {matches: [{path: {value: /both}}], filters: [{type: URLRewrite, urlRewrite: {hostname: x.test}}, {type: RequestRedirect, requestRedirect: {hostname: y.test}}]}
  - {matches: [{path: {type: Exact, value: /prefix}}], filters: [{type: URLRewrite, urlRewrite: {path: {type: ReplacePrefixMatch, replacePrefixMatch: /x}}}], backendRefs: [{name: web, port: 80}]}
  - {matches: [{path: {value: /twice}}], filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: X-A, value: "1"}], remove: [x-a]}}], backendRefs: [{name: web, port: 80}]}
  - {matches: [{path: {value: /inner}}], backendRefs: [{name: web, port: 80, filters: [{type: URLRewrite, urlRewrite: {hostname: x.test}}]}]}
  - {matches: [{path: {type: RegularExpression, value: "/a(?=b)"}}], backendRefs: [{name: web, port: 80}]}
  - {matches: [{path: {value: /open}}], filters: [{type: CORS, cors: {allowOrigins: ["*"], allowCredentials: true}}], backendRefs: [{name: web, port: 80}]}
`).run()
	routes := map[string]engineRoute{}
	for _, r := range siteOf(t, tr, "a.test")["routes"].([]engineRoute) {
		routes[r.Match+" "+r.Path] = r
	}
	h := routes["prefix /headers"]
	expect(t, "request headers", *h.RequestHeaders, engineHeaders{Set: []engineHeader{{"X-A", "1"}}, Add: []engineHeader{{"X-B", "3"}}, Remove: []string{"X-C"}})
	expect(t, "host", h.RewriteHost, "in.test")
	expect(t, "response headers", *h.ResponseHeaders, engineHeaders{Set: []engineHeader{{"X-R", "1"}}})
	expect(t, "of one backend", *h.Backends[0].RequestHeaders, engineHeaders{Add: []engineHeader{{"X-D", "4"}}})
	expect(t, "rewrite", []string{routes["prefix /rewrite"].RewriteHost, *routes["prefix /rewrite"].ReplacePrefix}, []string{"new.test", "/"})
	expect(t, "full path", []string{routes["regex (?:/full.*)$"].Rewrite, *routes["exact /full"].RewritePath}, []string{"/new$$1", "/new$1"})
	c := routes["prefix /cors"].CORS
	expect(t, "cors", []any{c.Origins, c.Methods, c.Headers, c.Credentials, *c.MaxAge}, []any{[]string{"https://b.test", "https://**.c.test:8443"}, []string{"PUT"}, alwaysHeaders, true, 5})
	c = routes["prefix /open"].CORS
	expect(t, "cors for everybody", []any{c.Origins, c.Methods, c.Credentials}, []any{[]string{"*"}, alwaysMethods, false})
	if !slices.Contains(reasons(tr), "a/r CredentialsNotAllowed") {
		t.Errorf("notes: %v", reasons(tr))
	}
	for _, path := range []string{"mirror", "auth", "ext", "both", "prefix", "twice", "inner"} {
		expect(t, path, gwAnswer(tr, gwAsk{url: "http://a.test/" + path}), "500")
	}
	rt := gwVerdict(t, tr, kindHTTP, "a/r")
	expect(t, "bad rules", rt.bad, 8)
	expect(t, "accepted", rt.parents[0].refused, verdict{})
	if !strings.HasPrefix(rt.invalid.message, "Dropped Rule 5: The filter RequestMirror is not supported.") || !strings.Contains(rt.invalid.message, "Rule 12") {
		t.Errorf("message: %s", rt.invalid.message)
	}
}

// A route whose only rule cannot be served keeps its requests away from a wider route.
func TestGatewayUnusableRouteStaysClosed(t *testing.T) {
	tr := newGWLab(t, gwHTTP+`
kind: HTTPRoute
metadata: {name: wide}
spec: {parentRefs: [{name: gw}], hostnames: [a.test], rules: [{backendRefs: [{name: web, port: 80}]}]}
---
kind: HTTPRoute
metadata: {name: closed}
spec:
  parentRefs: [{name: gw}]
  hostnames: [a.test]
  rules: [{matches: [{path: {value: /admin}}], filters: [{type: ExtensionRef, extensionRef: {group: x.test, kind: Auth, name: z}}], backendRefs: [{name: web, port: 80}]}]
`).run()
	expect(t, "closed", gwAnswer(tr, gwAsk{url: "http://a.test/admin"}), "500")
	rt := gwVerdict(t, tr, kindHTTP, "a/closed")
	expect(t, "reason", rt.parents[0].refused.reason, "UnsupportedValue")
	expect(t, "attached", len(gwListener(t, tr, "a/gw", "http").attached), 1)
}

func TestGatewayRedirects(t *testing.T) {
	redirect := func(path, filter string) string {
		return "  - {matches: [{path: {value: " + path + "}}], filters: [{type: RequestRedirect, requestRedirect: " + filter + "}]}\n"
	}
	manifest := `
kind: Gateway
metadata: {name: gw}
spec:
  gatewayClassName: aerish
  listeners: [{name: http, port: %d, protocol: HTTP}, {name: https, port: 443, protocol: HTTPS, tls: {certificateRefs: [{name: cert}]}}]
---
kind: HTTPRoute
metadata: {name: r}
spec:
  parentRefs: [{name: gw}]
  hostnames: [a.test]
  rules:
` + redirect("/https", "{scheme: https, statusCode: 301}") + redirect("/host", "{hostname: b.test}") + redirect("/p80", "{port: 80}") +
		redirect("/p443", "{port: 443, scheme: https}") + redirect("/p99", "{port: 99}") + redirect("/full", "{path: {type: ReplaceFullPath, replaceFullPath: /x}}") +
		redirect("/prefix", "{path: {type: ReplacePrefixMatch, replacePrefixMatch: /y}, statusCode: 308}") + redirect("/bad", "{statusCode: 200}")
	for port, wants := range map[int]map[string]string{
		80: {"http://a.test/https": "301 https://:0", "https://a.test/https": "301 https://:0", "http://a.test/host": "302 ://b.test:0", "http://a.test/p80": "302 ://:80",
			"https://a.test/p80": "302 ://:80", "http://a.test/p443": "302 https://:0", "http://a.test/p99": "302 ://:99", "http://a.test/full": "302 ://:0 path /x",
			"http://a.test/prefix/1": "308 ://:0 prefix /y", "http://a.test/bad": "500"},
		8000: {"http://a.test/https": "301 https://:0", "http://a.test/host": "302 ://b.test:8000", "https://a.test/host": "302 ://b.test:0"},
	} {
		l := newGWLab(t, fmt.Sprintf(manifest, port))
		l.certificate("a", "cert", "a.test")
		l.gateways.httpPort = int32(port)
		tr := l.run()
		for url, want := range wants {
			expect(t, fmt.Sprint(port, " ", url), gwAnswer(tr, gwAsk{url: url}), want)
		}
	}
}

func TestGatewaySchemesStayApart(t *testing.T) {
	l := newGWLab(t, `
kind: Gateway
metadata: {name: gw}
spec:
  gatewayClassName: aerish
  listeners: [{name: http, port: 80, protocol: HTTP}, {name: https, port: 443, protocol: HTTPS, tls: {certificateRefs: [{name: other}, {name: cert}]}}]
---
kind: HTTPRoute
metadata: {name: go}
spec: {parentRefs: [{name: gw, sectionName: http}], hostnames: [a.test], rules: [{filters: [{type: RequestRedirect, requestRedirect: {scheme: https}}]}]}
---
kind: HTTPRoute
metadata: {name: app}
spec: {parentRefs: [{name: gw, sectionName: https}], hostnames: [a.test], rules: [{backendRefs: [{name: web, port: 80}]}]}
---
kind: HTTPRoute
metadata: {name: both}
spec: {parentRefs: [{name: gw}], hostnames: [b.test], rules: [{backendRefs: [{name: web, port: 80}]}]}
`)
	l.certificate("a", "other", "other.test")
	chain := l.certificate("a", "cert", "a.test", "b.test")
	tr := l.run()
	for url, want := range map[string]string{
		"http://a.test/": "302 https://:0", "https://a.test/": "http://10.0.0.1", "http://b.test/": "http://10.0.0.1", "https://b.test/": "http://10.0.0.1",
	} {
		expect(t, url, gwAnswer(tr, gwAsk{url: url}), want)
	}
	expect(t, "one route is enough for both", len(siteOf(t, tr, "b.test")["routes"].([]engineRoute)), 1)
	expect(t, "the certificate that fits", string(tr.certs["a.test"].chain), string(chain))
	expect(t, "tls", siteOf(t, tr, "a.test")["tls"], "custom")
	if tr.certs[defaultCertFolder].chain == nil {
		t.Error("no certificate for names nobody mentions")
	}
}

func TestGatewayTimeouts(t *testing.T) {
	for spec, want := range map[string]int{"{request: 10s}": 10, "{request: 10s, backendRequest: 3s}": 3, "{request: 0s}": 0, "{request: 0s, backendRequest: 1m}": 60, "{request: 500ms}": 1} {
		tr := newGWLab(t, gwHTTP+"kind: HTTPRoute\nmetadata: {name: r}\nspec: {parentRefs: [{name: gw}], hostnames: [a.test], rules: [{timeouts: "+spec+", backendRefs: [{name: web, port: 80}]}]}").run()
		got := siteOf(t, tr, "a.test")["routes"].([]engineRoute)[0].Backends[0].OriginOptions.ResponseTimeout
		expect(t, spec, *got, want)
		expect(t, spec+" told", len(tr.notes) == 1, strings.Contains(spec, "ms"))
	}
}

func TestGatewaySessionPersistence(t *testing.T) {
	for _, kind := range []string{"HTTPRoute", "GRPCRoute"} {
		for spec, want := range map[string]string{
			"{}": "cookie", "{type: Cookie, cookieConfig: {lifetimeType: Session}}": "cookie",
			"{sessionName: x, absoluteTimeout: 1h, cookieConfig: {lifetimeType: Permanent}}": "cookie, but sessionName, absoluteTimeout, cookieConfig.lifetimeType of",
			"{type: Header}": "no effect",
		} {
			tr := newGWLab(t, gwHTTP+"kind: "+kind+"\nmetadata: {name: r}\nspec: {parentRefs: [{name: gw}], hostnames: [a.test], rules: [{sessionPersistence: "+spec+", backendRefs: [{name: web, port: 80}]}, {backendRefs: [{name: api, port: 80}]}]}").run()
			got := []string{}
			for _, r := range siteOf(t, tr, "a.test")["routes"].([]engineRoute) {
				if r.Sticky != nil {
					got = append(got, r.Sticky.Mode)
				}
			}
			mode, told, _ := strings.Cut(want, ", ")
			if want == "no effect" {
				mode, told = "", want
			}
			expect(t, kind+" "+spec, strings.Join(got, " "), mode) // of the first rule only
			said := ""
			for _, n := range tr.notes {
				said += n.message
			}
			if (told == "") != (said == "") || !strings.Contains(said, told) {
				t.Errorf("%s %s: told %q, want %q", kind, spec, said, told)
			}
		}
	}
}

func TestGatewayGRPC(t *testing.T) {
	l := newGWLab(t, gwHTTP+`
kind: GRPCRoute
metadata: {name: g}
spec:
  parentRefs: [{name: gw}]
  hostnames: [g.test]
  rules:
  - {matches: [{method: {method: Ping}}], backendRefs: [{name: api, port: 80}]}
  - {matches: [{method: {service: shop.Cart}}], backendRefs: [{name: web, port: 80}]}
  - {matches: [{method: {service: shop.Cart, method: Get}, headers: [{name: v, value: "2"}]}], backendRefs: [{name: v2, port: 80}]}
  - {matches: [{method: {type: RegularExpression, service: "sho.*", method: "L.+"}}], backendRefs: [{name: api, port: 80}]}
---
kind: GRPCRoute
metadata: {name: all}
spec: {parentRefs: [{name: gw}], hostnames: [all.test], rules: [{backendRefs: [{name: web, port: 80}]}]}
---
kind: HTTPRoute
metadata: {name: late}
spec: {parentRefs: [{name: gw}], hostnames: ["*.test"], rules: [{backendRefs: [{name: web, port: 80}]}]}
---
kind: GRPCRoute
metadata: {name: tls}
spec: {parentRefs: [{name: gw}], hostnames: [tls.other], rules: [{matches: [{method: {service: a}}], backendRefs: [{name: tls, port: 80}]}, {matches: [{method: {service: b}}], backendRefs: [{name: ws, port: 80}]}]}
`)
	https, ws := "https", "kubernetes.io/ws"
	l.service("a", "tls", "10.0.0.9").service("a", "ws", "10.0.0.10")
	l.services[types.NamespacedName{Namespace: "a", Name: "tls"}].Spec.Ports[0].AppProtocol = &https
	l.services[types.NamespacedName{Namespace: "a", Name: "ws"}].Spec.Ports[0].AppProtocol = &ws
	tr := l.run()
	for _, c := range []struct {
		ask  gwAsk
		want string
	}{
		{gwAsk{url: "http://g.test/shop.Cart/Get"}, "h2c://10.0.0.1"},
		{gwAsk{url: "http://g.test/shop.Cart/Get", header: map[string]string{"v": "2"}}, "h2c://10.0.0.3"},
		{gwAsk{url: "http://g.test/shop.Cart/Ping"}, "h2c://10.0.0.1"}, // the service counts more than the method
		{gwAsk{url: "http://g.test/other.S/Ping"}, "h2c://10.0.0.2"},
		{gwAsk{url: "http://g.test/shop.List/List"}, "h2c://10.0.0.2"},
		{gwAsk{url: "http://g.test/shop.Cartoon/Get"}, "404"},
		{gwAsk{url: "http://all.test/x.Y/Z"}, "h2c://10.0.0.1"},
		{gwAsk{url: "http://tls.other/a/Z"}, "https://10.0.0.9"},
		{gwAsk{url: "http://tls.other/b/Z"}, "503"}, // UNAVAILABLE: a GRPCRoute has no 500 for this
	} {
		expect(t, fmt.Sprint(c.ask), gwAnswer(tr, c.ask), c.want)
	}
	for _, r := range siteOf(t, tr, "g.test")["routes"].([]engineRoute) {
		expect(t, "grpc", r.GRPC, true)
	}
	expect(t, "HTTPRoute and GRPCRoute", gwVerdict(t, tr, kindHTTP, "a/late").parents[0].refused.reason, "Conflicted")
	expect(t, "protocol", gwVerdict(t, tr, kindGRPC, "a/tls").unresolved.reason, "UnsupportedProtocol")
}

func TestGatewayWithIngressAndNamespaces(t *testing.T) {
	manifest := gwHTTP + `
kind: Ingress
metadata: {name: old}
spec: {rules: [{host: a.test, http: {paths: [{path: /old, pathType: Prefix, backend: {service: {name: api, port: {number: 80}}}}]}}]}
---
kind: HTTPRoute
metadata: {name: mine, annotations: {waf.aerish.com/mode: block, waf.aerish.com/allow-ips: 10.0.0.0/8, nginx.ingress.kubernetes.io/auth-url: "http://x", waf.aerish.com/rewrite-target: /x}}
spec: {parentRefs: [{name: gw}], hostnames: [a.test, m.test], rules: [{backendRefs: [{name: web, port: 80}]}]}
---
kind: HTTPRoute
metadata: {name: theirs, namespace: b, annotations: {waf.aerish.com/mode: "off"}}
spec: {parentRefs: [{name: gw, namespace: a}], hostnames: [m.test], rules: [{matches: [{path: {value: /b}}], backendRefs: [{name: web, port: 80}]}]}
`
	l := newGWLab(t, manifest)
	tr := l.run()
	expect(t, "of the Ingress", gwAnswer(tr, gwAsk{url: "http://a.test/old"}), "")
	expect(t, "of the route", gwAnswer(tr, gwAsk{url: "http://a.test/new"}), "http://10.0.0.1")
	expect(t, "shared", gwAnswer(tr, gwAsk{url: "http://m.test/b"}), "http://10.0.1.1")
	s := siteOf(t, tr, "m.test")
	expect(t, "mode of the owner", s["mode"], "block")
	for _, r := range s["routes"].([]engineRoute) {
		expect(t, "addresses "+r.Path, r.AllowIPs, map[string][]string{"/": {"10.0.0.0/8"}, "/b": nil}[r.Path])
	}
	expect(t, "notes", reasons(tr), []string{"a/mine UnsupportedAnnotation", "b/theirs SettingsNotUsed"})

	l = newGWLab(t, manifest)
	l.crossNamespace = false
	tr = l.run()
	expect(t, "not shared", gwAnswer(tr, gwAsk{url: "http://m.test/b"}), "http://10.0.0.1")
	expect(t, "told", gwVerdict(t, tr, kindHTTP, "b/theirs").parents[0].refused.reason, "HostTaken")
	expect(t, "counted", len(gwListener(t, tr, "a/gw", "http").attached), 1)
}

func TestGatewayPolicies(t *testing.T) {
	l := newGWLab(t, `
kind: Gateway
metadata: {name: gw, namespace: infra}
spec: {gatewayClassName: aerish, listeners: [{name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}]}
---
kind: Gateway
metadata: {name: evil, namespace: b}
spec: {gatewayClassName: aerish, listeners: [{name: http, port: 80, protocol: HTTP}]}
---
kind: HTTPRoute
metadata: {name: r}
spec: {parentRefs: [{name: gw, namespace: infra}], hostnames: [a.test, "*.w.test"], rules: [{backendRefs: [{name: web, port: 80}]}]}
---
kind: HTTPRoute
metadata: {name: evil, namespace: b}
spec: {parentRefs: [{name: evil}], hostnames: [a.test], rules: [{matches: [{path: {value: /evil}}], backendRefs: [{name: web, port: 80}]}]}
---
kind: WafPolicy
metadata: {name: evil, namespace: b}
spec: {targetRefs: [{kind: Gateway, name: evil}], settings: {tls_min: "1.1", mode: "off"}}
---
kind: WafPolicy
metadata: {name: all, namespace: infra}
spec: {targetRefs: [{kind: Gateway, name: gw}], settings: {mode: block, policy: strict}, cors: {allowOrigins: ["https://x.test"]}}
---
kind: WafPolicy
metadata: {name: route}
spec: {targetRefs: [{kind: HTTPRoute, name: r}], settings: {policy: basic}}
`)
	l.defaults = map[string]any{"mode": "off", "challenge": true}
	tr := l.run()
	s := siteOf(t, tr, "a.test")
	expect(t, "settings", []any{s["mode"], s["policy"], s["challenge"], s["tls_min"]}, []any{"block", "basic", true, nil})
	for _, r := range s["routes"].([]engineRoute) {
		expect(t, "cors "+r.Path, r.CORS != nil, r.Path == "/")
	}
	for id, problem := range tr.policies {
		expect(t, id.String(), problem, "")
	}
	expect(t, "wildcard", siteOf(t, tr, "*.w.test")["mode"], "block")
}

func TestGatewayAddressesAndClasses(t *testing.T) {
	gw := func(spec string) string {
		return "kind: Gateway\nmetadata: {name: gw}\nspec: {gatewayClassName: aerish, " + spec + ", listeners: [{name: http, port: 80, protocol: HTTP}, {name: https, port: 443, protocol: HTTPS, tls: {certificateRefs: [{name: cert}]}}]}" + `
---
kind: HTTPRoute
metadata: {name: r}
spec: {parentRefs: [{name: gw}], hostnames: [a.test], rules: [{backendRefs: [{name: web, port: 80}]}]}`
	}
	for spec, want := range map[string][3]string{ // refused, address, answer
		"addresses: [{value: 203.0.113.7}]":                             {"", "", "http://10.0.0.1"},
		"addresses: [{value: 10.9.9.9}]":                                {"", "AddressNotUsable", "no site"},
		"addresses: [{type: Hostname, value: LB.test}]":                 {"", "", "http://10.0.0.1"},
		"addresses: [{type: IPAddress}]":                                {"", "", "http://10.0.0.1"},
		"addresses: [{type: x.test/named, value: z}]":                   {"UnsupportedAddress", "", "no site"},
		"infrastructure: {labels: {a: b}}":                              {"", "", "http://10.0.0.1"},
		"infrastructure: {parametersRef: {group: a, kind: b, name: c}}": {"InvalidParameters", "", "no site"},
		"tls: {frontend: {default: {validation: {caCertificateRefs: [{group: '', kind: ConfigMap, name: ca}]}}}}": {"", "", "http://10.0.0.1"},
	} {
		l := newGWLab(t, gw(spec))
		l.certificate("a", "cert", "a.test")
		l.gateways.addresses = gatewayAddresses([]networking.IngressLoadBalancerIngress{{IP: "203.0.113.7"}, {Hostname: "lb.test"}})
		tr := l.run()
		state := tr.gateways.gateways[0]
		expect(t, spec, [3]string{state.refused.reason, state.address.reason, gwAnswer(tr, gwAsk{url: "http://a.test/"})}, want)
		if strings.Contains(spec, "frontend") {
			expect(t, "client certificates are asked for", gwAnswer(tr, gwAsk{url: "https://a.test/"}), "404")
			expect(t, "and the listener says so", gwListener(t, tr, "a/gw", "https").refused.reason, "UnsupportedValue")
		}
	}
}

func TestBackendTLSPolicies(t *testing.T) {
	chain, _ := gwPair(t, "ca")
	policy := func(name, validation string) string {
		return "---\nkind: BackendTLSPolicy\nmetadata: {name: " + name + "}\nspec: {targetRefs: [{group: '', kind: Service, name: web}], validation: " + validation + "}\n"
	}
	route := gwHTTP + "kind: HTTPRoute\nmetadata: {name: r}\nspec: {parentRefs: [{name: gw}], hostnames: [a.test], rules: [{backendRefs: [{name: web, port: 80}]}]}\n"
	ca := "{hostname: in.test, caCertificateRefs: [{group: '', kind: ConfigMap, name: ca}]}"
	for _, c := range []struct{ policies, reason, answer string }{
		{policy("p", ca), "", "https://10.0.0.1"},
		{policy("p", "{hostname: in.test, wellKnownCACertificates: System}"), "", "https://10.0.0.1"},
		{policy("p", "{hostname: in.test, wellKnownCACertificates: System, subjectAltNames: [{type: Hostname, hostname: in.test}]}"), "", "https://10.0.0.1"},
		{policy("p", "{hostname: in.test, wellKnownCACertificates: System, subjectAltNames: [{type: URI, uri: 'spiffe://x/y'}]}"), "Invalid", "500"},
		{policy("p", "{hostname: in.test, caCertificateRefs: [{group: '', kind: ConfigMap, name: none}]}"), "NoValidCACertificate", "500"},
		{policy("p", "{hostname: in.test, caCertificateRefs: [{group: '', kind: Secret, name: ca}]}"), "NoValidCACertificate", "500"},
		{policy("p", "{hostname: in.test}"), "Invalid", "500"},
		{policy("p", ca) + policy("q", "{hostname: in.test}"), "", "https://10.0.0.1"},
	} {
		l := newGWLab(t, route+c.policies)
		l.gateways.bundles[types.NamespacedName{Namespace: "a", Name: "ca"}] = &core.ConfigMap{Data: map[string]string{"ca.crt": "# our CA\n" + string(chain)}}
		tr := l.run()
		expect(t, c.policies, gwAnswer(tr, gwAsk{url: "http://a.test/"}), c.answer)
		expect(t, c.policies, tr.gateways.policies[0].refused.reason, c.reason)
		if len(tr.gateways.policies) == 2 {
			young := tr.gateways.policies[1]
			young.refused = verdict{}
			got := young.ancestorStatus(nil, &tr.gateways)
			expect(t, "the younger one", []string{got[0].Conditions[0].Reason, string(got[0].AncestorRef.Name)}, []string{"Conflicted", "gw"})
		}
		if c.policies == policy("p", ca) {
			o := siteOf(t, tr, "a.test")["routes"].([]engineRoute)[0].Backends[0].OriginOptions
			expect(t, "options", []any{*o.TLSVerify, o.ServerName, o.CAPem, o.CAOnly}, []any{true, "in.test", string(chain), true})
		}
	}
}

// ---- With a cluster ---------------------------------------------------------------------------

func gwCluster(t *testing.T, l *gwLab) (*gateway, client.Client, *atomic.Int32) {
	t.Helper()
	objects := slices.Clone(l.objects)
	for _, s := range l.services {
		objects = append(objects, s)
	}
	writes := &atomic.Int32{}
	c := fake.NewClientBuilder().WithScheme(newScheme()).WithObjects(objects...).
		WithStatusSubresource(&gwapi.GatewayClass{}, &gwapi.Gateway{}, &gwapi.HTTPRoute{}, &gwapi.GRPCRoute{}, &gwapi.BackendTLSPolicy{}, &WafPolicy{}, &networking.Ingress{}).
		WithInterceptorFuncs(interceptor.Funcs{SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, o client.Object, opts ...client.SubResourceUpdateOption) error {
			writes.Add(1)
			return c.SubResource(sub).Update(ctx, o, opts...)
		}}).Build()
	var reloads atomic.Int32
	g, _ := testGateway(t, &reloads)
	g.client, g.direct = c, c
	g.cfg.gatewayController, g.cfg.httpPort, g.cfg.httpsPort = gwName, 80, 443
	g.cfg.options.crossNamespace = true
	g.kinds.Store(&gatewayKinds{bundle: "v1.6.3", has: map[string]bool{kindClass: true, kindGW: true, kindHTTP: true, kindGRPC: true, kindGrant: true, kindTLS: true, kindSpaces: true}})
	return g, c, writes
}

func TestGatewayStatuses(t *testing.T) {
	l := newGWLab(t, `
kind: Gateway
metadata: {name: gw}
spec: {gatewayClassName: aerish, listeners: [{name: http, port: 80, protocol: HTTP}, {name: odd, port: 81, protocol: HTTP}]}
---
kind: HTTPRoute
metadata: {name: r}
spec:
  parentRefs: [{name: gw}, {name: gw, namespace: elsewhere}]
  hostnames: [a.test]
  rules: [{backendRefs: [{name: none, port: 80}]}, {matches: [{path: {value: /m}}], filters: [{type: RequestMirror, requestMirror: {backendRef: {name: web, port: 80}}}], backendRefs: [{name: web, port: 80}]}]
status:
  parents:
  - {controllerName: other.test/controller, parentRef: {name: gw, namespace: elsewhere}, conditions: [{type: Accepted, status: "True", reason: Accepted, message: x, lastTransitionTime: "2026-01-01T00:00:00Z"}]}
  - {controllerName: waf.aerish.com/gateway-controller, parentRef: {name: gone}, conditions: []}
---
kind: HTTPRoute
metadata: {name: left}
spec: {parentRefs: [{name: x}], rules: []}
status: {parents: [{controllerName: waf.aerish.com/gateway-controller, parentRef: {name: gw}, conditions: []}]}
`)
	ctx := context.Background()
	g, c, writes := gwCluster(t, l)
	pass(t, g)
	w := newStatusWriter(c, c, config{publishFixed: []string{"203.0.113.7", "lb.test"}}, &eventLog{})
	write := func() {
		t.Helper()
		if err := w.write(ctx, g.latest.Load()); err != nil {
			t.Fatal(err)
		}
	}
	write()
	first := writes.Load()
	expect(t, "writes", first, int32(4)) // class, Gateway and both routes
	write()
	pass(t, g)
	write()
	expect(t, "writes without a change", writes.Load(), first)

	short := func(list []meta.Condition) string {
		var out []string
		for _, c := range list {
			out = append(out, fmt.Sprintf("%s=%s/%s@%d", c.Type, c.Status, c.Reason, c.ObservedGeneration))
		}
		return strings.Join(out, " ")
	}
	var class gwapi.GatewayClass
	_ = c.Get(ctx, client.ObjectKey{Name: "aerish"}, &class)
	expect(t, "class", short(class.Status.Conditions), "Accepted=True/Accepted@1 SupportedVersion=True/SupportedVersion@1")
	if n := class.Status.SupportedFeatures; len(n) == 0 || !slices.IsSortedFunc(n, func(a, b gwapi.SupportedFeature) int { return strings.Compare(string(a.Name), string(b.Name)) }) {
		t.Errorf("features: %v", n)
	}
	var gw gwapi.Gateway
	_ = c.Get(ctx, client.ObjectKey{Namespace: "a", Name: "gw"}, &gw)
	expect(t, "gateway", short(gw.Status.Conditions), "Accepted=True/ListenersNotValid@1 Programmed=True/Programmed@1")
	expect(t, "addresses", []string{gw.Status.Addresses[0].Value, string(*gw.Status.Addresses[0].Type), gw.Status.Addresses[1].Value, string(*gw.Status.Addresses[1].Type)}, []string{"203.0.113.7", "IPAddress", "lb.test", "Hostname"})
	expect(t, "listener", short(gw.Status.Listeners[0].Conditions), "Accepted=True/Accepted@1 Programmed=True/Programmed@1 ResolvedRefs=True/ResolvedRefs@1 Conflicted=False/NoConflicts@1")
	expect(t, "odd listener", short(gw.Status.Listeners[1].Conditions), "Accepted=False/PortUnavailable@1 Programmed=False/Invalid@1 ResolvedRefs=True/ResolvedRefs@1 Conflicted=False/NoConflicts@1")
	expect(t, "attached", gw.Status.Listeners[0].AttachedRoutes, int32(1))
	var r gwapi.HTTPRoute
	_ = c.Get(ctx, client.ObjectKey{Namespace: "a", Name: "r"}, &r)
	expect(t, "parents", []any{len(r.Status.Parents), string(r.Status.Parents[0].ControllerName), string(r.Status.Parents[1].ParentRef.Name)}, []any{2, "other.test/controller", "gw"})
	expect(t, "route", short(r.Status.Parents[1].Conditions), "Accepted=True/Accepted@1 ResolvedRefs=False/BackendNotFound@1 PartiallyInvalid=True/UnsupportedValue@1")
	_ = c.Get(ctx, client.ObjectKey{Namespace: "a", Name: "left"}, &r)
	expect(t, "an entry that is no longer true", len(r.Status.Parents), 0)

	// Somebody else's condition stays, and an object that changed since the pass is left alone.
	_ = c.Get(ctx, client.ObjectKey{Namespace: "a", Name: "gw"}, &gw)
	apimeta.SetStatusCondition(&gw.Status.Conditions, meta.Condition{Type: "x.test/Extra", Status: meta.ConditionTrue, Reason: "X"})
	if err := c.Status().Update(ctx, &gw); err != nil {
		t.Fatal(err)
	}
	before := writes.Load()
	write()
	expect(t, "writes after a foreign condition", writes.Load(), before)
	gw.Generation = 2
	if err := c.Update(ctx, &gw); err != nil {
		t.Fatal(err)
	}
	w.cfg.publishFixed = []string{"203.0.113.8"}
	write()
	_ = c.Get(ctx, client.ObjectKey{Namespace: "a", Name: "gw"}, &gw)
	expect(t, "address before the next pass", gw.Status.Addresses[0].Value, "203.0.113.7")
	pass(t, g)
	write()
	_ = c.Get(ctx, client.ObjectKey{Namespace: "a", Name: "gw"}, &gw)
	expect(t, "and after it", []any{gw.Status.Addresses[0].Value, gw.Status.Conditions[0].ObservedGeneration, len(gw.Status.Conditions)}, []any{"203.0.113.8", int64(2), 3})
}

func TestGatewayObjectsInState(t *testing.T) {
	l := newGWLab(t, gwHTTP+"kind: HTTPRoute\nmetadata: {name: r}\nspec: {parentRefs: [{name: gw}], hostnames: [a.test], rules: [{backendRefs: [{name: web, port: 80}]}]}")
	g, _, _ := gwCluster(t, l)
	pass(t, g)
	r := httptest.NewRequest("GET", "/state", nil)
	r.Header.Set("X-Aerish-Key", testKey)
	rec := httptest.NewRecorder()
	g.handler().ServeHTTP(rec, r)
	var got struct {
		Objects []stateObject
		Sites   []struct {
			Owner string
			Kind  string `json:"owner_kind"`
		}
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK {
		t.Fatal(rec.Code, err)
	}
	expect(t, "objects", got.Objects, []stateObject{{"Gateway", "a", "gw"}, {"HTTPRoute", "a", "r"}})
	expect(t, "owner", []string{got.Sites[0].Owner, got.Sites[0].Kind}, []string{"a/r", "HTTPRoute"})
}

// ---- Which kinds there are ----------------------------------------------------------------------

type gwAPI struct {
	kinds map[string][]string // by version
	err   error
}

func (a *gwAPI) ServerResourcesForGroupVersion(gv string) (*meta.APIResourceList, error) {
	if a.err != nil {
		return nil, a.err
	}
	_, version, _ := strings.Cut(gv, "/")
	kinds, ok := a.kinds[version]
	if !ok {
		return nil, apierrors.NewNotFound(schema.GroupResource{}, gv)
	}
	list := &meta.APIResourceList{}
	for _, k := range kinds {
		list.APIResources = append(list.APIResources, meta.APIResource{Name: strings.ToLower(k) + "s", Kind: k}, meta.APIResource{Name: strings.ToLower(k) + "s/status", Kind: k})
	}
	return list, nil
}

type gwController struct {
	controller.Controller
	watched int
}

func (c *gwController) Watch(source.TypedSource[reconcile.Request]) error { c.watched++; return nil }

type gwInformers struct {
	cache.Cache
	removed int
}

func (c *gwInformers) RemoveInformer(context.Context, client.Object) error { c.removed++; return nil }

func TestGatewayKindsComeAndGo(t *testing.T) {
	forbidden := map[string]bool{}
	direct := fake.NewClientBuilder().WithScheme(newScheme()).WithInterceptorFuncs(interceptor.Funcs{List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
		if kind := strings.TrimSuffix(fmt.Sprintf("%T", list)[strings.LastIndex(fmt.Sprintf("%T", list), ".")+1:], "List"); forbidden[kind] {
			return apierrors.NewForbidden(schema.GroupResource{}, "", nil)
		}
		return c.List(ctx, list, opts...)
	}}).Build()
	api, c, from := &gwAPI{}, &gwController{}, &gwInformers{}
	g := &gateway{direct: direct}
	w := &gatewayWatcher{g: g, api: api, direct: direct, c: c, from: from, kinds: watchedKinds(), told: map[string]bool{}, woken: make(chan event.TypedGenericEvent[string], 1)}
	look := func(what string, want ...string) {
		t.Helper()
		if err := w.look(context.Background()); err != nil {
			t.Fatal(err)
		}
		got := []string{}
		if k := g.kinds.Load(); k != nil {
			for name := range k.has {
				got = append(got, name)
			}
		}
		slices.Sort(got)
		expect(t, what, got, append([]string{}, want...))
	}
	look("nothing installed")
	api.kinds = map[string][]string{"v1": {kindClass, kindGW}}
	look("not enough")
	api.kinds["v1"], api.kinds["v1beta1"] = []string{kindClass, kindGW, kindHTTP}, []string{kindGW, kindGrant}
	look("an old version", kindGW, kindClass, kindHTTP, kindSpaces, kindGrantBeta)
	expect(t, "watched", c.watched, 5)
	look("the same again", kindGW, kindClass, kindHTTP, kindSpaces, kindGrantBeta)
	expect(t, "watched once", c.watched, 5)
	forbidden[kindGRPC] = true
	api.kinds["v1"] = []string{kindClass, kindGW, kindHTTP, kindGRPC, kindGrant, "TCPRoute"}
	look("a newer version", kindGW, kindClass, kindHTTP, kindSpaces, kindGrant)
	expect(t, "removed", from.removed, 1)
	delete(forbidden, kindGRPC)
	look("allowed now", kindGRPC, kindGW, kindClass, kindHTTP, kindSpaces, kindGrant)
	api.err = errors.New("no answer")
	if err := w.look(context.Background()); err == nil {
		t.Error("no error")
	}
	expect(t, "nothing changes without an answer", len(g.kinds.Load().has), 6)
	api.err, api.kinds = nil, nil
	look("uninstalled")
	expect(t, "all removed", from.removed, 7)
}

func TestSchemeKnowsTheGatewayAPI(t *testing.T) {
	s := newScheme()
	for _, k := range watchedKinds() {
		for _, o := range []runtime.Object{k.object(), k.list()} {
			if kinds, _, err := s.ObjectKinds(o); err != nil || len(kinds) != 1 {
				t.Errorf("%T: %v %v", o, kinds, err)
			}
		}
	}
}

// The example that comes with the chart is what people copy first.
func TestGatewayExample(t *testing.T) {
	raw, err := os.ReadFile("../examples/gateway-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	l := newGWLab(t, "")
	l.gateways.classes = nil
	l.apply(string(raw))
	l.certificate("shop", "shop-tls", "shop.example.com")
	l.service("shop", "shop-web", "10.0.2.1").service("shop", "shop-api", "10.0.2.2").service("shop", "shop-api-next", "10.0.2.3")
	for _, name := range []string{"shop-api", "shop-api-next"} {
		l.services[types.NamespacedName{Namespace: "shop", Name: name}].Spec.Ports[0].Port = 8080
	}
	tr := l.run()
	for url, want := range map[string]string{
		"http://shop.example.com/api/1": "301 https://:0", "https://shop.example.com/": "http://10.0.2.1",
		"https://shop.example.com/api/1": "9*http://10.0.2.2 1*http://10.0.2.3",
	} {
		expect(t, url, gwAnswer(tr, gwAsk{url: url}), want)
	}
	expect(t, "mode", siteOf(t, tr, "shop.example.com")["mode"], "block")
	expect(t, "notes", reasons(tr), []string{})
}

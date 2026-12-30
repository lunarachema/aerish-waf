package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	networking "k8s.io/api/networking/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
)

var testStart = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// lab builds a cluster. Every Ingress is a second younger than the one before.
type lab struct {
	snapshot
	options
}

func newLab() *lab {
	return &lab{options: options{crossNamespace: true, now: testStart}, snapshot: snapshot{
		services: map[types.NamespacedName]*core.Service{}, secrets: map[types.NamespacedName]*core.Secret{},
		slices: map[types.NamespacedName][]*discovery.EndpointSlice{},
	}}
}

// service: port 80 (name http), pods listen on 8080.
func (l *lab) service(ns, name string, ready ...string) *lab {
	id := types.NamespacedName{Namespace: ns, Name: name}
	l.services[id] = &core.Service{ObjectMeta: meta.ObjectMeta{Namespace: ns, Name: name}, Spec: core.ServiceSpec{Ports: []core.ServicePort{{Name: "http", Port: 80}}}}
	portName, port := "http", int32(8080)
	slice := &discovery.EndpointSlice{AddressType: discovery.AddressTypeIPv4, Ports: []discovery.EndpointPort{{Name: &portName, Port: &port}}}
	yes := true
	for _, ip := range ready {
		slice.Endpoints = append(slice.Endpoints, discovery.Endpoint{Addresses: []string{ip}, Conditions: discovery.EndpointConditions{Ready: &yes}})
	}
	l.slices[id] = append(l.slices[id], slice)
	return l
}

// ingress takes paths as "host/path=service", with "=" before the host for Exact.
func (l *lab) ingress(ns, name string, annotations map[string]string, paths ...string) *networking.Ingress {
	ing := &networking.Ingress{ObjectMeta: meta.ObjectMeta{
		Namespace: ns, Name: name, UID: types.UID(ns + name), Annotations: annotations,
		CreationTimestamp: meta.NewTime(testStart.Add(time.Duration(len(l.ingresses)) * time.Second)),
	}}
	for _, p := range paths {
		kind := networking.PathTypePrefix
		if rest, ok := strings.CutPrefix(p, "="); ok {
			kind, p = networking.PathTypeExact, rest
		}
		where, svc, _ := strings.Cut(p, "=")
		i := strings.IndexByte(where, '/')
		ing.Spec.Rules = append(ing.Spec.Rules, networking.IngressRule{Host: where[:i], IngressRuleValue: networking.IngressRuleValue{
			HTTP: &networking.HTTPIngressRuleValue{Paths: []networking.HTTPIngressPath{{Path: where[i:], PathType: &kind, Backend: backend(svc)}}},
		}})
	}
	l.ingresses = append(l.ingresses, ing)
	return ing
}

func backend(svc string) networking.IngressBackend {
	return networking.IngressBackend{Service: &networking.IngressServiceBackend{Name: svc, Port: networking.ServiceBackendPort{Number: 80}}}
}

func (l *lab) policy(ns, name, settings string, targets ...string) *WafPolicy {
	p := &WafPolicy{ObjectMeta: meta.ObjectMeta{Namespace: ns, Name: name, CreationTimestamp: meta.NewTime(testStart.Add(time.Duration(len(l.snapshot.policies)) * time.Second))}}
	p.Spec.Settings = runtime.RawExtension{Raw: []byte(settings)}
	for _, t := range targets {
		p.Spec.TargetRefs = append(p.Spec.TargetRefs, TargetRef{Kind: "Ingress", Name: t})
	}
	l.snapshot.policies = append(l.snapshot.policies, p)
	return p
}

func (l *lab) run() translation { return translate(l.snapshot, l.options) }

func siteOf(t *testing.T, tr translation, host string) map[string]any {
	t.Helper()
	for _, s := range tr.sites {
		if s["domain"] == host {
			return s
		}
	}
	t.Fatalf("no site %s in %v", host, tr.sites)
	return nil
}

// lines describes the routes as "match path -> origins".
func lines(s map[string]any) []string {
	var out []string
	for _, r := range s["routes"].([]engineRoute) {
		var to []string
		for _, o := range r.Origins {
			to = append(to, o.Scheme+"://"+o.Host+":"+o.Port)
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %s -> %s", r.Match, r.Path, strings.Join(to, " "))))
	}
	return out
}

func expect(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s:\n got %v\nwant %v", what, got, want)
	}
}

func reasons(tr translation) []string {
	out := []string{}
	for _, n := range tr.notes {
		out = append(out, nameOf(n.about)+" "+n.reason)
	}
	return out
}

func TestMostSpecificRouteFirst(t *testing.T) {
	l := newLab().service("a", "web", "10.0.0.2", "10.0.0.1").service("a", "api", "10.0.0.3").service("a", "empty")
	l.ingress("a", "main", nil, "Shop.test/=web", "shop.test/api/=api", "=shop.test/api=web", "shop.test/api/v2=empty")
	tr := l.run()
	s := siteOf(t, tr, "shop.test")
	expect(t, "routes", lines(s), []string{
		"exact /api -> http://10.0.0.1:8080 http://10.0.0.2:8080",
		"prefix /api/v2 ->",
		"prefix /api -> http://10.0.0.3:8080",
		"prefix / -> http://10.0.0.1:8080 http://10.0.0.2:8080",
	})
	expect(t, "settings", []any{s["mode"], s["policy"], s["redirect"], s["tls"]}, []any{"monitor", "standard", false, "off"})
	expect(t, "notes", reasons(tr), []string{})
}

func TestEndpoints(t *testing.T) {
	l := newLab().service("a", "web")
	id := types.NamespacedName{Namespace: "a", Name: "web"}
	yes, no := true, false
	slice := l.slices[id][0]
	slice.Endpoints = []discovery.Endpoint{
		{Addresses: []string{"10.0.0.1"}, Conditions: discovery.EndpointConditions{Ready: &no, Serving: &yes, Terminating: &yes}},
		{Addresses: []string{"10.0.0.2"}, Conditions: discovery.EndpointConditions{Ready: &no, Serving: &no}},
	}
	l.ingress("a", "main", nil, "a.test/=web")
	expect(t, "only a pod that is leaving", lines(siteOf(t, l.run(), "a.test")), []string{"prefix / -> http://10.0.0.1:8080"})
	slice.Endpoints = append(slice.Endpoints, discovery.Endpoint{Addresses: []string{"10.0.0.3"}})
	expect(t, "a ready one too", lines(siteOf(t, l.run(), "a.test")), []string{"prefix / -> http://10.0.0.3:8080"})

	l.ingress("a", "wrong", nil, "b.test/=missing")
	l.ingresses[0].Spec.Rules[0].HTTP.Paths[0].Backend.Service.Port.Number = 81
	tr := l.run()
	expect(t, "wrong port", lines(siteOf(t, tr, "a.test")), []string{"prefix / ->"})
	expect(t, "notes", reasons(tr), []string{"a/main ServicePortNotFound", "a/wrong ServiceNotFound"})
}

func TestExternalNames(t *testing.T) {
	l := newLab()
	for name, target := range map[string]string{"far": "app.example.com", "self": "localhost", "loop": "127.0.0.1"} {
		l.services[types.NamespacedName{Namespace: "a", Name: name}] = &core.Service{ObjectMeta: meta.ObjectMeta{Name: name}, Spec: core.ServiceSpec{Type: core.ServiceTypeExternalName, ExternalName: target}}
	}
	l.ingress("a", "main", nil, "far.test/=far", "self.test/=self", "loop.test/=loop")
	expect(t, "not allowed", lines(siteOf(t, l.run(), "far.test")), []string{"prefix / ->"})
	l.externalNames = true
	tr := l.run()
	expect(t, "allowed", lines(siteOf(t, tr, "far.test")), []string{"prefix / -> http://app.example.com:80"})
	expect(t, "this machine", append(lines(siteOf(t, tr, "self.test")), lines(siteOf(t, tr, "loop.test"))...), []string{"prefix / ->", "prefix / ->"})
}

func TestTheOlderIngressWins(t *testing.T) {
	l := newLab().service("a", "one", "10.0.0.1").service("b", "two", "10.0.0.2")
	l.ingress("a", "first", map[string]string{ownPrefix + "mode": "block"}, "a.test/=one")
	l.ingress("b", "second", map[string]string{ownPrefix + "mode": "off"}, "a.test/=two", "a.test/extra=two")
	tr := l.run()
	s := siteOf(t, tr, "a.test")
	expect(t, "routes", lines(s), []string{"prefix /extra -> http://10.0.0.2:8080", "prefix / -> http://10.0.0.1:8080"})
	expect(t, "mode", s["mode"], "block")
	expect(t, "notes", reasons(tr), []string{"b/second PathTaken", "b/second SettingsNotUsed"})
	l.crossNamespace = false
	tr = l.run()
	expect(t, "routes of one namespace", lines(siteOf(t, tr, "a.test")), []string{"prefix / -> http://10.0.0.1:8080"})
	expect(t, "notes of one namespace", reasons(tr), []string{"b/second HostTaken"})
}

func TestCertManagerSolverIsNoOwner(t *testing.T) {
	l := newLab().service("cm", "solver", "10.0.0.9").service("a", "web", "10.0.0.1")
	l.ingress("cm", "solver", nil, "=a.test/.well-known/acme-challenge/tok=solver")
	l.ingress("a", "main", map[string]string{ownPrefix + "mode": "block"}, "a.test/=web")
	expect(t, "mode", siteOf(t, l.run(), "a.test")["mode"], "block")
}

func TestDefaultBackend(t *testing.T) {
	l := newLab().service("a", "web", "10.0.0.1").service("a", "rest", "10.0.0.2")
	b := backend("rest")
	l.ingress("a", "main", nil, "a.test/x=web").Spec.DefaultBackend = &b
	l.ingress("a", "all", nil).Spec.DefaultBackend = &b
	tr := l.run()
	expect(t, "host", lines(siteOf(t, tr, "a.test")), []string{"prefix /x -> http://10.0.0.1:8080", "prefix / -> http://10.0.0.2:8080"})
	expect(t, "every host", lines(siteOf(t, tr, "*")), []string{"prefix / -> http://10.0.0.2:8080"})
}

func TestNginxRewrite(t *testing.T) {
	l := newLab().service("a", "web", "10.0.0.1")
	l.ingress("a", "groups", map[string]string{nginxPrefix + "rewrite-target": "/$2x"}, "a.test/api(/|$)(.*)=web")
	l.ingress("a", "plain", map[string]string{nginxPrefix + "rewrite-target": "/"}, "b.test/a.b=web")
	l.ingress("a", "strip", map[string]string{ownPrefix + "replace-prefix": "/"}, "c.test/api=web")
	l.ingress("a", "bad", map[string]string{nginxPrefix + "use-regex": "true"}, "d.test/(?!x)=web")
	tr := l.run()
	route := func(host string) engineRoute { return siteOf(t, tr, host)["routes"].([]engineRoute)[0] }
	expect(t, "groups", []string{route("a.test").Path, route("a.test").Rewrite}, []string{"(?i)/api(/|$)(.*)", "/${2}x"})
	expect(t, "plain", []string{route("b.test").Path, route("b.test").Rewrite}, []string{`/a\.b(?:/|$)`, "/"})
	expect(t, "strip", *route("c.test").ReplacePrefix, "/")
	expect(t, "bad expression", lines(siteOf(t, tr, "d.test")), []string{"regex " + noPath + " ->"}) // 404 for everything
	expect(t, "notes", reasons(tr), []string{"a/bad InvalidPath"})
}

func TestAnnotations(t *testing.T) {
	l := newLab().service("a", "web", "10.0.0.1")
	l.ingress("a", "main", map[string]string{
		nginxPrefix + "limit-rps": "10", nginxPrefix + "proxy-body-size": "8m", nginxPrefix + "backend-protocol": "HTTPS",
		nginxPrefix + "whitelist-source-range": "10.0.0.0/8, 192.0.2.1", nginxPrefix + "proxy-read-timeout": "120",
		nginxPrefix + "proxy-buffering": "off", nginxPrefix + "server-alias": "www.a.test,*.x.test", nginxPrefix + "force-ssl-redirect": "true",
		ownPrefix + "level": "strict", ownPrefix + "block-countries": "ru, cn", "example.com/other": "x",
	}, "a.test/=web")
	tr := l.run()
	s := siteOf(t, tr, "a.test")
	expect(t, "rate", s["rate_limit"], map[string]any{"enabled": true, "rate": 10, "burst": 50, "key": "ip"})
	expect(t, "body", s["body_limit"], map[string]any{"max_body_size": "8m"})
	expect(t, "level, redirect", []any{s["policy"], s["redirect"]}, []any{"strict", true})
	expect(t, "countries", s["geo_block"], map[string]any{"mode": "block", "countries": []string{"RU", "CN"}})
	r := s["routes"].([]engineRoute)[0]
	expect(t, "addresses", r.AllowIPs, []string{"10.0.0.0/8", "192.0.2.1"})
	expect(t, "origin", []any{r.Origins[0].Scheme, *r.OriginOptions.TLSVerify, r.OriginOptions.ServerName, *r.OriginOptions.ResponseTimeout}, []any{"https", false, "web.a.svc", 120})
	siteOf(t, tr, "www.a.test")
	expect(t, "notes", reasons(tr), []string{"a/main InvalidAnnotation"}) // the wildcard alias
}

func TestAffinity(t *testing.T) {
	for _, c := range []struct {
		annotations map[string]string
		mode        string
		notes       []string
	}{
		{map[string]string{nginxPrefix + "affinity": "cookie", nginxPrefix + "affinity-mode": "persistent", nginxPrefix + "session-cookie-path": "/"}, "cookie", []string{}},
		{map[string]string{nginxPrefix + "affinity": "cookie", nginxPrefix + "session-cookie-name": "route", nginxPrefix + "session-cookie-max-age": "3600"}, "cookie",
			[]string{"a/main UnsupportedAnnotation", "a/main UnsupportedAnnotation"}},
		{map[string]string{nginxPrefix + "affinity": "cookie", ownPrefix + "affinity": "off"}, "off", []string{}},
		{map[string]string{nginxPrefix + "affinity": "ip"}, "", []string{"a/main InvalidAnnotation"}},
		{nil, "", []string{}},
	} {
		l := newLab().service("a", "web", "10.0.0.1", "10.0.0.2")
		l.ingress("a", "main", c.annotations, "a.test/=web")
		tr := l.run()
		mode := ""
		if s := siteOf(t, tr, "a.test")["routes"].([]engineRoute)[0].Sticky; s != nil {
			mode = s.Mode
		}
		expect(t, fmt.Sprint(c.annotations), []any{mode, reasons(tr)}, []any{c.mode, c.notes})
	}
}

// A setting that protects an application must never disappear silently.
func TestUnsupportedProtectionClosesTheIngress(t *testing.T) {
	for _, name := range []string{"auth-type", "auth-url", "auth-tls-secret", "configuration-snippet", "server-snippet"} {
		annotations := map[string]string{nginxPrefix + name: "x"}
		l := newLab().service("a", "web", "10.0.0.1")
		l.ingress("a", "main", annotations, "a.test/=web")
		tr := l.run()
		expect(t, name, lines(siteOf(t, tr, "a.test")), []string{"prefix / ->"})
		expect(t, name, reasons(tr), []string{"a/main NotServed"})
		annotations[ownPrefix+"ignore-unsupported"] = "true"
		expect(t, name+" ignored", lines(siteOf(t, l.run(), "a.test")), []string{"prefix / -> http://10.0.0.1:8080"})
	}
	l := newLab().service("a", "web", "10.0.0.1")
	l.ingress("a", "typo", map[string]string{ownPrefix + "allow-ips": "10.0.0.0.0/8"}, "a.test/=web")
	r := siteOf(t, l.run(), "a.test")["routes"].([]engineRoute)[0]
	if len(r.AllowIPs) == 0 {
		t.Error("a list with a typing mistake opened the application")
	}
	l.ingress("a", "canary", map[string]string{nginxPrefix + "canary": "true", nginxPrefix + "canary-weight": "10"}, "c.test/=web")
	expect(t, "canary", len(l.run().sites), 1)
}

// What the definition of WafPolicy offers has to arrive, and what does not is said.
func TestHealthCheckOfAPolicy(t *testing.T) {
	for _, c := range []struct {
		settings string
		want     any
		told     string // the settings that have no effect
	}{
		{`{"health_check":{"eject_errors":false}}`, map[string]any{"eject_errors": false}, ""},
		{`{"health_check":{"path":"/up","interval":5,"eject_errors":true},"tls":"off"}`, map[string]any{"eject_errors": true}, "tls, health_check.interval, health_check.path"},
		{`{"health_check":{"path":"/up"}}`, nil, "health_check.path"},
		{`{"health_check":"off"}`, nil, "health_check"},
		{`{"mode":"block"}`, nil, ""},
	} {
		l := newLab().service("a", "web", "10.0.0.1", "10.0.0.2")
		l.ingress("a", "main", nil, "a.test/=web")
		l.policy("a", "one", c.settings, "main")
		tr := l.run()
		expect(t, c.settings, siteOf(t, tr, "a.test")["health_check"], c.want)
		told := ""
		for _, n := range tr.notes {
			_, told, _ = strings.Cut(strings.TrimSuffix(n.message, "."), "decides them: ")
		}
		expect(t, "told about "+c.settings, told, c.told)
	}
	for name, value := range map[string]string{"POD_NAMESPACE": "a", "POD_NAME": "b", "SITE_DEFAULTS": `{"mode":"block","domain":"x.test","health_check":{"path":"/up","eject_errors":false}}`} {
		t.Setenv(name, value)
	}
	cfg, err := readConfig()
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "defaults", cfg.options.defaults, map[string]any{"mode": "block", "health_check": map[string]any{"eject_errors": false}})
}

func TestPolicies(t *testing.T) {
	l := newLab().service("a", "web", "10.0.0.1")
	l.defaults = map[string]any{"mode": "block", "conn_limit": 5}
	l.ingress("a", "main", map[string]string{ownPrefix + "mode": "monitor", ownPrefix + "level": "basic"}, "a.test/=web")
	l.policy("a", "one", `{"mode":"off","domain":"evil.test","routes":[]}`, "main")
	l.policy("a", "two", `{"mode":"block","geo_block":{"mode":"off"}}`, "main")
	l.policy("b", "foreign", `{"mode":"off"}`, "main")
	l.policy("a", "none", `{}`)
	tr := l.run()
	s := siteOf(t, tr, "a.test")
	expect(t, "settings", []any{s["mode"], s["policy"], s["conn_limit"], s["geo_block"]}, []any{"off", "basic", 5, map[string]any{"mode": "off"}})
	expect(t, "routes", lines(s), []string{"prefix / -> http://10.0.0.1:8080"})
	for name, ok := range map[string]bool{"a/one": true, "a/two": true, "b/foreign": false, "a/none": false} {
		ns, n, _ := strings.Cut(name, "/")
		if problem := tr.policies[types.NamespacedName{Namespace: ns, Name: n}]; (problem == "") != ok {
			t.Errorf("%s: %q", name, problem)
		}
	}
	expect(t, "notes", reasons(tr), []string{"a/one UnsupportedField", "a/two SettingTaken", "a/main SettingTaken"})
	status := &engineStatus{}
	status.Config.SiteErrors = []engineSiteError{{Domain: "a.test", Error: "bad rule", Serving: "none", Ingress: true}}
	addEngineNotes(&tr, status)
	if p := tr.policies[types.NamespacedName{Namespace: "a", Name: "one"}]; !strings.Contains(p, "bad rule") {
		t.Errorf("the policy does not hear of the engine: %q", p)
	}
}

func TestCertificates(t *testing.T) {
	good, err := selfSigned(testStart)
	if err != nil {
		t.Fatal(err)
	}
	l := newLab().service("a", "web", "10.0.0.1")
	l.secrets[types.NamespacedName{Namespace: "a", Name: "good"}] = &core.Secret{Data: map[string][]byte{"tls.crt": good.chain, "tls.key": good.key}}
	l.secrets[types.NamespacedName{Namespace: "a", Name: "bad"}] = &core.Secret{Data: map[string][]byte{"tls.crt": good.chain, "tls.key": []byte("x")}}
	l.ingress("a", "wild", nil, "*.a.test/=web").Spec.TLS = []networking.IngressTLS{{Hosts: []string{"*.a.test"}, SecretName: "good"}}
	l.ingress("a", "bad", nil, "b.test/=web").Spec.TLS = []networking.IngressTLS{{SecretName: "bad"}}
	l.ingress("a", "none", map[string]string{ownPrefix + "ssl-redirect": "false"}, "c.test/=web").Spec.TLS = []networking.IngressTLS{{Hosts: []string{"c.test"}}}
	l.ingress("a", "other", nil, "d.test/=web").Spec.TLS = []networking.IngressTLS{{Hosts: []string{"x.test"}, SecretName: "good"}}
	tr := l.run()
	expect(t, "folders", len(tr.certs), 1)
	expect(t, "wildcard folder", string(tr.certs["_.a.test"].chain), string(good.chain))
	for host, want := range map[string]bool{"*.a.test": true, "b.test": true, "c.test": false, "d.test": false} {
		expect(t, "redirect "+host, siteOf(t, tr, host)["redirect"], want)
	}
	expect(t, "notes", reasons(tr), []string{"a/wild CertificateProblem", "a/bad CertificateNotUsable"})
	for _, key := range []string{"secret/a/good", "secret/a/bad", "service/a/web"} {
		if !tr.uses[key] {
			t.Errorf("a change of %s would not be noticed", key)
		}
	}
}

func TestSameInputSameBytes(t *testing.T) {
	l := newLab().service("a", "web", "10.0.0.3", "10.0.0.1", "10.0.0.2").service("a", "api", "10.0.0.4")
	for i := range 20 {
		l.ingress("a", fmt.Sprint("i", i), map[string]string{ownPrefix + "mode": "block"}, fmt.Sprintf("h%d.test/=web", i%7), fmt.Sprintf("h%d.test/api%d=api", i%7, i))
	}
	l.policy("a", "p", `{"rate_limit":{"enabled":true,"rate":5},"geo_block":{"mode":"off"},"conn_limit":4}`, "i1", "i2")
	first, _ := json.Marshal(l.run().sites)
	for range 20 {
		if again, _ := json.Marshal(l.run().sites); string(again) != string(first) {
			t.Fatal("another result for the same cluster")
		}
	}
}

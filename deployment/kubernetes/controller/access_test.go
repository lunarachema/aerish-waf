package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
)

// Only the form counts here; the engine checks the passwords.
const (
	accessBcrypt = "$2y$05$c4WoMPo3SXsafkva.HHa6uXQZWr7oboPiC2bT/r7q1BB8I2s0BRqC"
	accessSHA    = "{SHA}qUqP5cyxm6YcTAhz05Hph5gvu9M="
	accessApr1   = "$apr1$abcdefgh$0123456789012345678901"
)

func (l *lab) accessSecret(ns, name string, data map[string]string) *lab {
	if l.access.secrets == nil {
		l.access.secrets = map[types.NamespacedName]*core.Secret{}
	}
	s := &core.Secret{ObjectMeta: meta.ObjectMeta{Namespace: ns, Name: name}, Data: map[string][]byte{}}
	for k, v := range data {
		s.Data[k] = []byte(v)
	}
	l.access.secrets[types.NamespacedName{Namespace: ns, Name: name}] = s
	return l
}

func accessRoute(t *testing.T, tr translation, host string) engineRoute {
	t.Helper()
	return siteOf(t, tr, host)["routes"].([]engineRoute)[0]
}

// accessLab has one Ingress a/main for a.test with these annotations of ingress-nginx.
func accessLab(annotations map[string]string) *lab {
	l := newLab().service("a", "web", "10.0.0.1")
	full := map[string]string{}
	for k, v := range annotations {
		if !strings.Contains(k, "/") {
			k = nginxPrefix + k
		}
		full[k] = v
	}
	l.ingress("a", "main", full, "a.test/=web")
	return l
}

func TestBasicSignIn(t *testing.T) {
	file := "# staff\nana:" + accessBcrypt + "\r\n\nbudi:" + accessSHA + ":a comment\nana:" + accessApr1 + "\n"
	basic := map[string]string{"auth-type": "basic", "auth-secret": "staff", "auth-realm": "Staff only"}
	l := accessLab(basic).accessSecret("a", "staff", map[string]string{"auth": file})
	tr := l.run()
	want := &engineBasic{Realm: "Staff only", Users: []engineUser{{"ana", accessBcrypt}, {"budi", accessSHA}}}
	expect(t, "htpasswd file", accessRoute(t, tr, "a.test").Auth.Basic, want)
	expect(t, "notes", reasons(tr), []string{})

	basic["auth-secret-type"], basic["auth-secret"] = "auth-map", "a/staff"
	l = accessLab(basic).accessSecret("a", "staff", map[string]string{"budi": accessSHA, "ana": accessBcrypt + "\n", "eko": "plain text"})
	tr = l.run()
	expect(t, "one key for each user", accessRoute(t, tr, "a.test").Auth.Basic, want)
	expect(t, "notes", reasons(tr), []string{"a/main PasswordNotUsable"})
	if text := tr.notes[0].message; strings.Contains(text, "plain") || strings.Contains(text, "eko") {
		t.Errorf("the content of a Secret is in an event: %s", text)
	}
}

// Whatever is wrong with a sign-in, the path must be closed and its owner must hear of it.
func TestBrokenSignInStaysClosed(t *testing.T) {
	good := map[string]string{"auth": "ana:" + accessBcrypt}
	basic := func(more ...string) map[string]string {
		out := map[string]string{"auth-type": "basic", "auth-secret": "staff"}
		for i := 0; i < len(more); i += 2 {
			out[more[i]] = more[i+1]
		}
		return out
	}
	for name, c := range map[string]struct {
		annotations map[string]string
		secret      map[string]string // nil = there is none
	}{
		"no Secret":            {basic(), nil},
		"empty Secret":         {basic(), map[string]string{}},
		"another key":          {basic(), map[string]string{"passwords": good["auth"]}},
		"plain passwords":      {basic(), map[string]string{"auth": "ana:secret\nbudi"}},
		"too slow":             {basic(), map[string]string{"auth": "ana:" + strings.Replace(accessBcrypt, "$05$", "$31$", 1)}},
		"file read as map":     {basic("auth-secret-type", "auth-map"), good},
		"unknown kind":         {basic("auth-secret-type", "auth-fil"), good},
		"another namespace":    {basic("auth-secret", "b/staff"), good},
		"typing mistake":       {basic("auth-type", "basci"), good},
		"digest":               {basic("auth-type", "digest"), good},
		"empty type":           {basic("auth-type", ""), good},
		"no type":              {map[string]string{"auth-secret": "staff"}, good},
		"no name":              {map[string]string{"auth-type": "basic"}, good},
		"only a realm":         {map[string]string{"auth-realm": "x"}, good},
		"own unknown one":      {map[string]string{ownPrefix + "auth-tls-secret": "x"}, good},
		"satisfy":              {basic("satisfy", "some"), good},
		"any and addresses":    {basic("satisfy", "any", "whitelist-source-range", "10.0.0.0/8"), good},
		"no url":               {map[string]string{"auth-signin": "https://login.test/"}, good},
		"no web address":       {map[string]string{"auth-url": "ftp://auth.test/"}, good},
		"this machine":         {map[string]string{"auth-url": "http://127.0.0.1:9180/reload"}, good},
		"this machine, short":  {map[string]string{"auth-url": "http://127.1/"}, good},
		"this machine, IPv6":   {map[string]string{"auth-url": "http://[::1]:9180/"}, good},
		"the node":             {map[string]string{"auth-url": "http://169.254.169.254/latest"}, good},
		"unknown variable":     {map[string]string{"auth-url": "http://$backend/"}, good},
		"the visitor chooses":  {map[string]string{"auth-url": "http://$http_host/"}, good},
		"method":               {map[string]string{"auth-url": "http://auth.test/", "auth-method": "FETCH"}, good},
		"header":               {map[string]string{"auth-url": "http://auth.test/", "auth-response-headers": "X User"}, good},
		"header of the WAF":    {map[string]string{"auth-url": "http://auth.test/", "auth-response-headers": "X-Aerish-Key"}, good},
		"headers of ConfigMap": {map[string]string{"auth-url": "http://auth.test/", "auth-proxy-set-headers": "x"}, good},
		"snippet":              {map[string]string{"auth-url": "http://auth.test/", "auth-snippet": "x"}, good},
		"one of two":           {basic("auth-url", "nothing"), good},
	} {
		l := accessLab(c.annotations)
		if c.secret != nil {
			l.accessSecret("a", "staff", c.secret).accessSecret("b", "staff", c.secret)
		}
		tr := l.run()
		r := accessRoute(t, tr, "a.test")
		if closed := r.Auth != nil && r.Auth.Closed != ""; !closed && len(r.Origins) > 0 {
			t.Errorf("%s: open", name)
		}
		if len(tr.notes) == 0 {
			t.Errorf("%s: nobody hears of it", name)
		}
		for _, n := range tr.notes {
			if strings.Contains(n.message, accessBcrypt) || strings.Contains(n.message, "ana") {
				t.Errorf("%s: the content of a Secret is in an event: %s", name, n.message)
			}
		}
	}
}

// ignore-unsupported is for what this program does not have, not for typing mistakes.
func TestIgnoreUnsupportedOpensNoMistake(t *testing.T) {
	ignore := ownPrefix + "ignore-unsupported"
	r := accessRoute(t, accessLab(map[string]string{"auth-type": "basci", "auth-secret": "x", ignore: "true"}).run(), "a.test")
	if r.Auth == nil || r.Auth.Closed == "" {
		t.Error("a typing mistake opened the application")
	}
	r = accessRoute(t, accessLab(map[string]string{"auth-type": "digest", "auth-secret": "x", ignore: "true"}).run(), "a.test")
	expect(t, "digest", r.Auth, (*engineAuth)(nil))
	r = accessRoute(t, accessLab(map[string]string{"auth-url": "http://auth.test/", "auth-snippet": "x", ignore: "true"}).run(), "a.test")
	expect(t, "the part that works stays", r.Auth.External.URL, "http://auth.test/")
}

func TestExternalSignIn(t *testing.T) {
	l := accessLab(map[string]string{
		"auth-url": "https://$host/oauth2/auth", "auth-signin": "https://$host/oauth2/start?rd=$escaped_request_uri", "auth-method": "head",
		"auth-response-headers": "X-Auth-User, X-Auth-Email", "auth-always-set-cookie": "true", "auth-signin-redirect-param": "next",
		"auth-cache-key": "$cookie_x", "auth-cache-duration": "200 5m", "auth-keepalive": "10", ownPrefix + "auth-url-tls-verify": "false",
	})
	tr := l.run()
	no := false
	expect(t, "all of it", accessRoute(t, tr, "a.test").Auth, &engineAuth{External: &engineExternalAuth{
		URL: "https://$host/oauth2/auth", Signin: "https://$host/oauth2/start?rd=$escaped_request_uri", SigninParam: "next", Method: "HEAD",
		ResponseHeaders: []string{"X-Auth-User", "X-Auth-Email"}, AlwaysSetCookie: true, TLSVerify: &no,
	}})
	expect(t, "notes", reasons(tr), []string{})

	for _, bad := range []string{"javascript:alert(1)", "https://login.test/$backend", "//login.test/", "https://$request_uri"} {
		tr = accessLab(map[string]string{"auth-url": "http://auth.test/", "auth-signin": bad}).run()
		expect(t, "sign-in page "+bad, accessRoute(t, tr, "a.test").Auth, &engineAuth{External: &engineExternalAuth{URL: "http://auth.test/"}})
		expect(t, "notes "+bad, reasons(tr), []string{"a/main InvalidAnnotation"})
	}
	for _, good := range []string{"/login", "$scheme://$http_host/login", "https://login.test/?rd=$scheme://$host$request_uri", "https://login.test$request_uri"} {
		if _, problem := exampleAddress(good, true); problem != "" {
			t.Errorf("%s %s", good, problem)
		}
	}

	l = newLab().service("a", "web", "10.0.0.1")
	l.ingress("a", "wild", map[string]string{nginxPrefix + "auth-url": "https://$host/auth"}, "*.a.test/=web")
	expect(t, "a wildcard cannot be asked", reasons(l.run()), []string{"a/wild SignInClosed"})
}

func TestSatisfy(t *testing.T) {
	both := map[string]string{"auth-type": "basic", "auth-secret": "staff", "auth-url": "http://auth.test/"}
	for value, any := range map[string]bool{"": false, "all": false, "any": true} {
		if delete(both, "satisfy"); value != "" {
			both["satisfy"] = value
		}
		r := accessRoute(t, accessLab(both).accessSecret("a", "staff", map[string]string{"auth": "ana:" + accessSHA}).run(), "a.test")
		expect(t, "satisfy "+value, []bool{r.Auth.Any, r.Auth.Basic != nil, r.Auth.External != nil}, []bool{any, true, true})
	}
	tr := accessLab(map[string]string{"satisfy": "any", "whitelist-source-range": "10.0.0.0/8"}).run()
	expect(t, "nothing but addresses", accessRoute(t, tr, "a.test").AllowIPs, []string{"10.0.0.0/8"})
	expect(t, "notes", reasons(tr), []string{})
}

func TestOwnAnnotationsWin(t *testing.T) {
	r := accessRoute(t, accessLab(map[string]string{
		"auth-type": "digest", ownPrefix + "auth-type": "basic", "auth-secret": "x", ownPrefix + "auth-secret": "staff",
		"enable-cors": "true", ownPrefix + "enable-cors": "false",
	}).accessSecret("a", "staff", map[string]string{"auth": "ana:" + accessSHA}).run(), "a.test")
	expect(t, "users", r.Auth.Basic.Users, []engineUser{{"ana", accessSHA}})
	expect(t, "cors", r.CORS, (*engineCORS)(nil))
}

func TestCORSAnnotations(t *testing.T) {
	age := func(n int) *int { return &n }
	methods, headers := []string{"GET", "PUT", "POST", "DELETE", "PATCH", "OPTIONS"}, corsHeaders
	for name, c := range map[string]struct {
		annotations map[string]string
		want        *engineCORS
		notes       []string
	}{
		"off":           {map[string]string{"enable-cors": "false", "cors-allow-origin": "x"}, nil, nil},
		"not switched":  {map[string]string{"cors-allow-origin": "https://b.test"}, nil, []string{"a/main InvalidAnnotation"}},
		"no true":       {map[string]string{"enable-cors": "yes"}, nil, []string{"a/main InvalidAnnotation"}},
		"every site":    {map[string]string{"enable-cors": "true"}, &engineCORS{Origins: []string{"*"}, Methods: methods, Headers: headers, MaxAge: age(1728000)}, []string{"a/main CredentialsNotAllowed"}},
		"without login": {map[string]string{"enable-cors": "true", "cors-allow-credentials": "false"}, &engineCORS{Origins: []string{"*"}, Methods: methods, Headers: headers, MaxAge: age(1728000)}, nil},
		"named": {map[string]string{"enable-cors": "true", "cors-allow-origin": "https://b.test, http://*.c.test:8080", "cors-allow-methods": "get,put", "cors-allow-headers": "X-A", "cors-expose-headers": "X-B", "cors-max-age": "60"},
			&engineCORS{Origins: []string{"https://b.test", "http://*.c.test:8080"}, Methods: []string{"GET", "PUT"}, Headers: []string{"X-A"}, Expose: []string{"X-B"}, Credentials: true, MaxAge: age(60)}, nil},
		"nobody is left": {map[string]string{"enable-cors": "true", "cors-allow-origin": "b.test, https://*"}, &engineCORS{Origins: []string{}, Methods: methods, Headers: headers, Credentials: true, MaxAge: age(1728000)}, []string{"a/main InvalidCORS", "a/main InvalidCORS"}},
		"mistake in it":  {map[string]string{"enable-cors": "true", "cors-allow-origin": "https://b.test", "cors-allow-credentials": "ture"}, &engineCORS{Origins: []string{"https://b.test"}, Methods: methods, Headers: headers, MaxAge: age(1728000)}, []string{"a/main InvalidAnnotation"}},
	} {
		tr := accessLab(c.annotations).run()
		expect(t, name, accessRoute(t, tr, "a.test").CORS, c.want)
		expect(t, name+" notes", reasons(tr), append([]string{}, c.notes...))
	}
}

func TestBackendProtocol(t *testing.T) {
	for name, c := range map[string]struct {
		annotation, service, scheme string
		grpc, tls                   bool
	}{
		"nothing": {"", "", "http", false, false}, "gRPC": {"GRPC", "", "h2c", true, false}, "gRPC with TLS": {"grpcs", "", "h2", true, true},
		"Service h2c": {"", "kubernetes.io/h2c", "h2c", false, false}, "Service https": {"", "HTTPS", "https", false, true}, "Service grpc": {"", "grpc", "h2c", true, false},
		"Service ws": {"", "kubernetes.io/ws", "http", false, false}, "unknown": {"", "example.com/x", "http", false, false},
		"the annotation wins": {"HTTP", "https", "http", false, false},
	} {
		l := accessLab(map[string]string{"proxy-ssl-verify": "on"})
		if c.annotation != "" {
			l.ingresses[0].Annotations[nginxPrefix+"backend-protocol"] = c.annotation
		}
		if c.service != "" {
			l.services[types.NamespacedName{Namespace: "a", Name: "web"}].Spec.Ports[0].AppProtocol = &c.service
		}
		r := accessRoute(t, l.run(), "a.test")
		expect(t, name, []any{r.Origins[0].Scheme, r.GRPC, r.OriginOptions.TLSVerify != nil && *r.OriginOptions.TLSVerify}, []any{c.scheme, c.grpc, c.tls})
	}
	tr := accessLab(map[string]string{"backend-protocol": "FCGI"}).run()
	expect(t, "not supported", append(lines(siteOf(t, tr, "a.test")), reasons(tr)...), []string{"prefix / ->", "a/main NotServed"})
}

// The one who issues a certificate has no password, and nothing else may slip through.
func TestChallengesNeedNoSignIn(t *testing.T) {
	annotations := map[string]string{"auth-url": "http://auth.test/"}
	l := accessLab(annotations)
	main := l.ingresses[0]
	l.ingress("a", "solver", main.Annotations, "=a.test/.well-known/acme-challenge/tok-_9=web", "a.test/.well-known/acme-challenge=web", "a.test/.well-known=web")
	main.Annotations[nginxPrefix+"rewrite-target"] = "/"
	l.ingress("a", "regex", map[string]string{nginxPrefix + "auth-url": "http://auth.test/", nginxPrefix + "use-regex": "true"},
		"b.test/.well-known/acme-challenge/tok=web", "b.test/.well-known/acme-challenge/|/admin=web", "b.test/.well-known/acme-challenge/.*=web")
	l.policy("a", "p", `{}`, "solver").Spec.Auth = &PolicyAuth{External: &PolicyExternal{URL: "http://other.test/"}}
	tr := l.run()
	open := map[string]bool{}
	for _, host := range []string{"a.test", "b.test"} {
		for _, r := range siteOf(t, tr, host)["routes"].([]engineRoute) {
			open[r.Path] = r.Auth == nil
		}
	}
	expect(t, "open paths", open, map[string]bool{
		"(?:/|$)": false, "(?i)/.well-known/acme-challenge/|/admin": false, "(?i)/.well-known/acme-challenge/.*": false,
		`/\.well-known/acme-challenge/tok-_9$`: true, `/\.well-known/acme-challenge(?:/|$)`: true, `/\.well-known(?:/|$)`: false, "(?i)/.well-known/acme-challenge/tok": true,
	})
}

func TestPolicyAccess(t *testing.T) {
	l := accessLab(map[string]string{"auth-url": "http://annotation.test/", "enable-cors": "true"}).accessSecret("a", "staff", map[string]string{"auth": "ana:" + accessSHA})
	l.policy("a", "one", `{"mode":"block"}`, "main").Spec.Auth = &PolicyAuth{Basic: &PolicyBasic{SecretName: "staff"}, Satisfy: "any"}
	two := l.policy("a", "two", `{}`, "main")
	two.Spec.Auth = &PolicyAuth{External: &PolicyExternal{URL: "http://two.test/"}}
	two.Spec.CORS = &PolicyCORS{AllowOrigins: []string{"https://b.test"}, AllowCredentials: true}
	tr := l.run()
	r := accessRoute(t, tr, "a.test")
	expect(t, "the oldest policy counts", r.Auth, &engineAuth{Basic: &engineBasic{Users: []engineUser{{"ana", accessSHA}}}})
	expect(t, "cors", []any{r.CORS.Origins, r.CORS.Credentials}, []any{[]string{"https://b.test"}, true})
	expect(t, "notes", reasons(tr), []string{"a/main CredentialsNotAllowed", "a/two SettingTaken"})
	expect(t, "status", tr.policies, map[types.NamespacedName]string{{Namespace: "a", Name: "one"}: "", {Namespace: "a", Name: "two"}: ""})

	delete(l.access.secrets, types.NamespacedName{Namespace: "a", Name: "staff"})
	tr = l.run()
	if r = accessRoute(t, tr, "a.test"); r.Auth.Closed == "" || r.Auth.Basic != nil {
		t.Errorf("open without the Secret: %+v", r.Auth)
	}
	if p := tr.policies[types.NamespacedName{Namespace: "a", Name: "one"}]; !strings.Contains(p, "The Secret staff does not exist") {
		t.Errorf("status %q", p)
	}
	l = accessLab(nil)
	l.policy("a", "empty", `[]`, "main").Spec.Auth = &PolicyAuth{}
	tr = l.run()
	if r = accessRoute(t, tr, "a.test"); r.Auth == nil || r.Auth.Closed == "" {
		t.Error("a policy without a usable sign-in opened the path")
	}
}

func TestTargetGroups(t *testing.T) {
	for group, good := range map[string]bool{"": true, networking.GroupName: true, "gateway.networking.k8s.io": false, "extensions": false} {
		l := accessLab(nil)
		p := l.policy("a", "p", `{"mode":"block"}`, "main")
		p.Spec.TargetRefs[0].Group = group
		tr := l.run()
		if found := siteOf(t, tr, "a.test")["mode"] == "block"; found != good || (tr.policies[client.ObjectKeyFromObject(p)] == "") != good {
			t.Errorf("group %q: found %v, status %q", group, found, tr.policies[client.ObjectKeyFromObject(p)])
		}
	}
}

func TestPolicyCopiesAreDeep(t *testing.T) {
	yes, age := true, 5
	p := &WafPolicy{Spec: WafPolicySpec{
		Auth: &PolicyAuth{Basic: &PolicyBasic{SecretName: "s"}, External: &PolicyExternal{URL: "u", RequestHeaders: []string{"a"}, ResponseHeaders: []string{"b"}, TLSVerify: &yes}},
		CORS: &PolicyCORS{AllowOrigins: []string{"a"}, AllowMethods: []string{"b"}, AllowHeaders: []string{"c"}, ExposeHeaders: []string{"d"}, MaxAge: &age},
	}}
	before, _ := json.Marshal(p)
	c := p.DeepCopyObject().(*WafPolicy)
	same, _ := json.Marshal(c)
	expect(t, "copy", string(same), string(before))
	a, o := c.Spec.Auth, c.Spec.CORS
	a.Basic.SecretName, a.External.RequestHeaders[0], a.External.ResponseHeaders[0], *a.External.TLSVerify = "x", "x", "x", false
	o.AllowOrigins[0], o.AllowMethods[0], o.AllowHeaders[0], o.ExposeHeaders[0], *o.MaxAge = "x", "x", "x", "x", 9
	after, _ := json.Marshal(p)
	expect(t, "original", string(after), string(before))
}

// Secrets with passwords are read one by one, seldom, and an API that does not answer
// changes nothing.
func TestReadingPasswords(t *testing.T) {
	var reloads, reads atomic.Int32
	l := newLab()
	ing := l.ingress("a", "main", map[string]string{legacyClass: "aerish", nginxPrefix + "auth-type": "basic", nginxPrefix + "auth-secret": "staff"}, "a.test/=web")
	foreign := l.ingress("a", "foreign", map[string]string{legacyClass: "nginx", nginxPrefix + "auth-secret": "other"}, "b.test/=web")
	secret := &core.Secret{ObjectMeta: meta.ObjectMeta{Namespace: "a", Name: "staff"}, Data: map[string][]byte{"auth": []byte("ana:" + accessSHA)}}
	other := &core.Secret{ObjectMeta: meta.ObjectMeta{Namespace: "a", Name: "other"}}
	g, c := testGateway(t, &reloads, ing, foreign, secret, other)
	now, broken := testStart, true
	g.passwords.now = func() time.Time { return now }
	g.direct = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{Get: func(ctx context.Context, w client.WithWatch, key client.ObjectKey, o client.Object, opts ...client.GetOption) error {
		reads.Add(1)
		if key.Name != "staff" {
			t.Errorf("%s was read, which nothing of ours refers to", key)
		}
		if broken {
			return errors.New("the API is away")
		}
		return w.Get(ctx, key, o, opts...)
	}})
	state := func(after time.Duration, what string, wantReads int32, wants ...string) {
		t.Helper()
		now = now.Add(after)
		reads.Store(0)
		pass(t, g)
		got := read(t, g.cfg.dataDir, ingressFile)
		for _, want := range wants {
			if !strings.Contains(got, want) {
				t.Errorf("%s: no %s in %s", what, want, got)
			}
		}
		expect(t, what+": reads", reads.Load(), wantReads)
	}
	state(0, "the API is away from the start", 1, `"closed":"The Secret staff could not be read yet"`)
	expect(t, "soon again", g.passwords.next(everyPass), passwordsRetry)
	broken = false
	state(6*time.Second, "it answers", 1, accessSHA)
	expect(t, "within a minute", g.passwords.next(everyPass) <= 30*time.Second, true)
	loaded := reloads.Load()
	state(5*time.Second, "another pass", 0, accessSHA)
	broken = true
	state(time.Minute, "away again", 1, accessSHA)
	state(time.Hour, "still away", 1, accessSHA)
	expect(t, "loads while nothing changes", reloads.Load(), loaded)

	broken = false
	secret.Data["auth"] = []byte("ana:" + accessBcrypt)
	secret.ResourceVersion = ""
	if err := c.Update(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	state(40*time.Second, "a new password", 1, accessBcrypt)
	if err := c.Delete(context.Background(), secret); err != nil {
		t.Fatal(err)
	}
	state(40*time.Second, "the Secret is gone", 1, `"closed":"The Secret staff does not exist"`)
}

func TestPasswordsOfPoliciesNeedATargetOfOurs(t *testing.T) {
	l := accessLab(map[string]string{"auth-type": "basic", "auth-secret": "nginx", ownPrefix + "auth-secret": "own"})
	basic := func(name string) *PolicyAuth { return &PolicyAuth{Basic: &PolicyBasic{SecretName: name}} }
	l.policy("a", "used", `{}`, "main").Spec.Auth = basic("used")
	l.policy("a", "unused", `{}`, "elsewhere").Spec.Auth = basic("unused")
	l.policy("b", "foreign", `{}`, "main").Spec.Auth = basic("foreign")
	expect(t, "Secrets", l.passwordNames(), map[types.NamespacedName]bool{{Namespace: "a", Name: "own"}: true, {Namespace: "a", Name: "used"}: true})
}

// The same words protect the routes of the Gateway API, and a policy for the Gateway comes
// after those of the route.
func TestSignInForHTTPRoutes(t *testing.T) {
	l := newLab().service("a", "web", "10.0.0.1").accessSecret("a", "staff", map[string]string{"auth": "ana:" + accessSHA})
	l.snapshot.gateways.gateways = []*gwapi.Gateway{{ObjectMeta: meta.ObjectMeta{Namespace: "a", Name: "gw"}, Spec: gwapi.GatewaySpec{
		Listeners: []gwapi.Listener{{Name: "http", Port: 80, Protocol: gwapi.HTTPProtocolType}},
	}}}
	l.snapshot.gateways.httpPort, l.snapshot.gateways.httpsPort = 80, 443
	port := gwapi.PortNumber(80)
	route := func(name string, annotations map[string]string) {
		r := &gwapi.HTTPRoute{ObjectMeta: meta.ObjectMeta{Namespace: "a", Name: name, Annotations: annotations}}
		r.Spec.ParentRefs = []gwapi.ParentReference{{Name: "gw"}}
		r.Spec.Hostnames = []gwapi.Hostname{gwapi.Hostname(name + ".test")}
		r.Spec.Rules = []gwapi.HTTPRouteRule{{BackendRefs: []gwapi.HTTPBackendRef{{BackendRef: gwapi.BackendRef{BackendObjectReference: gwapi.BackendObjectReference{Name: "web", Port: &port}}}}}}
		l.snapshot.gateways.http = append(l.snapshot.gateways.http, r)
	}
	route("own", map[string]string{ownPrefix + "auth-type": "basic", ownPrefix + "auth-secret": "staff"})
	route("nginx", map[string]string{nginxPrefix + "auth-type": "basic", nginxPrefix + "auth-secret": "never"})
	route("policy", nil)
	route("closed", nil)
	policy := func(name, kind, target string, auth *PolicyAuth) {
		p := l.policy("a", name, `{}`)
		p.Spec.TargetRefs, p.Spec.Auth = []TargetRef{{Group: gwapi.GroupName, Kind: kind, Name: target}}, auth
	}
	policy("for-gateway", "Gateway", "gw", &PolicyAuth{External: &PolicyExternal{URL: "http://gateway.test/"}})
	policy("for-route", "HTTPRoute", "policy", &PolicyAuth{External: &PolicyExternal{URL: "http://route.test/"}})
	policy("broken", "HTTPRoute", "closed", &PolicyAuth{Basic: &PolicyBasic{SecretName: "missing"}})

	expect(t, "Secrets", l.passwordNames(), map[types.NamespacedName]bool{{Namespace: "a", Name: "staff"}: true, {Namespace: "a", Name: "missing"}: true})
	tr := l.run()
	auth := func(host string) *engineAuth { return accessRoute(t, tr, host).Auth }
	expect(t, "annotation", auth("own.test"), &engineAuth{Basic: &engineBasic{Users: []engineUser{{"ana", accessSHA}}}})
	expect(t, "policy of the Gateway", auth("nginx.test"), &engineAuth{External: &engineExternalAuth{URL: "http://gateway.test/"}})
	expect(t, "policy of the route", auth("policy.test"), &engineAuth{External: &engineExternalAuth{URL: "http://route.test/"}})
	expect(t, "missing Secret", auth("closed.test"), &engineAuth{Closed: "The Secret missing does not exist"})
	expect(t, "status", tr.policies[types.NamespacedName{Namespace: "a", Name: "broken"}], "The Secret missing does not exist. Nobody can open the paths that need it.")
}

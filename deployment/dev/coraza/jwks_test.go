package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// keyServer is the provider of the tests: it counts the fetches and answers as told.
type keyServer struct {
	*httptest.Server
	fetches atomic.Int64
	mu      sync.Mutex
	status  int
	answer  string
	slow    time.Duration
}

func (k *keyServer) set(status int, answer string, slow time.Duration) {
	k.mu.Lock()
	k.status, k.answer, k.slow = status, answer, slow
	k.mu.Unlock()
}

func newKeyServer(t *testing.T, answer string) *keyServer {
	k := &keyServer{status: 200, answer: answer}
	k.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k.fetches.Add(1)
		k.mu.Lock()
		status, answer, slow := k.status, k.answer, k.slow
		k.mu.Unlock()
		time.Sleep(slow)
		if status/100 == 3 {
			w.Header().Set("Location", answer)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(k.Close)
	return k
}

// jwksLocal lets keys come from this machine, and makes the pauses short.
func jwksLocal(t *testing.T, pause, first time.Duration) *jwksStore {
	t.Helper()
	authLocal(t)
	beforePause, beforeFirst := jwksPause, jwksFirst
	jwksPause, jwksFirst = pause, first
	store := &jwksStore{}
	t.Cleanup(func() {
		store.work.Wait()
		jwksPause, jwksFirst = beforePause, beforeFirst
	})
	return store
}

// liveSite is a site as the engine publishes it.
func liveSite(t *testing.T, store *jwksStore, jwt object) *siteHandler {
	t.Helper()
	jwt["mode"] = "block"
	a, problems := apiRulesFrom(t, textOf(object{"jwt": jwt}))
	if a == nil || a.jwt.url == "" {
		t.Fatal(problems)
	}
	sh := &siteHandler{apiSec: a}
	store.attach(sh)
	return sh
}

func (sh *siteHandler) ask(t *testing.T, token string) string {
	t.Helper()
	result, err := sh.apiSec.jwt.judge(request("GET", "/", ""), token)
	if err != nil {
		t.Error(err)
	}
	return jwtTexts[result].label
}

// New keys are found without a reload, and the old ones survive a provider that is away.
func TestJWKSRotation(t *testing.T) {
	store := jwksLocal(t, 300*time.Millisecond, 20*time.Millisecond)
	server := newKeyServer(t, keysOf("p256"))
	server.set(200, keysOf("p256"), 50*time.Millisecond)
	sh := liveSite(t, store, object{"jwks_url": server.URL + "/keys?secret=1"})
	defer sh.detachKeys()
	old, newer := testSigners()["p256"].token(goodClaims()), testSigners()["ed"].token(goodClaims())
	if got := sh.ask(t, old); got != "valid" { // it waits for the first fetch
		t.Errorf("the first token: %s", got)
	}
	server.set(200, keysOf("ed"), 0)
	if got := sh.ask(t, newer); got != "unknown_key" || server.fetches.Load() != 1 {
		t.Errorf("a moment later: %s, %d fetches", got, server.fetches.Load())
	}
	if got := sh.ask(t, old); got != "remembered" {
		t.Errorf("the same token: %s", got)
	}
	time.Sleep(jwksPause)
	if got := sh.ask(t, newer); got != "valid" || server.fetches.Load() != 2 {
		t.Errorf("after the pause: %s, %d fetches", got, server.fetches.Load())
	}
	if got := sh.ask(t, old); got == "valid" || got == "remembered" {
		t.Errorf("a token of the key that was withdrawn: %s", got)
	}
	set := sh.apiSec.jwt.keys()
	for name, c := range map[string]struct {
		status int
		answer string
	}{
		"away": {503, ""}, "no JSON": {200, "<html>"}, "no keys": {200, `{"keys":[]}`}, "only small ones": {200, `{"keys":[{"kty":"RSA","n":"AQ","e":"AQAB"}]}`},
		"too many": {200, `{"keys":[` + strings.Repeat(rfcEdKey+",", 100) + rfcEdKey + `]}`}, "too large": {200, keysOf("p384") + strings.Repeat(" ", 1<<20)},
		"other server": {302, "http://localhost:1/keys"}, "no such page": {404, keysOf("p384")},
	} {
		server.set(c.status, c.answer, 0)
		before := server.fetches.Load()
		eventually(t, name, func() bool { sh.ask(t, old); return server.fetches.Load() > before })
		if got := sh.ask(t, newer); got != "remembered" && got != "valid" || sh.apiSec.jwt.keys() != set || !sh.apiSec.jwt.up() {
			t.Errorf("%s: %s", name, got)
		}
	}
	server.set(200, keysOf("ed"), 0) // the same text as before: nothing is forgotten
	before := server.fetches.Load()
	eventually(t, "back", func() bool { return server.fetches.Load() > before })
	if got := sh.ask(t, newer); got != "remembered" {
		t.Errorf("after the same keys: %s", got)
	}
}

// Some providers change a key and leave it its name. Tokens with a wrong signature, which
// anybody can send, still cause no more than one fetch in a minute.
func TestJWKSSameNameOtherKey(t *testing.T) {
	store := jwksLocal(t, time.Hour, time.Hour)
	signer := func() (tokenMaker, string) {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		m := tokenMaker{"ES256", "main", key}
		return m, textOf(object{"keys": []object{m.jwk()}})
	}
	first, firstKeys := signer()
	second, secondKeys := signer()
	server := newKeyServer(t, firstKeys)
	sh := liveSite(t, store, object{"jwks_url": server.URL})
	defer sh.detachKeys()
	old, newer := first.token(goodClaims()), second.token(goodClaims())
	if got := sh.ask(t, old); got != "valid" {
		t.Fatalf("the first token: %s", got)
	}
	server.set(200, secondKeys, 20*time.Millisecond)
	if got := sh.ask(t, newer); got != "signature" || server.fetches.Load() != 1 {
		t.Errorf("within the pause: %s, %d fetches", got, server.fetches.Load())
	}
	f := sh.apiSec.jwt.fetcher
	pauseOver := func() {
		f.mu.Lock()
		f.began = time.Now().Add(-2 * time.Hour)
		f.mu.Unlock()
	}
	pauseOver()
	if got := sh.ask(t, newer); got != "valid" || server.fetches.Load() != 2 {
		t.Errorf("after the pause: %s, %d fetches", got, server.fetches.Load())
	}
	if got := sh.ask(t, old); got != "signature" {
		t.Errorf("a token of the key before: %s", got)
	}
	pauseOver()
	forged := newer[:strings.LastIndexByte(newer, '.')+1] + strings.Repeat("A", 86)
	for range 100 {
		if got := sh.ask(t, forged); got != "signature" {
			t.Fatalf("a wrong signature: %s", got)
		}
	}
	if n := server.fetches.Load(); n != 3 {
		t.Errorf("%d fetches after 100 wrong signatures, want 1 more than 2", n)
	}
	if got := sh.ask(t, newer); got != "remembered" {
		t.Errorf("the same keys again: %s", got)
	}
}

// A provider that never answers is asked in peace, however long that goes on.
func TestJWKSProviderAway(t *testing.T) {
	store := jwksLocal(t, 5*time.Millisecond, time.Millisecond)
	server := newKeyServer(t, "")
	server.set(500, "", 0)
	sh := liveSite(t, store, object{"jwks_url": server.URL})
	defer sh.detachKeys()
	time.Sleep(600 * time.Millisecond) // more than 64 attempts, so that doubling would overflow
	if n := server.fetches.Load(); n < 3 || n > 130 {
		t.Errorf("%d fetches in 0.6 seconds, one every 5 ms is allowed", n)
	}
	if got := sh.ask(t, testSigners()["p256"].token(goodClaims())); got != "no_keys" || sh.apiSec.jwt.up() {
		t.Errorf("without keys: %s", got)
	}
	server.set(200, keysOf("p256"), 0)
	eventually(t, "the keys, after the provider is back", sh.apiSec.jwt.up)
}

// However many requests wait for an unknown key, the provider is asked once.
func TestJWKSOneFetchForAll(t *testing.T) {
	store := jwksLocal(t, time.Hour, time.Hour)
	server := newKeyServer(t, keysOf("p256"))
	sh := liveSite(t, store, object{"jwks_url": server.URL})
	defer sh.detachKeys()
	f := sh.apiSec.jwt.fetcher
	eventually(t, "the first keys", func() bool { return f.set.Load() != nil })
	server.set(200, keysOf("p256", "ed"), 200*time.Millisecond)
	f.mu.Lock()
	f.began = time.Now().Add(-2 * time.Hour)
	f.mu.Unlock()
	token := testSigners()["ed"].token(goodClaims())
	var wg sync.WaitGroup
	var in atomic.Int64
	for range 1000 {
		wg.Go(func() {
			if got := sh.ask(t, token); got == "valid" || got == "remembered" {
				in.Add(1)
			}
		})
	}
	wg.Wait()
	if n := server.fetches.Load(); n != 2 || in.Load() != 1000 {
		t.Errorf("%d fetches, %d of 1000 got in", n, in.Load())
	}
	unknown := testSigners()["p384"].sign(`{"alg":"ES256","kid":"other"}`, goodClaims())
	if got := sh.ask(t, unknown); got != "unknown_key" || server.fetches.Load() != 2 {
		t.Errorf("within the pause: %s, %d fetches", got, server.fetches.Load())
	}
}

// A visitor who leaves does not wait on, and no request waits longer than a fetch may take.
func TestJWKSWaiting(t *testing.T) {
	store := jwksLocal(t, time.Hour, time.Hour)
	server := newKeyServer(t, keysOf("p256"))
	server.set(200, keysOf("p256"), 5*time.Second)
	sh := liveSite(t, store, object{"jwks_url": server.URL})
	ctx, leave := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer leave()
	start := time.Now()
	if result, err := sh.apiSec.jwt.judge(request("GET", "/", "").WithContext(ctx), testSigners()["p256"].token(goodClaims())); err != nil || result != jwtNoKeys || time.Since(start) > 3*time.Second {
		t.Errorf("%s, %v after %s", jwtTexts[result].label, err, time.Since(start))
	}
	sh.detachKeys() // ends the fetch as well
	start = time.Now()
	store.work.Wait()
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("the fetcher ended after %s", took)
	}
}

// Sites with the same address have one fetcher, and it ends with the last of them.
func TestJWKSShared(t *testing.T) {
	store := jwksLocal(t, time.Hour, time.Hour)
	server := newKeyServer(t, keysOf("p256"))
	one, two := liveSite(t, store, object{"jwks_url": server.URL}), liveSite(t, store, object{"jwks_url": server.URL, "issuer": "x"})
	other := liveSite(t, store, object{"jwks_url": server.URL + "/other"})
	if one.apiSec.jwt.fetcher != two.apiSec.jwt.fetcher || len(store.fetchers) != 2 {
		t.Errorf("%d fetchers", len(store.fetchers))
	}
	eventually(t, "both keys", func() bool { return one.apiSec.jwt.up() && other.apiSec.jwt.up() })
	if n := server.fetches.Load(); n != 2 {
		t.Errorf("%d fetches for 2 addresses", n)
	}
	one.detachKeys()
	other.detachKeys()
	if store.fetchers[server.URL] == nil || len(store.fetchers) != 1 {
		t.Error("a fetcher ended too early, or not at all")
	}
	two.detachKeys()
	store.work.Wait() // hangs when one goes on
	if len(store.fetchers) != 0 {
		t.Errorf("%d fetchers are left", len(store.fetchers))
	}
}

func TestJWKSAddresses(t *testing.T) {
	for address, want := range map[string]bool{
		"8.8.8.8": true, "10.1.2.3": true, "192.168.0.10": true, "fd00::5": true, "2606:4700::1": true,
		"127.0.0.1": false, "::1": false, "::ffff:127.0.0.1": false, "0.0.0.0": false, "0.1.2.3": false, "169.254.169.254": false, "::ffff:169.254.169.254": false,
		"fe80::1%eth0": false, "100.100.100.200": false, "192.0.0.192": false, "fd00:ec2::254": false, "224.0.0.1": false, "255.255.255.255": false, "240.0.0.1": false,
	} {
		if got := authMayDial(netip.MustParseAddr(address)); got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
	// A name that leads to this machine is found out when the connection is made.
	server := newKeyServer(t, keysOf("p256"))
	name := strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
	if problem, usable := jwksAddress(name); !usable {
		t.Fatal(problem)
	}
	f := &jwksFetcher{address: name}
	if err := f.fetch(t.Context(), jwksClient(name)); err == nil || !strings.Contains(err.Error(), errOwnMachine.Error()) || server.fetches.Load() != 0 {
		t.Errorf("localhost: %v, %d fetches", err, server.fetches.Load())
	}
	authLocal(t)
	if err := f.fetch(t.Context(), jwksClient(name)); err != nil {
		t.Errorf("localhost, allowed: %v", err)
	}
	control := jwksClient("http://login.test/keys").Transport.(*http.Transport).DialContext
	if _, err := control(t.Context(), "tcp", "8.8.8.8:80"); err == nil || !strings.Contains(err.Error(), errJWKSPlain.Error()) {
		t.Errorf("a public address without https: %v", err)
	}
	// Redirects: the same server yes, but not without end, and no other one.
	hops := 0
	circle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hops++; r.URL.Path == "/once" || r.URL.Path == "/round" {
			http.Redirect(w, r, map[string]string{"/once": "/keys", "/round": "/round"}[r.URL.Path], http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, keysOf("p256"))
	}))
	defer circle.Close()
	for path, want := range map[string]struct {
		ok   bool
		hops int
	}{"/once": {true, 2}, "/round": {false, 1 + jwksMostHops}} {
		hops = 0
		f := &jwksFetcher{address: circle.URL + path}
		if err := f.fetch(t.Context(), jwksClient(f.address)); (err == nil) != want.ok || hops != want.hops {
			t.Errorf("%s: %v after %d requests", path, err, hops)
		}
	}
}

// Through the whole engine: answers, events, metrics, reloads and gRPC.
func TestJWTEngine(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	jwksLocal(t, 50*time.Millisecond, 10*time.Millisecond)
	server, away := newKeyServer(t, keysOf("p256", "rsa")), newKeyServer(t, "")
	away.set(500, "", 0)
	o := testOrigin(t, answer("origin"))
	of := func(domain, mode, address string) site {
		return site{Domain: domain, Origins: []origin{o}, ApiSecurity: apiSecurityCfg{JWT: jwtCfg{Mode: mode, JWKSURL: address, ExemptPaths: []string{"/masuk"}}}}
	}
	sites := []site{of("a.test", "block", server.URL), of("b.test", "monitor", server.URL), of("c.test", "block", away.URL), of("d.test", "monitor", away.URL), {Domain: "e.test", Origins: []origin{o}}}
	lab := startOriginLab(t, sites...)
	t.Cleanup(func() { lab.e.close(); lab.e.jwks.work.Wait() })
	good, bad := "Bearer "+testSigners()["p256"].token(goodClaims()), "Bearer "+testSigners()["p256"].token(`{"exp":1300819380,"sub":"rahasia"}`)
	for _, c := range []struct {
		host, path, token string
		want              int
	}{
		{"a.test", "/nilai", good, 200}, {"a.test", "/nilai", good, 200}, {"a.test", "/nilai", bad, 401}, {"a.test", "/nilai", "", 401}, {"a.test", "/masuk", "", 200},
		{"b.test", "/nilai", bad, 200}, {"c.test", "/nilai", good, 503}, {"d.test", "/nilai", good, 200}, {"e.test", "/nilai", bad, 200},
	} {
		var headers []string
		if c.token != "" {
			headers = []string{"Authorization", c.token}
		}
		status, page, h := lab.do("GET", c.host, c.path, nil, append(headers, "Accept", "text/html")...)
		if status != c.want {
			t.Errorf("%s%s: %d, want %d", c.host, c.path, status, c.want)
		}
		challenge, retry := h.Get("WWW-Authenticate"), h.Get("Retry-After")
		if (challenge == `Bearer error="invalid_token"`) != (c.want == 401) || (retry != "") != (c.want == 503) {
			t.Errorf("%s%s: WWW-Authenticate %q, Retry-After %q", c.host, c.path, challenge, retry)
		}
		if c.want == 401 && (!strings.Contains(page, signInNeeded.id.message) || strings.Contains(page, jwtTexts[jwtExpired].reason)) {
			t.Errorf("the page: %s", page)
		}
	}
	if _, page, _ := lab.do("GET", "a.test", "/nilai", nil, "Accept", "text/html", "Accept-Language", "en"); !strings.Contains(page, signInNeeded.en.message) {
		t.Errorf("the page in English: %s", page)
	}
	_, metrics := lab.control("GET", "/metrics", "", "")
	for _, want := range []string{`aerish_jwks_up{site="a.test"} 1`, `aerish_jwks_up{site="c.test"} 0`, `aerish_jwt_checks_total{result="expired"}`, `aerish_jwt_checks_total{result="no_keys"}`} {
		if !strings.Contains(metrics, want) {
			t.Errorf("no %s in /metrics", want)
		}
	}
	if strings.Contains(metrics, `aerish_jwks_up{site="e.test"}`) {
		t.Error("a site without tokens is in aerish_jwks_up")
	}
	seen := map[string]bool{}
	for _, action := range []string{"blocked", "detected"} {
		for _, row := range readAuditRows(t, filepath.Join(logs, action+"-"+time.Now().UTC().Format(logDayLayout)+".jsonl")) {
			seen[row.Host+" "+row.Action+" "+row.Threat+" "+row.Detail] = true
			if text := textOf(row); strings.Contains(text, "eyJ") || strings.Contains(text, "rahasia") {
				t.Errorf("the log repeats the token: %s", text)
			}
		}
	}
	for _, want := range []string{"a.test blocked jwt the token has expired", "a.test blocked jwt the token is missing", "b.test detected jwt the token has expired",
		"c.test blocked jwt there are no keys to check the token with", "d.test detected jwt there are no keys to check the token with"} {
		if !seen[want] {
			t.Errorf("not recorded: %s, only %v", want, seen)
		}
	}

	// Asking whether settings work fetches nothing. A site that goes ends its fetcher, and one
	// that is changed keeps the keys while the provider is away.
	before := server.fetches.Load()
	probe := newKeyServer(t, keysOf("p256"))
	if v := validateSites([]byte(textOf([]site{of("a.test", "block", probe.URL)})), lab.e.builder, lab.e.current.Load(), warningContext{}); probe.fetches.Load() != 0 || len(lab.e.jwks.fetchers) != 2 {
		t.Errorf("/validate: %d fetches, %+v", probe.fetches.Load(), v)
	}
	server.set(500, "", 0)
	sites[0].ApiSecurity.JWT.Cookie = "sesi"
	writeSites(t, lab.e.sitesPath, sites[0], sites[4])
	lab.e.load(true)
	if status := lab.get("a.test", "/nilai", "Authorization", good); status != 200 {
		t.Errorf("after a reload: %d", status)
	}
	eventually(t, "the end of the other fetcher", func() bool {
		lab.e.jwks.mu.Lock()
		defer lab.e.jwks.mu.Unlock()
		return len(lab.e.jwks.fetchers) == 1
	})
	if n := server.fetches.Load(); n != before {
		t.Errorf("%d more fetches because of a reload", n-before)
	}
}

// Calls of gRPC need a token as well; the refusal is the status 16 (UNAUTHENTICATED), and the
// limits of GraphQL do not concern them.
func TestJWTGRPC(t *testing.T) {
	o, _ := grpcOrigin(t, &grpcApp{})
	lab := startGRPCLab(t, site{ApiSecurity: apiSecurityCfg{JWT: jwtCfg{Mode: "block", JWKS: keysOf("p256")}, GraphQL: graphqlCfg{Mode: "block", Paths: []string{"/"}}}}, o)
	const path = "/sekolah.v1.Nilai/Unary"
	message := grpcText(1, "{a{a}}")
	if got := lab.call(path, nil, message); got.err != nil || got.status != "16" {
		t.Errorf("without a token: %+v", got)
	}
	if got := lab.call(path, []string{"Authorization", "Bearer " + testSigners()["p256"].token(goodClaims())}, message); got.err != nil || got.status != "0" {
		t.Errorf("with a token: %+v", got)
	}
}

// Over https the certificate counts, and a redirect cannot lead away from https.
func TestJWKSOverHTTPS(t *testing.T) {
	authLocal(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/plain" {
			http.Redirect(w, r, "http://"+r.Host+"/keys", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, keysOf("p256"))
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	f := &jwksFetcher{address: server.URL + "/keys"}
	client := jwksClient(f.address)
	if err := f.fetch(t.Context(), client); err == nil || !strings.Contains(err.Error(), "certificate") || f.set.Load() != nil {
		t.Errorf("a certificate that nobody trusts: %v", err)
	}
	client.Transport.(*http.Transport).TLSClientConfig.RootCAs = server.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	if err := f.fetch(t.Context(), client); err != nil || f.set.Load() == nil {
		t.Errorf("a trusted certificate: %v", err)
	}
	f.address = server.URL + "/plain"
	if err := f.fetch(t.Context(), client); !errors.Is(err, errJWKSRedirect) {
		t.Errorf("a redirect to http: %v", err)
	}
}

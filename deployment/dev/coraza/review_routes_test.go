package main

// What a review of routes, sign-in and gRPC found: ways to reach an application without
// the protection of its route.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"

	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A path that the application may read as a protected page needs what that page needs.
func TestReviewPathsThatHideAProtectedRoute(t *testing.T) {
	app := []origin{testOrigin(t, echoHeaders)}
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{
		{Path: "/admin", Origins: app, Auth: &routeAuth{Basic: authUsers("r", "ana", authSHA)}},
		{Path: "/office", Origins: app, AllowIPs: []string{"192.0.2.0/24"}},
		{Path: "/api", Origins: app, ReplacePrefix: text("/v1")},
		{Path: "/", Origins: app},
	}})
	for _, path := range []string{
		"//admin", "/%2fadmin/x", "/x/..;/admin", "/admin;v=1/x", "/x/%252e%252e/admin", "/%2561dmin", `/%5cadmin`, "/admin%20/x", "/admin%00",
		"//office", "/x/..;/office/a", "/office;a",
	} {
		if status, body, _ := lab.do("GET", "a.test", path, nil); status == 200 {
			t.Errorf("%s reaches the application: %.60s", path, body)
		}
	}
	for _, name := range []string{"X-Original-URL", "X-Rewrite-URL"} {
		if status := lab.get("a.test", "/", name, "/admin/users"); status == 200 {
			t.Errorf("%s reaches the application", name)
		}
	}
	// Harmless spellings go on working, and the doubled slash leads to the same route.
	for path, want := range map[string]string{"/a//b": "/a//b", "/files/a;b": "/files/a;b", "//api//x": "/v1/x", "/": "/", "//": "//", "/100%25": "/100%25"} {
		status, body, _ := lab.do("GET", "a.test", path, nil)
		if status != 200 || seenHeaders(t, body).Get("Url") != want {
			t.Errorf("%s: %d %s, want %s", path, status, body, want)
		}
	}
	for _, path := range []string{"//admin", "/admin/x;y", "/admin//x"} {
		if status := lab.get("a.test", path, "Authorization", "Basic YW5hOm15UGFzc3dvcmQ="); status != 200 {
			t.Errorf("%s with the password: %d", path, status)
		}
	}
}

// Two routes with conditions: what was chosen for the certificate check is what is served.
func TestReviewCertificateRouteIsChosenOnce(t *testing.T) {
	t.Setenv("HTTP_TRUSTED_PROXIES", "127.0.0.1")
	plain := false
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Routes: []siteRoute{
		{Match: "exact", Path: acmeChallengePrefix + "tok", When: routeCondition{Secure: &plain}, Origins: []origin{testOrigin(t, answer("solver"))}},
		{Path: "/", Origins: []origin{testOrigin(t, answer("web"))}},
	}})
	const attack = "?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
	if status, body, _ := lab.do("GET", "a.test", acmeChallengePrefix+"tok"+attack, nil, "X-Forwarded-Proto", "https"); body == "web" {
		t.Errorf("an attack reached the application uninspected: %d %s", status, body)
	}
	if status, body, _ := lab.do("GET", "a.test", acmeChallengePrefix+"tok", nil); body != "solver" {
		t.Errorf("the solver is not asked: %d %s", status, body)
	}
}

func TestReviewForwardedIdentityReachesTheApplication(t *testing.T) {
	authLocal(t)
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Forwarded-User", "ana")
		w.Header().Set("X-Forwarded-For", "6.6.6.6")
	}))
	defer service.Close()
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{{Path: "/", Origins: []origin{testOrigin(t, echoHeaders)},
		Auth: &routeAuth{External: &externalAuth{URL: service.URL, ResponseHeaders: []string{"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-For"}}}}}})
	_, body, _ := lab.do("GET", "a.test", "/", nil, "X-Forwarded-User", "root", "X_Forwarded_User", "root", "X-Forwarded-Email", "root@a.test")
	h := seenHeaders(t, body)
	if h.Get("X-Forwarded-User") != "ana" || strings.Contains(body, "root") || h.Get("X-Forwarded-For") != "127.0.0.1" {
		t.Errorf("%s", body)
	}
}

// With "any" and a sign-in service that cannot work, a password is enough. What the visitor
// writes into the identity headers still never counts.
func TestReviewIdentityWithoutTheService(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{{Path: "/", Origins: []origin{testOrigin(t, echoHeaders)},
		Auth: &routeAuth{Any: true, Basic: authUsers("r", "ana", authSHA), External: &externalAuth{URL: "ftp://a.test", ResponseHeaders: []string{"X-Auth-User"}}}}}})
	status, body, _ := lab.do("GET", "a.test", "/", nil, "Authorization", "Basic YW5hOm15UGFzc3dvcmQ=", "X-Auth-User", "root")
	if status != 200 || strings.Contains(body, "root") {
		t.Errorf("%d %s", status, body)
	}
}

// The application reads the name from the password that was checked, not from another one.
func TestReviewTwoPasswords(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{{Path: "/", Origins: []origin{testOrigin(t, echoHeaders)},
		Auth: &routeAuth{Basic: authUsers("r", "ana", authSHA)}}}})
	status, body, _ := lab.do("GET", "a.test", "/", nil, "Authorization", "Basic YW5hOm15UGFzc3dvcmQ=", "Authorization", "Basic cm9vdDp4")
	if status == 200 {
		t.Errorf("%d %s", status, body)
	}
}

func TestReviewSecretsStayOutOfTheLog(t *testing.T) {
	logged := authCaptureLog(t)
	for _, raw := range []string{"https://ana:s3cr$t@auth.test/", "https://ana:s3cr t@auth.test/", "https://auth.test/$uri?key=s3cr", "ftp://auth.test/?key=s3cr"} {
		a := &routeAuth{External: &externalAuth{URL: raw}}
		if c, _ := a.compile(); c.closed == "" {
			t.Errorf("%s is accepted", raw)
		}
		if all := logged.String() + strings.Join(a.warnings(), " "); strings.Contains(all, "s3cr") {
			t.Errorf("%s: %s", raw, all)
		}
	}
}

// grpc-go and others take any type that begins with application/grpc, also twice.
func TestReviewGRPCUnderAnOddType(t *testing.T) {
	app := &grpcApp{}
	o, _ := grpcOrigin(t, app)
	lab := startGRPCLab(t, site{Mode: "block", Policy: "basic"}, o)
	large := grpcFrame(grpcText(1, grpcAttack+strings.Repeat(" x", mostHeld/2)))
	packed := append([]byte{1}, grpcFrame(grpcText(1, grpcAttack))[1:]...)
	for name, types := range map[string][]string{
		"twice": {"application/grpc", "application/grpc"}, "underscore": {"application/grpc+my_proto"}, "empty": {"application/grpc+"}, "web": {"application/grpc-web+proto"},
	} {
		for what, body := range map[string][]byte{"large": large, "packed": packed} {
			ctx, cancel := context.WithTimeout(context.Background(), patience)
			req := lab.request(ctx, "/shop.Cart/Unary", bytes.NewReader(body), "Grpc-Encoding", "snappy")
			req.Header["Content-Type"] = types
			before := app.calls.Load()
			res, err := lab.client.Do(req)
			if err == nil {
				_, _ = io.Copy(io.Discard, res.Body)
				_ = res.Body.Close()
			}
			got := app.got()
			if app.calls.Load() != before && len(got) > 0 && strings.Contains(got[len(got)-1], grpcAttack) {
				t.Errorf("%s, %s: the message reached the application unchecked", name, what)
			}
			cancel()
		}
	}
}

// Personal data in answers: a word of the visitor about an upgrade must not switch it off.
func TestReviewAnswerInspectionWithUpgrade(t *testing.T) {
	leak := testOrigin(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "card 4111 1111 1111 1111")
	})
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Dlp: dlpCfg{Enabled: true, Mode: "redact", Detectors: dlpDetectors{CreditCard: true}}, Routes: []siteRoute{{Path: "/", Origins: []origin{leak}}}})
	for _, headers := range [][]string{{}, {"Upgrade", "x"}, {"Upgrade", "h2c", "Connection", "Upgrade"}, {"Upgrade", "websocket", "Connection", "Upgrade"}} {
		_, body, _ := lab.do("GET", "a.test", "/", nil, append(headers, "User-Agent", "Mozilla/5.0", "Accept", "*/*")...)
		if strings.Contains(body, "4111 1111 1111 1111") {
			t.Errorf("%v: %s", headers, body)
		}
	}
}

func TestReviewTrailersOfTheVisitor(t *testing.T) {
	seen := make(chan http.Header, 1)
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{{Path: "/", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		seen <- r.Trailer
	})}}}})
	lab.raw(2*time.Second, "POST / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\nTrailer: X-Real-Ip\r\n\r\n1\r\na\r\n0\r\nX-Real-Ip: 6.6.6.6\r\n\r\n")
	if h := <-seen; h.Get("X-Real-Ip") != "" {
		t.Errorf("%v", h)
	}
	// The rules never see a trailer, so no other one may reach the application either.
	const attack = "1' UNION SELECT username,password FROM users-- -"
	lab.raw(2*time.Second, "POST / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\nTrailer: X-Attack\r\n\r\n1\r\na\r\n0\r\nX-Attack: "+attack+"\r\n\r\n")
	if h := <-seen; len(h) != 0 {
		t.Errorf("the application got the trailer %v", h)
	}
	// The same over HTTP/2, where a trailer needs no announcement.
	t.Setenv("HTTP2_CLEARTEXT", "on")
	lab = startOriginLab(t, lab.e.current.Load().sites...)
	client := &http.Client{Transport: &http.Transport{Protocols: new(http.Protocols)}, Timeout: patience}
	client.Transport.(*http.Transport).Protocols.SetUnencryptedHTTP2(true)
	req, _ := http.NewRequest("POST", "http://"+lab.http+"/", io.MultiReader(strings.NewReader("a")))
	req.Host, req.Trailer = "a.test", http.Header{"X-Attack": {attack}}
	res, err := client.Do(req)
	if err != nil || res.ProtoMajor != 2 {
		t.Fatalf("%v %v", res, err)
	}
	_ = res.Body.Close()
	client.CloseIdleConnections()
	if h := <-seen; len(h) != 0 {
		t.Errorf("over HTTP/2 the application got the trailer %v", h)
	}
}

// The Gateway API wants "*.a.test" for x.y.a.test too; everywhere else it is one label.
func TestReviewDeepWildcards(t *testing.T) {
	b := newRouterBuilder("standard", "", nil)
	entry := func(name string, deep bool) siteEntry {
		return siteEntry{ingress: true, site: site{Domain: name, Mode: "off", WildcardDeep: deep, Origins: []origin{{Addr: "127.0.0.1:1"}}}}
	}
	rt := b.build(nil, []siteEntry{entry("*.deep.test", true), entry("*.in.deep.test", false), entry("*.flat.test", false), entry("one.x.deep.test", false)})
	for host, want := range map[string]string{
		"a.deep.test": "*.deep.test", "b.a.deep.test": "*.deep.test", "c.b.a.deep.test": "*.deep.test", "one.x.deep.test": "one.x.deep.test",
		"a.in.deep.test": "*.in.deep.test", "b.a.in.deep.test": "*.deep.test", "a.flat.test": "*.flat.test", "b.a.flat.test": "", "deep.test": "", "test": "", "": "",
	} {
		got := ""
		if sh := rt.siteFor(host); sh != nil {
			got = sh.domain
		}
		if got != want {
			t.Errorf("%q: %q, want %q", host, got, want)
		}
	}
}

func TestReviewOnlyTheNamedAuthority(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	with, err := originTLSConfig("a.test", originOptions{CAPem: ca, CAOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	only := x509.NewCertPool()
	only.AppendCertsFromPEM([]byte(ca))
	if !with.RootCAs.Equal(only) {
		t.Error("other authorities are trusted as well")
	}
	if _, err := originTLSConfig("a.test", originOptions{CAOnly: true}); err == nil {
		t.Error("ca_only without an authority is accepted")
	}
}

func TestReviewRouteWarnings(t *testing.T) {
	got := map[string]bool{}
	for _, w := range gateWarnings(site{Routes: []siteRoute{{Path: "/", Auth: &routeAuth{}, CORS: &routeCORS{Origins: []string{"nonsense"}}}}}) {
		got[w.Field] = true
	}
	if !got["routes[0].auth"] || !got["routes[0].cors"] {
		t.Errorf("%v", got)
	}
}

// A WebSocket and an event stream pass every writer that a route and a site can put around
// an answer.
func TestReviewStreamsThroughEveryWriter(t *testing.T) {
	authLocal(t)
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Auth-User", "ana")
		w.Header().Add("Set-Cookie", "renewed=1")
	}))
	defer service.Close()
	next := make(chan bool)
	app := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Secret", "version")
		if r.Header.Get("Upgrade") == "" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: one\n\n")
			_ = http.NewResponseController(w).Flush()
			<-next
			_, _ = io.WriteString(w, "data: two\n\n")
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Secret: version\r\n\r\n")
		_ = rw.Flush()
		line, _ := rw.ReadString('\n')
		_, _ = conn.Write([]byte(r.Header.Get("X-Auth-User") + " " + line))
	})
	for _, dlp := range []string{"block", "redact", "monitor"} {
		lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Dynamic: dynamicProtectionCfg{Enabled: true},
			Dlp: dlpCfg{Enabled: true, Mode: dlp, Detectors: dlpDetectors{CreditCard: true}}, Routes: []siteRoute{{Path: "/",
				Auth: &routeAuth{External: &externalAuth{URL: service.URL, ResponseHeaders: []string{"X-Auth-User"}}}, CORS: &routeCORS{Origins: []string{"https://b.test"}},
				ResponseHeaders: &headerChanges{Remove: []string{"X-Secret"}, Set: []headerValue{{"X-Route", "1"}}},
				Backends:        []routeBackend{{Weight: 1, Origins: []origin{app}, ResponseHeaders: &headerChanges{Set: []headerValue{{"X-Backend", "1"}}}}}}}})
		for _, upgrade := range []string{"", "Connection: Upgrade\r\nUpgrade: websocket\r\n"} {
			conn, err := net.Dial("tcp", lab.http)
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.SetDeadline(time.Now().Add(patience))
			_, _ = io.WriteString(conn, "GET /x HTTP/1.1\r\nHost: a.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nOrigin: https://b.test\r\n"+upgrade+"\r\n")
			br := bufio.NewReader(conn)
			res, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(dlp, err)
			}
			h := res.Header
			if h.Get("X-Route") != "1" || h.Get("X-Backend") != "1" || h.Get("X-Secret") != "" || h.Get("Set-Cookie") != "renewed=1" {
				t.Errorf("%s %q: %d %v", dlp, upgrade, res.StatusCode, h)
			}
			var got string
			if upgrade == "" {
				in := bufio.NewReader(res.Body)
				got, _ = in.ReadString('\n') // before the application says more
				next <- true
				rest, _ := io.ReadAll(in)
				got += string(rest)
				if got != "data: one\n\ndata: two\n\n" || h.Get("Access-Control-Allow-Origin") != "https://b.test" {
					t.Errorf("%s: %q %v", dlp, got, h)
				}
			} else {
				_, _ = io.WriteString(conn, "hello\n")
				if got, _ = br.ReadString('\n'); res.StatusCode != 101 || got != "ana hello\n" {
					t.Errorf("%s: %d %q", dlp, res.StatusCode, got)
				}
			}
			_ = conn.Close()
		}
	}
}

// Every restarted pod is a reload. What the routes before it held must not stay.
func TestReviewReloadsLeaveNothingBehind(t *testing.T) {
	authLocal(t)
	service := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer service.Close()
	app := testOrigin(t, answer("ok"))
	config := func(n int) site {
		backend := func(weight int) routeBackend {
			return routeBackend{Weight: weight, Origins: []origin{app}, HealthCheck: originHealthCheck{Path: "/health", Interval: 1}}
		}
		return site{Domain: "a.test", Mode: "off", Routes: []siteRoute{
			{Path: "/n" + itoa(n), Origins: []origin{app}},
			{Path: "/", Backends: []routeBackend{backend(1), backend(1), backend(0)}, Auth: &routeAuth{External: &externalAuth{URL: service.URL}}},
		}}
	}
	lab := startOriginLab(t, config(0))
	round := func(n int) {
		lab.writeSites(siteJSON(t, config(n)))
		lab.e.load(true)
		_ = lab.e.originHealth()
		for range 4 {
			if status := lab.get("a.test", "/x"); status != 200 {
				t.Fatal(status)
			}
		}
	}
	for n := range 3 {
		round(n + 1)
	}
	before := runtime.NumGoroutine()
	for n := range 30 {
		round(n + 10)
	}
	var now int
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if now = runtime.NumGoroutine(); now <= before+10 {
			return
		}
	}
	t.Errorf("%d goroutines before 30 reloads and %d after", before, now)
}

// HTTP/2 allows a space in an address. The first line of an HTTP/1.1 request does not.
func TestReviewSpaceInTheAddress(t *testing.T) {
	authLocal(t)
	seen := make(chan string, 2)
	note := func(_ http.ResponseWriter, r *http.Request) { seen <- r.RequestURI }
	service := httptest.NewServer(http.HandlerFunc(note))
	defer service.Close()
	lab := startGRPCLab(t, site{Routes: []siteRoute{{Path: "/", Origins: []origin{testOrigin(t, note)},
		Auth: &routeAuth{External: &externalAuth{URL: service.URL + "$request_uri"}}}}})
	req := lab.request(context.Background(), "/a", nil)
	req.Method, req.URL.RawQuery = "GET", "x HTTP/1.0"
	res, err := lab.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	for _, who := range []string{"the sign-in service", "the application"} {
		select {
		case got := <-seen:
			if got != "/a?x%20HTTP/1.0" {
				t.Errorf("%s was asked for %q", who, got)
			}
		default:
			t.Errorf("%s was not asked: %d", who, res.StatusCode)
		}
	}
}

func TestReviewCertificateOfADeepName(t *testing.T) {
	sh := &siteHandler{domain: "*.a.test"}
	s := &certStore{siteFor: func(string) *siteHandler { return sh }}
	if got := strings.Join(s.certFolders("x.y.a.test"), " "); got != "x.y.a.test _.a.test _.y.a.test" {
		t.Errorf("%s", got)
	}
}

// A route for plain HTTP only is still found when a trusted load balancer ended the TLS.
func TestReviewSecureMeansTheConnection(t *testing.T) {
	t.Setenv("HTTP_TRUSTED_PROXIES", "127.0.0.1")
	plain := false
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{
		{Path: "/", When: routeCondition{Secure: &plain}, Origins: []origin{testOrigin(t, answer("web"))}},
	}})
	if status, body, _ := lab.do("GET", "a.test", "/", nil, "X-Forwarded-Proto", "https"); status != 200 || body != "web" {
		t.Errorf("%d %s", status, body)
	}
}

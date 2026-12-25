package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func authUsers(realm string, namesAndHashes ...string) *basicAuth {
	b := &basicAuth{Realm: realm}
	for i := 0; i+1 < len(namesAndHashes); i += 2 {
		b.Users = append(b.Users, struct {
			Name string `json:"name"`
			Hash string `json:"hash"`
		}{namesAndHashes[i], namesAndHashes[i+1]})
	}
	return b
}

const (
	authBcrypt = "$2y$05$c4WoMPo3SXsafkva.HHa6uXQZWr7oboPiC2bT/r7q1BB8I2s0BRqC" // myPassword, from the Apache manual
	authSHA    = "{SHA}VBPuJHI7uixaa6LQGWx4s+5GKNE="                            // the same
)

// authLocal lets the sign-in service of a test run on this machine.
func authLocal(t *testing.T) {
	t.Helper()
	before := authMayDial
	authMayDial = func(netip.Addr) bool { return true }
	t.Cleanup(func() {
		authMayDial = before
		authClient.CloseIdleConnections()
		authClientUnverified.CloseIdleConnections()
	})
}

func authSSHA(password, salt string) string {
	sum := sha1.Sum([]byte(password + salt))
	return base64.StdEncoding.EncodeToString(append(sum[:], salt...))
}

func authCaptureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	authLogged.Lock()
	clear(authLogged.at)
	authLogged.Unlock()
	var b bytes.Buffer
	log.SetOutput(&lockedWriter{w: &b})
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &b
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// ---- Password hashes ----------------------------------------------------------------------

func TestAuthPasswordHashes(t *testing.T) {
	long := "a very much longer text to encrypt.  This one even stretches over morethan one line."
	for _, c := range []struct{ hash, password string }{
		// https://httpd.apache.org/docs/2.4/misc/password_encryptions.html
		{authBcrypt, "myPassword"},
		{authSHA, "myPassword"},
		{"$apr1$r31.....$HqJZimcKQFAMYayBlzkrA/", "myPassword"},
		// openssl passwd
		{"$1$r31.....$QDDzs1qZeqfV3IFuCeXI3.", "myPassword"},
		{"$apr1$ab$Ks1WO2L5YynNX4/NuGB230", strings.Repeat("x", 64)},
		{"$1$abcdefgh$.9JMu59E71m0Oy.MJm9H71", strings.Repeat("x", 17)},
		{"$5$abcdefghijklmnop$Z8XSXhK0SFxUkGsBLmEvvIRkssA0bAqR9wUTeyUVrA1", strings.Repeat("x", 65)},
		{"$6$a$pjSI4T83vZ7s/hct5V7Nm7fXSZKA58Dfmr4JO.E0vceGjX2UXlgFvzRjFq3nC86y1VnZyQon2JVD/3M8pm01i.", strings.Repeat("x", 100)},
		// htpasswd -nbm u "" (an empty password)
		{"$apr1$kuBG4DAv$aaPxhTD9t/aJ4DL5QNKT./", ""},
		// https://www.akkadia.org/drepper/SHA-crypt.txt
		{"$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5", "Hello world!"},
		{"$5$rounds=10000$saltstringsaltst$3xv.VbSHBb41AL9AvLeujZkZRBAwqFMz2.opqey6IcA", "Hello world!"},
		{"$5$rounds=5000$toolongsaltstrin$Un/5jzAHMgOGZ5.mWJpuVolil07guHPvOW8mGRcvxa5", "This is just a test"},
		{"$5$rounds=1400$anotherlongsalts$Rx.j8H.h8HjEDGomFU8bDkXm3XIUnzyxf12oP84Bnq1", long},
		{"$5$rounds=77777$short$JiO1O3ZpDAxGJeaDIuqCoEFysAe1mZNJRs3pw0KQRd/", "we have a short salt string but not a short password"},
		{"$5$rounds=1000$roundstoolow$yfvwcWrQ8l/K0DAWyuPMDNHpIVlTQebY9l/gL972bIC", "the minimum number is still observed"},
		{"$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1", "Hello world!"},
		{"$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.", "Hello world!"},
		{"$6$rounds=1400$anotherlongsalts$POfYwTEok97VWcjxIiSOjiykti.o/pQs.wPvMxQ6Fm7I6IoYN3CmLs66x9t0oSwbtEW7o7UmJEiDwGqd8p4ur1", long},
		{"$6$rounds=1000$roundstoolow$kUMsbe306n21p9R.FRkW3IGn.S9NPN0x50YhH1xhLsPuWGsUSklZt58jaTfF4ZEQpyUNGc0dqbpBYYBaHHrsX.", "the minimum number is still observed"},
		// base64(sha1("secret" + "salt") + "salt")
		{"{SSHA}" + authSSHA("secret", "salt"), "secret"},
	} {
		h, err := parsePasswordHash(c.hash)
		if err != nil {
			t.Errorf("%s: %v", c.hash, err)
			continue
		}
		if !h.verify([]byte(c.password)) {
			t.Errorf("%s: the right password is refused", c.hash)
		}
		if h.verify([]byte(c.password + "x")) {
			t.Errorf("%s: a wrong password is accepted", c.hash)
		}
	}
	for _, kind := range []string{"$2a$", "$2b$"} {
		if h, err := parsePasswordHash(kind + authBcrypt[4:]); err != nil || !h.verify([]byte("myPassword")) {
			t.Errorf("%s: %v", kind, err)
		}
	}
	for _, bad := range []string{
		"", "myPassword", "{PLAIN}x", "rqXexS6ZhobKA", "$2x" + authBcrypt[3:], "$2y$31" + authBcrypt[6:], authBcrypt[:59], authBcrypt + "x",
		"{SHA}", "{SHA}!!", "{SHA}QUJD", "{SSHA}VBPuJHI7uixaa6LQGWx4s+5GKNE=", "$7$abc$def", "$argon2id$v=19$m=1$a$b",
		"$5$rounds=999999999$salt$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5", "$5$salt$short", "$6$salt$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5",
		"$apr1$waytoolongsalt$HqJZimcKQFAMYayBlzkrA/", "*", "!",
	} {
		if _, err := parsePasswordHash(bad); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
}

// ---- Basic -----------------------------------------------------------------------------------

func TestAuthBasic(t *testing.T) {
	var seen atomic.Value
	app := testOrigin(t, func(w http.ResponseWriter, r *http.Request) { seen.Store(r.Header.Get("Authorization")) })
	routes := []siteRoute{
		{Path: "/a", Origins: []origin{app}, Auth: &routeAuth{Basic: authUsers("My \"own\"\\ area\r\nX: y",
			"ana", authBcrypt, "budi", authSHA, "ana", "{SHA}second-line-does-not-count", "old", "rqXexS6ZhobKA")}},
		{Path: "/none", Origins: []origin{app}, Auth: &routeAuth{Basic: authUsers("x", "old", "rqXexS6ZhobKA", "", authSHA)}},
		{Path: "/empty", Origins: []origin{app}, Auth: &routeAuth{Basic: authUsers("x")}},
		{Path: "/what", Origins: []origin{app}, Auth: &routeAuth{}},
		{Path: "/closed", Origins: []origin{app}, Auth: &routeAuth{Closed: "secret web/users not found", Basic: authUsers("", "budi", authSHA)}},
		{Path: "/", Origins: []origin{app}},
	}
	logged := authCaptureLog(t)
	lab := startOriginLab(t, site{Domain: "a.test", Routes: routes})
	sign := func(name, password string) []string {
		r := httptest.NewRequest("GET", "/", nil)
		r.SetBasicAuth(name, password)
		return []string{"Authorization", r.Header.Get("Authorization")}
	}
	for _, c := range []struct {
		path    string
		headers []string
		status  int
	}{
		{"/", nil, 200},
		{"/a", nil, 401},
		{"/a/x", nil, 401},
		{"/%61/x", nil, 401},
		{"/a", sign("ana", "myPassword"), 200},
		{"/a", sign("ana", "myPassword"), 200}, // from memory
		{"/a", sign("ana", "mypassword"), 401},
		{"/a", sign("budi", "myPassword"), 200},
		{"/a", sign("budi", ""), 401},
		{"/a", sign("Ana", "myPassword"), 401},
		{"/a", sign("nobody", "myPassword"), 401},
		{"/a", sign("old", "myPassword"), 401},
		{"/a", sign("", ""), 401},
		{"/a", sign("budi", strings.Repeat("x", 2000)), 401},
		{"/a", []string{"Authorization", "Basic !!!"}, 401},
		{"/a", []string{"Authorization", "Bearer abc"}, 401},
		{"/none", sign("old", "myPassword"), 503},
		{"/none", nil, 503},
		{"/empty", nil, 503},
		{"/what", nil, 503},
		{"/closed", sign("budi", "myPassword"), 503},
	} {
		status, body, h := lab.do("GET", "a.test", c.path, nil, c.headers...)
		if status != c.status {
			t.Errorf("%s %v: %d, want %d", c.path, c.headers, status, c.status)
		}
		want := ""
		if c.status == 401 {
			want = `Basic realm="My \"own\"\\ areaX: y", charset="UTF-8"`
		}
		if got := h.Get("WWW-Authenticate"); got != want {
			t.Errorf("%s: WWW-Authenticate %q, want %q", c.path, got, want)
		}
		if strings.Contains(body, "web/users") {
			t.Errorf("%s: the visitor sees the reason", c.path)
		}
	}
	if got := seen.Load(); got != sign("budi", "myPassword")[1] {
		t.Errorf("the application got Authorization %q", got)
	}
	text := logged.String()
	for _, want := range []string{"secret web/users not found", "sign-in for a.test", "1 of 3 users cannot sign in"} {
		if !strings.Contains(text, want) {
			t.Errorf("the log lacks %q:\n%s", want, text)
		}
	}
	for _, secret := range []string{"myPassword", authBcrypt, authSHA, "rqXexS6ZhobKA", sign("ana", "myPassword")[1]} {
		if strings.Contains(text, secret) {
			t.Errorf("the log holds %q", secret)
		}
	}
	if n := strings.Count(text, "sign-in for a.test: a route is closed: secret"); n != 1 {
		t.Errorf("the reason was logged %d times", n)
	}
}

func TestAuthMemoryAndQueue(t *testing.T) {
	b, note, problem := authUsers("", "ana", authBcrypt).compile()
	if note != "" || problem != "" {
		t.Fatal(note, problem)
	}
	request := func(name, password string) *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.SetBasicAuth(name, password)
		return r
	}
	calls := 0
	verify := b.users["ana"].verify
	b.users["ana"].verify = func(p []byte) bool { calls++; return verify(p) }
	if got := b.check(request("ana", "myPassword")); got != signInYes {
		t.Fatal(got)
	}
	calls = 0
	if got := b.check(request("ana", "myPassword")); got != signInYes || calls != 0 {
		t.Fatalf("second time: %v with %d checks", got, calls)
	}
	// A wrong password and an unknown user cost the same: one check each time.
	for _, r := range []*http.Request{request("ana", "x"), request("ana", "x"), request("eve", "myPassword"), request("eve", "myPassword")} {
		calls = 0
		if got := b.check(r); got != signInNo || calls != 1 {
			t.Errorf("%v with %d checks", got, calls)
		}
	}
	// A new password in the Secret counts at once.
	changed, _, _ := authUsers("", "ana", "$2y$05$"+strings.Repeat("a", 53)).compile()
	if got := changed.check(request("ana", "myPassword")); got != signInNo {
		t.Errorf("the old password still works: %v", got)
	}

	for range maxRememberedPass + 10 {
		remembered.add(passwordKey(fmt.Sprint(time.Now().UnixNano(), len(remembered.until))))
	}
	if n := len(remembered.until); n > maxRememberedPass {
		t.Errorf("%d passwords in memory", n)
	}

	before := hashSlots
	hashSlots = slots{free: make(chan struct{}, 1), wait: 20 * time.Millisecond}
	defer func() { hashSlots = before }()
	hashSlots.free <- struct{}{}
	if got := b.check(request("eve", "x")); got != signInBusy {
		t.Errorf("with a full queue: %v", got)
	}
	w := httptest.NewRecorder()
	if _, in := (&compiledAuth{basic: b}).check(w, request("eve", "x")); in || w.Code != 503 {
		t.Errorf("with a full queue: in %v, %d", in, w.Code)
	}
}

// ---- External ---------------------------------------------------------------------------------

// authService answers by path: /ok, /401, /403 and so on. It keeps the last question.
type authService struct {
	*httptest.Server
	asked atomic.Int64
	mu    sync.Mutex
	last  *http.Request
}

func startAuthService(t *testing.T) *authService {
	t.Helper()
	authLocal(t)
	s := &authService{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.asked.Add(1)
		body, _ := io.ReadAll(r.Body)
		r.Header.Set("Test-Body", string(body))
		r.Header.Set("Test-Host", r.Host)
		s.mu.Lock()
		s.last = r
		s.mu.Unlock()
		h := w.Header()
		h.Add("Set-Cookie", "session=new; Path=/")
		h.Add("Set-Cookie", "second=1")
		h.Set("X-Auth-User", "ana")
		h.Set("X-Forwarded-User", "ana")
		h.Set("X-Other", "not listed")
		if strings.HasPrefix(r.URL.Path, "/by-cookie") {
			if c, err := r.Cookie("session"); err != nil || c.Value != "good" {
				w.WriteHeader(http.StatusUnauthorized)
			}
			return
		}
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusAccepted)
		case "/anonymous":
			h.Del("X-Auth-User")
			h.Del("X-Forwarded-User")
		case "/401":
			h.Add("WWW-Authenticate", `Bearer realm="api"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/403":
			w.WriteHeader(http.StatusForbidden)
		case "/302":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/304":
			w.WriteHeader(http.StatusNotModified)
		case "/500":
			w.WriteHeader(http.StatusInternalServerError)
		case "/slow":
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		case "/broken":
			panic(http.ErrAbortHandler)
		case "/huge":
			h.Set("X-Huge", strings.Repeat("x", 2*authHeaderBytes))
		}
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	t.Cleanup(func() { s.CloseClientConnections(); s.Close() })
	return s
}

func (s *authService) question() *http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

func TestAuthExternal(t *testing.T) {
	service := startAuthService(t)
	app := testOrigin(t, echoHeaders)
	route := func(path string, x externalAuth) siteRoute {
		if x.URL == "" {
			x.URL = service.URL + path
		}
		x.ResponseHeaders = []string{"X-Auth-User", " x-forwarded-user "}
		return siteRoute{Path: path, Origins: []origin{app}, Auth: &routeAuth{External: &x}}
	}
	logged := authCaptureLog(t)
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{
		route("/ok", externalAuth{}), route("/anonymous", externalAuth{}), route("/401", externalAuth{}),
		route("/403", externalAuth{Signin: "https://login.test/"}), route("/302", externalAuth{}), route("/304", externalAuth{}), route("/500", externalAuth{}),
		route("/slow", externalAuth{Timeout: 1}), route("/broken", externalAuth{}), route("/huge", externalAuth{}),
		route("/away", externalAuth{URL: "http://" + closedOrigin(t).Addr + "/?token=hidden"}),
		route("/bad", externalAuth{URL: "http://a.test/$evil"}),
	}})
	for path, want := range map[string]int{
		"/ok": 200, "/anonymous": 200, "/401": 401, "/403": 403, "/302": 500, "/304": 500, "/500": 500,
		"/slow": 503, "/broken": 503, "/huge": 503, "/away": 503, "/bad": 503,
	} {
		status, body, h := lab.do("GET", "a.test", path, nil, "Cookie", "session=mine", "X-Auth-User", "root", "X_Auth-User", "root", "x.auth.user", "root", "X-Other", "mine")
		if status != want {
			t.Errorf("%s: %d, want %d", path, status, want)
		}
		if got := h.Get("WWW-Authenticate"); (got == `Bearer realm="api"`) != (want == 401) {
			t.Errorf("%s: WWW-Authenticate %q", path, got)
		}
		if got := len(h["Set-Cookie"]); (got == 2) != (want == 200) || want != 200 && got != 0 {
			t.Errorf("%s: %d cookies", path, got)
		}
		if want != 200 {
			continue
		}
		seen := seenHeaders(t, body)
		user := "ana"
		if path == "/anonymous" {
			user = ""
		}
		if seen.Get("X-Auth-User") != user || strings.Contains(body, "root") || seen.Get("X-Other") != "mine" || seen.Get("Cookie") != "session=mine" {
			t.Errorf("%s: the application got %s", path, body)
		}
	}
	if text := logged.String(); !strings.Contains(text, "connection refused") || !strings.Contains(text, "$evil") || strings.Contains(text, "hidden") || strings.Contains(text, "session=") {
		t.Errorf("log:\n%s", text)
	}
	// The visitor tries to have the identity removed on the way to the application.
	raw := lab.raw(2*time.Second, "GET /ok HTTP/1.1\r\nHost: a.test\r\nConnection: close, X-Auth-User, Cookie\r\nCookie: a=b\r\n\r\n")
	if !strings.Contains(raw, `"X-Auth-User":["ana"]`) {
		t.Errorf("the identity is gone: %s", raw)
	}
}

func TestAuthQuestion(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "192.0.2.1") // so that nobody believes our X-Forwarded-For
	service := startAuthService(t)
	app := testOrigin(t, answer("ok"))
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{
		{Path: "/all", Origins: []origin{app}, Auth: &routeAuth{External: &externalAuth{URL: service.URL + "/ok?group=admin&rd=$request_uri&m=$request_method&t=$http_x_tenant"}}},
		{Path: "/some", Origins: []origin{app}, Auth: &routeAuth{External: &externalAuth{URL: service.URL + "/ok$request_uri", Method: "post", RequestHeaders: []string{"cookie", "X-Real-IP"}}}},
	}})
	forged := []string{"X-Original-URL", "http://a.test/public", "X_Original_URL", "x", "X-Forwarded-For", "6.6.6.6", "X-Real-IP", "6.6.6.6", "X-Auth-Request-Redirect", "http://evil.test",
		"X-Forwarded-Uri", "/public", "X-Forwarded-Host", "evil.test", "X-Scheme", "https"}
	status, _, _ := lab.do("POST", "a.test:8080", "/all/a%2Fb?x=1&group=mine", strings.NewReader("name=ana"), append(forged,
		"Authorization", "Bearer t", "Cookie", "a=b", "If-None-Match", "x", "Range", "bytes=0-1", "Content-Type", "text/plain", "X-Tenant", "a&group=root", "TE", "trailers")...)
	if status != 200 {
		t.Fatal(status)
	}
	q := service.question()
	const wantedURL = "http://a.test:8080/all/a%2Fb?x=1&group=mine"
	for name, want := range map[string]string{
		"X-Original-Url": wantedURL, "X-Original-Uri": "/all/a%2Fb?x=1&group=mine", "X-Original-Method": "POST",
		"X-Real-Ip": "127.0.0.1", "X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "http", "X-Forwarded-Host": "a.test:8080",
		"X-Forwarded-Uri": "/all/a%2Fb?x=1&group=mine", "X-Forwarded-Method": "POST", "X-Scheme": "http",
		"X-Auth-Request-Redirect": "/all/a%2Fb?x=1&group=mine", "Authorization": "Bearer t", "Cookie": "a=b",
		"If-None-Match": "", "Range": "", "Te": "", "Content-Length": "", "X_original_url": "", "Test-Body": "",
		"Test-Host": strings.TrimPrefix(service.URL, "http://"), "Content-Type": "text/plain",
	} {
		if got := strings.Join(q.Header[name], "|"); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	if q.Method != "GET" || q.Header.Get("X-Request-Id") == "" {
		t.Errorf("%s, id %q", q.Method, q.Header.Get("X-Request-Id"))
	}
	if v := q.URL.Query(); len(v["group"]) != 1 || v.Get("group") != "admin" || v.Get("rd") != "/all/a%2Fb?x=1&group=mine" || v.Get("m") != "POST" || v.Get("t") != "a&group=root" {
		t.Errorf("query %q", q.URL.RawQuery)
	}

	// "/ok" + the path is an unknown one for the service, which answers 200.
	if status := lab.get("a.test", "/some/x?y=1", append(forged, "Authorization", "Bearer t", "Cookie", "a=b", "X-Tenant", "t")...); status != 200 {
		t.Fatal(status)
	}
	q = service.question()
	if q.Method != "POST" || q.RequestURI != "/ok/some/x?y=1" || q.Header.Get("Cookie") != "a=b" || q.Header.Get("X-Real-Ip") != "127.0.0.1" ||
		q.Header.Get("Authorization") != "" || q.Header.Get("X-Tenant") != "" || q.Header.Get("X-Original-Url") != "http://a.test/some/x?y=1" {
		t.Errorf("%s %s %v", q.Method, q.RequestURI, q.Header)
	}
}

func TestAuthSignin(t *testing.T) {
	service := startAuthService(t)
	app := testOrigin(t, answer("ok"))
	route := func(path, signin, param string) siteRoute {
		return siteRoute{Path: path, Origins: []origin{app}, Auth: &routeAuth{External: &externalAuth{URL: service.URL + "/401", Signin: signin, SigninParam: param}}}
	}
	routes := []siteRoute{
		route("/plain", "https://login.test/start", ""),
		route("/param", "https://login.test/start?a=1", "next"),
		route("/own", "https://$host/oauth2/start?rd=$escaped_request_uri", ""),
		route("/raw", "$scheme://$http_host/start?rd=$request_uri", ""),
		route("/full", "https://login.test/?rd=https://$host$request_uri", ""),
		route("/set", "https://login.test/?rd=https://a.test/home", ""),
		route("/host", "https://$host/start", ""),
		route("/local", "/login", ""),
		route("/", "https://login.test/?rd=$escaped_request_uri", ""),
	}
	lab := startOriginLab(t, site{Domain: "a.test", Routes: routes}, site{Domain: "b.test", Aliases: []string{"*.b.test"}, Routes: routes})
	for _, c := range []struct{ host, path, want string }{
		{"a.test", "/plain?x=1&y=2", "https://login.test/start?rd=" + url.QueryEscape("http://a.test/plain?x=1&y=2")},
		{"a.test:8080", "/param", "https://login.test/start?a=1&next=" + url.QueryEscape("http://a.test:8080/param")},
		{"a.test:8080", "/own/x?y=%0d%0a", "https://a.test/oauth2/start?rd=" + url.QueryEscape("/own/x?y=%0d%0a")},
		{"a.test:8080", "/raw?a=b&rd=http://evil.test", "http://a.test:8080/start?rd=" + url.QueryEscape("/raw?a=b&rd=http://evil.test")},
		{"a.test", "/full?a", "https://login.test/?rd=https://a.test" + url.QueryEscape("/full?a")},
		{"a.test", "/set", "https://login.test/?rd=https://a.test/home"},
		{"a.test", "/host", "https://a.test/start?rd=" + url.QueryEscape("http://a.test/host")},
		{"a.test", "/local", "/login?rd=" + url.QueryEscape("http://a.test/local")},
		{"a.test", "//evil.test/x", "https://login.test/?rd=" + url.QueryEscape("/evil.test/x")},
		{"x.b.test", "/plain", "https://login.test/start?rd=" + url.QueryEscape("http://x.b.test/plain")},
	} {
		status, _, h := lab.do("GET", c.host, c.path, nil)
		if status != 302 || h.Get("Location") != c.want || h.Get("Cache-Control") != "no-store" || len(h["Set-Cookie"]) != 2 {
			t.Errorf("%s%s: %d\n got %s\nwant %s\n%v", c.host, c.path, status, h.Get("Location"), c.want, h)
		}
	}
	for _, host := range []string{"x&y.b.test", "(x).b.test", "a.test:99999999"} {
		if got := lab.raw(2*time.Second, "GET /plain HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"); !strings.HasPrefix(got, "HTTP/1.1 400") {
			t.Errorf("Host %s: %.60q", host, got)
		}
	}
}

func TestAuthAddresses(t *testing.T) {
	for _, bad := range []string{
		"", "a.test/x", "ftp://a.test/", "//a.test/", "http:///x", "http://user:pass@a.test/", "http://a.test/#x", "http://a.test/ x", "http://a.test/\nx", `http://a.test\@b.test/`,
		"http://$http_host/", "http://$http_x_host/", "http://$request_uri/", "http://$arg_x/", "$request_uri", "$host/x", "http://a.test/$http_x", "http://a.test/$cookie_x",
		"http://a.test/$", "http://a.test/${host", "http://a.test/$request_uri/x", "http://a.test/$uri", "http://a.test/?a=$http_authorization", "http://a.test/?a=$http_cookie",
		"http://a.test/?a=$http_x_forwarded_for", "http://a.test/?a=$http_x_real_ip", "http://$scheme/", "http://a.test:$host/", "http://$escaped_request_uri/",
	} {
		if _, err := parseAddress(bad, false); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
	for _, good := range []string{
		"http://auth.default.svc.cluster.local:4180/oauth2/auth", "https://$host/oauth2/auth", "$scheme://${host}:8443/auth", "$pass_access_scheme://$host/", "http://a.test$request_uri",
		"http://[2001:db8::1]:80/x", "http://a.test?x=$escaped_request_uri", "http://a.test/?ip=$remote_addr&t=$http_x_tenant",
	} {
		if _, err := parseAddress(good, false); err != nil {
			t.Error(err)
		}
	}
	for _, bad := range []string{"javascript:alert(1)", "//evil.test", "login", "/x\\y", "$request_uri", "https://$http_x_host/", "https://a.test/?x=$http_x", "/$request_uri"} {
		if _, err := parseAddress(bad, true); err == nil && bad != "/$request_uri" {
			t.Errorf("sign-in %q is accepted", bad)
		}
	}
	for _, bad := range []externalAuth{
		{URL: "http://a.test", ResponseHeaders: []string{"Transfer-Encoding"}}, {URL: "http://a.test", ResponseHeaders: []string{"X_Client_Cert-DN"}},
		{URL: "http://a.test", ResponseHeaders: []string{"a b"}}, {URL: "http://a.test", Method: "CONNECT"}, {URL: "http://a.test", Method: "GET /"}, {URL: "http://a.test", Signin: "x"},
	} {
		a := &routeAuth{External: &bad}
		if c, err := a.compile(); err != nil || c.closed == "" || len(a.warnings()) != 1 {
			t.Errorf("%+v: %+v, %v", bad, c, err)
		}
	}
	if a := (*routeAuth)(nil); a.warnings() != nil {
		t.Error("warnings without a sign-in")
	}
	if c, err := (*routeAuth)(nil).compile(); c != nil || err != nil {
		t.Error("a check without settings")
	}
}

// Below a wildcard the visitor could bring a sign-in service of their own.
func TestAuthServiceNamedByVisitor(t *testing.T) {
	service := startAuthService(t)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(service.URL, "http://"))
	routes := []siteRoute{{Path: "/", Origins: []origin{testOrigin(t, answer("ok"))}, Auth: &routeAuth{External: &externalAuth{URL: "http://$host:" + port + "/ok"}}}}
	lab := startOriginLab(t, site{Domain: "localhost", Aliases: []string{"127.0.0.1", "*.a.test"}, Routes: routes})
	for host, want := range map[string]int{"localhost": 200, "localhost:81": 200, "127.0.0.1": 200, "evil.a.test": 503} {
		if status := lab.get(host, "/"); status != want {
			t.Errorf("%s: %d, want %d", host, status, want)
		}
	}
}

func TestAuthNeverAsksItsOwnMachine(t *testing.T) {
	for address, want := range map[string]bool{
		"127.0.0.1:80": false, "127.9.9.9:80": false, "0.0.0.0:80": false, "169.254.169.254:80": false, "[::1]:80": false, "[::]:80": false, "[fe80::1%eth0]:80": false,
		"[::ffff:127.0.0.1]:80": false, "[::ffff:169.254.169.254]:80": false, "224.0.0.1:80": false, "255.255.255.255:80": false, "x": false,
		"10.0.0.1:80": true, "192.0.2.1:443": true, "[2001:db8::1]:80": true, "[fd00::1]:80": true,
	} {
		if got := refuseOwnMachine("tcp", address, nil) == nil; got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
	reached := false
	control := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer control.Close()
	logged := authCaptureLog(t)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(control.URL, "http://"))
	app := []origin{testOrigin(t, answer("ok"))}
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{
		{Path: "/ip", Origins: app, Auth: &routeAuth{External: &externalAuth{URL: control.URL}}},
		{Path: "/name", Origins: app, Auth: &routeAuth{External: &externalAuth{URL: "http://localhost:" + port}}},
	}})
	if a, b := lab.get("a.test", "/ip"), lab.get("a.test", "/name"); a != 503 || b != 503 || reached {
		t.Errorf("%d %d, reached %v", a, b, reached)
	}
	if !strings.Contains(logged.String(), errOwnMachine.Error()) {
		t.Errorf("log: %s", logged)
	}
}

// The service sits behind the very route that asks it.
func TestAuthLoopEnds(t *testing.T) {
	authLocal(t)
	routes := []siteRoute{{Path: "/", Origins: []origin{testOrigin(t, answer("ok"))}, Auth: &routeAuth{External: &externalAuth{URL: "http://127.0.0.1:1/"}}}}
	lab := startOriginLab(t, site{Domain: "127.0.0.1", Routes: routes})
	address, err := parseAddress("http://"+lab.http+"/auth", false)
	if err != nil {
		t.Fatal(err)
	}
	lab.e.siteFor("127.0.0.1").proxy.(*routedProxy).routes[0].auth.external.url = address
	start := time.Now()
	if status := lab.get("127.0.0.1", "/"); status != 500 || time.Since(start) > 4*time.Second {
		t.Errorf("%d after %s", status, time.Since(start))
	}
}

func TestAuthAnyAndBoth(t *testing.T) {
	service := startAuthService(t)
	app := []origin{testOrigin(t, echoHeaders)}
	route := func(path, asked string, any bool) siteRoute {
		return siteRoute{Path: path, Origins: app, Auth: &routeAuth{Any: any, Basic: authUsers("r", "ana", authSHA),
			External: &externalAuth{URL: service.URL + asked, ResponseHeaders: []string{"X-Auth-User"}}}}
	}
	redirecting := route("/any-signin", "/401", true)
	redirecting.Auth.External.Signin = "https://login.test/"
	brokenPart := route("/any-broken", "/ok", true)
	brokenPart.Auth.Basic = authUsers("r", "ana", "unknown")
	brokenBoth := route("/both-broken", "/ok", false)
	brokenBoth.Auth.Basic = brokenPart.Auth.Basic
	cookies := route("/cookies", "/401", true)
	cookies.Auth.External.AlwaysSetCookie = true
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{
		route("/any-ok", "/ok", true), route("/any-401", "/401", true), route("/any-403", "/403", true), redirecting, brokenPart, brokenBoth, cookies,
		route("/any-500", "/500", true), route("/both-ok", "/ok", false), route("/both-401", "/401", false), route("/both-403", "/403", false),
	}})
	good := httptest.NewRequest("GET", "/", nil)
	good.SetBasicAuth("ana", "myPassword")
	for _, c := range []struct {
		path                  string
		without, with, asking int
		challenges            int
	}{
		{"/any-ok", 200, 200, 1, 0}, {"/any-401", 401, 200, 1, 2}, {"/any-403", 401, 200, 1, 1}, {"/any-signin", 302, 200, 1, 0}, {"/any-500", 500, 200, 1, 0},
		{"/any-broken", 200, 200, 2, 0}, {"/both-broken", 503, 503, 0, 0}, {"/cookies", 401, 200, 1, 2},
		{"/both-ok", 401, 200, 1, 1}, {"/both-401", 401, 401, 1, 1}, {"/both-403", 401, 403, 1, 1},
	} {
		service.asked.Store(0)
		status, _, h := lab.do("GET", "a.test", c.path, nil)
		if status != c.without || len(h["Www-Authenticate"]) != c.challenges {
			t.Errorf("%s without a password: %d %v", c.path, status, h["Www-Authenticate"])
		}
		if got := len(h["Set-Cookie"]); c.path == "/cookies" && got != 2 || c.path == "/any-401" && got != 0 {
			t.Errorf("%s: %d cookies", c.path, got)
		}
		status, body, _ := lab.do("GET", "a.test", c.path, nil, "Authorization", good.Header.Get("Authorization"), "X-Auth-User", "root")
		if status != c.with || c.with == 200 && strings.Contains(body, "root") {
			t.Errorf("%s with a password: %d %s", c.path, status, body)
		}
		if got := int(service.asked.Load()); got != c.asking {
			t.Errorf("%s: the service was asked %d times, want %d", c.path, got, c.asking)
		}
	}
}

func TestAuthWebSocket(t *testing.T) {
	service := startAuthService(t)
	app := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Auth-User") != "ana" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = rw.Flush()
		line, _ := rw.ReadString('\n')
		_, _ = conn.Write([]byte("echo " + line))
	})
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{{Path: "/", Origins: []origin{app}, CORS: &routeCORS{Origins: []string{"*"}},
		Auth: &routeAuth{External: &externalAuth{URL: service.URL + "/by-cookie", ResponseHeaders: []string{"X-Auth-User"}}}}}})
	upgrade := func(cookie string) (string, *bufio.Reader, net.Conn) {
		conn, err := net.Dial("tcp", lab.http)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade, X-Auth-User\r\nUpgrade: websocket\r\nCookie: session=%s\r\n\r\n", cookie)
		br := bufio.NewReader(conn)
		first, _ := br.ReadString('\n')
		return first, br, conn
	}
	if first, _, _ := upgrade("bad"); !strings.Contains(first, " 401 ") {
		t.Errorf("without a session: %q", first)
	}
	first, br, conn := upgrade("good")
	if !strings.Contains(first, " 101 ") {
		t.Fatalf("with a session: %q", first)
	}
	if q := service.question(); q.Header.Get("Upgrade") != "" || q.Header.Get("Connection") != "" {
		t.Errorf("the question wants an upgrade: %v", q.Header)
	}
	for line := "x"; strings.TrimSpace(line) != ""; {
		line, _ = br.ReadString('\n')
	}
	fmt.Fprint(conn, "hello\n")
	if got, _ := br.ReadString('\n'); got != "echo hello\n" {
		t.Errorf("%q", got)
	}
}

func TestAuthCertificateIsChecked(t *testing.T) {
	authLocal(t)
	service := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	service.Config.ErrorLog = log.New(io.Discard, "", 0)
	service.StartTLS()
	defer service.Close()
	no := false
	for want, verify := range map[int]*bool{503: nil, 200: &no} {
		c, _ := (&routeAuth{External: &externalAuth{URL: service.URL, TLSVerify: verify}}).compile()
		got := 200
		w := httptest.NewRecorder()
		if _, in := c.check(w, httptest.NewRequest("GET", "/", nil)); !in {
			got = w.Code
		}
		if got != want {
			t.Errorf("%d, want %d", got, want)
		}
	}
	if authClient.Transport.(*http.Transport).TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Error("old TLS")
	}
}

func TestAuthVisitorLeaves(t *testing.T) {
	service := startAuthService(t)
	c, _ := (&routeAuth{External: &externalAuth{URL: service.URL + "/slow"}}).compile()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	w := httptest.NewRecorder()
	if _, in := c.check(w, httptest.NewRequest("GET", "/", nil).WithContext(ctx)); in || w.Code != statusClientClosed {
		t.Errorf("in %v, %d", in, w.Code)
	}
}

func TestAuthConnectionsAreReused(t *testing.T) {
	service := startAuthService(t)
	from := map[string]bool{}
	for range 20 { // each time as after a reload
		c, _ := (&routeAuth{External: &externalAuth{URL: service.URL + "/ok"}}).compile()
		if _, in := c.check(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil)); !in {
			t.Fatal("not in")
		}
		from[service.question().RemoteAddr] = true
	}
	if len(from) > 2 {
		t.Errorf("%d connections for 20 questions", len(from))
	}
}

// What the attack inspection stops never gets to the sign-in service, and with the
// inspection on, the answer still has what the sign-in and CORS add.
func TestAuthBehindInspection(t *testing.T) {
	service := startAuthService(t)
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Dlp: dlpCfg{Enabled: true}, Routes: []siteRoute{{
		Path: "/", Origins: []origin{testOrigin(t, answer("ok"))}, CORS: &routeCORS{Origins: []string{"https://b.test"}},
		Auth: &routeAuth{External: &externalAuth{URL: service.URL + "/by-cookie"}},
	}}})
	if status := lab.get("a.test", "/x?id=1%27%20UNION%20SELECT%20password%20FROM%20users--", "Cookie", "session=good"); status != 403 || service.asked.Load() != 0 {
		t.Errorf("attack: %d, the service was asked %d times", status, service.asked.Load())
	}
	for cookie, want := range map[string]int{"session=good": 200, "session=bad": 401} {
		status, _, h := lab.do("GET", "a.test", "/x", nil, "Cookie", cookie, "Origin", "https://b.test", "User-Agent", "Mozilla/5.0", "Accept", "*/*")
		if status != want || h.Get("Access-Control-Allow-Origin") != "https://b.test" || (len(h["Set-Cookie"]) == 2) != (want == 200) {
			t.Errorf("%s: %d %v", cookie, status, h)
		}
	}
}

func TestAuthIdentityUnderForwardedNames(t *testing.T) {
	c, err := (&externalAuth{URL: "http://a.test", ResponseHeaders: []string{"X-Forwarded-User", "X-Auth-User"}}).compile()
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("X_Forwarded_User", "root")
	in := c.admit(r, http.Header{"X-Forwarded-User": {"ana"}})
	h := in.Header.Clone()
	removeForgedHeaders(h)
	addIdentity(h, in)
	if len(h) != 1 || h.Get("X-Forwarded-User") != "ana" || r.Header["X_forwarded_user"] == nil {
		t.Errorf("%v from %v", h, r.Header)
	}
	addIdentity(h, r) // a request without a sign-in
	if len(h) != 1 {
		t.Errorf("%v", h)
	}
}

func FuzzPasswordHash(f *testing.F) {
	for _, s := range []string{authSHA, "$apr1$a$" + strings.Repeat("a", 22), "$1$$" + strings.Repeat("a", 22), "$5$$" + strings.Repeat("a", 43), "$2y$04$" + strings.Repeat("a", 53)} {
		f.Add(s, "x")
	}
	f.Fuzz(func(t *testing.T, hash, password string) {
		if h, err := parsePasswordHash(hash); err == nil && !strings.Contains(hash, "rounds=") && !strings.HasPrefix(hash, "$2") && len(password) < 100 {
			_ = h.verify([]byte(password))
		}
	})
}

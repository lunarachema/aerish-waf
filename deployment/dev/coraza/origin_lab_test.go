package main

// Test bench for the origin, TLS and client address code: a real engine behind real
// listeners, wired like engine.serve, in front of small test origins.

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type originLab struct {
	t     *testing.T
	e     *engine
	http  string // host:port of the plain listener
	https string
	certs string // CERTS_DIR
}

// startOriginLab serves sites. Sites without a mode are "off": no CRS, so tests are fast.
func startOriginLab(t *testing.T, sites ...site) *originLab {
	t.Helper()
	dir := t.TempDir()
	certs := os.Getenv("CERTS_DIR")
	if certs == "" {
		certs = filepath.Join(dir, "certs")
		t.Setenv("CERTS_DIR", certs)
	}
	for i := range sites {
		if sites[i].Mode == "" {
			sites[i].Mode = "off"
		}
	}
	b, err := json.Marshal(sites)
	if err != nil {
		t.Fatal(err)
	}
	store := filepath.Join(dir, "sites.json")
	if err := os.WriteFile(store, b, 0o644); err != nil {
		t.Fatal(err)
	}
	override, _ := overrideEnv()
	lab := &originLab{t: t, e: newEngine(store, "standard", override), certs: certs}
	t.Cleanup(lab.e.close)
	proxied := func(l net.Listener) net.Listener {
		return lab.e.proxyListener(l)
	}
	lab.http = lab.serve(lab.e.dataServer(""), proxied)
	secure := lab.e.dataServer("")
	secure.TLSConfig = lab.e.certs.config()
	lab.https = lab.serve(secure, func(l net.Listener) net.Listener { return tls.NewListener(proxied(l), secure.TLSConfig) })
	return lab
}

func (l *originLab) serve(srv *http.Server, wrap func(net.Listener) net.Listener) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		l.t.Fatal(err)
	}
	srv.ErrorLog = log.New(io.Discard, "", 0)
	go func() { _ = srv.Serve(wrap(ln)) }()
	l.t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// patience ends the wait for an engine that hangs; no test measures it. On a busy CI
// machine one large request takes more than ten seconds with -race.
const patience = time.Minute

// do sends one request on a fresh connection and returns status, body and headers.
func (l *originLab) do(method, host, path string, body io.Reader, headers ...string) (int, string, http.Header) {
	l.t.Helper()
	req, err := http.NewRequest(method, "http://"+l.http+path, body)
	if err != nil {
		l.t.Fatal(err)
	}
	req.Host = host
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	client := &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true, DisableCompression: true},
		Timeout:       patience,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Do(req)
	if err != nil {
		return 0, err.Error(), nil
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), res.Header
}

func (l *originLab) get(host, path string, headers ...string) int {
	l.t.Helper()
	status, _, _ := l.do("GET", host, path, nil, headers...)
	return status
}

// raw writes bytes to the plain listener and returns everything answered within wait.
func (l *originLab) raw(wait time.Duration, chunks ...string) string {
	l.t.Helper()
	c, err := net.Dial("tcp", l.http)
	if err != nil {
		l.t.Fatal(err)
	}
	defer c.Close()
	for _, chunk := range chunks {
		if _, err := io.WriteString(c, chunk); err != nil {
			break
		}
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	b, _ := io.ReadAll(c)
	return string(b)
}

// testOrigin starts an origin server and returns its entry for a site.
func testOrigin(t *testing.T, h http.HandlerFunc) origin {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(func() { srv.CloseClientConnections(); srv.Close() })
	return originEntry(srv.URL)
}

func originEntry(rawURL string) origin {
	u, _ := url.Parse(rawURL)
	return origin{Scheme: u.Scheme, Addr: u.Host}
}

// closedOrigin is an address where nothing listens.
func closedOrigin(t *testing.T) origin {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return origin{Scheme: "http", Addr: ln.Addr().String()}
}

// answer returns an origin handler that says which origin answered.
func answer(name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, name)
	}
}

// echoHeaders answers with the request as the origin saw it.
func echoHeaders(w http.ResponseWriter, r *http.Request) {
	h := r.Header.Clone()
	h.Set("Host", r.Host)
	h.Set("Url", r.RequestURI)
	_ = json.NewEncoder(w).Encode(h)
}

func seenHeaders(t *testing.T, body string) http.Header {
	t.Helper()
	h := http.Header{}
	if err := json.NewDecoder(strings.NewReader(body)).Decode(&h); err != nil {
		t.Fatalf("not an echo answer: %q", body)
	}
	return h
}

// setResponseTimeout sets a time the settings cannot express (they are in seconds). Call
// it before the first request.
func setResponseTimeout(lab *originLab, domain string, d time.Duration) {
	lab.e.siteFor(domain).proxy.(*siteProxy).pool.responseTimeout = d
}

// buildRouter compiles sites the way the engine does.
func buildRouter(sites []site, defaultPolicy, engineOverride string) *router {
	entries := make([]siteEntry, len(sites))
	for i, s := range sites {
		entries[i].site = s
	}
	return newRouterBuilder(defaultPolicy, engineOverride, nil).build(nil, entries)
}

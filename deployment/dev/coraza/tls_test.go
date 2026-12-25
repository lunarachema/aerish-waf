package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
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

// testCA signs certificates for the tests.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func pemBlock(kind string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, pem: pemBlock("CERTIFICATE", der)}
}

var testSerial int64 = 100

// issue returns a certificate and key in PEM for the given names. Older TLS versions need
// RSA in some clients, so both kinds are offered.
func (ca *testCA) issue(t *testing.T, useRSA bool, cn string, names ...string) (certPEM, keyPEM string) {
	t.Helper()
	testSerial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(testSerial), Subject: pkix.Name{CommonName: cn}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	var key any
	var public any
	if useRSA {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		key, public = k, &k.PublicKey
	} else {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key, public = k, &k.PublicKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, public, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pemBlock("CERTIFICATE", der), pemBlock("PRIVATE KEY", keyDER)
}

func storeCert(t *testing.T, dir, folder, certPEM, keyPEM string) {
	t.Helper()
	path := filepath.Join(dir, folder)
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{certFileName: certPEM, keyFileName: keyPEM} {
		if err := os.WriteFile(filepath.Join(path, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// httpsGet asks for host on a connection made for the name sni.
func (l *originLab) httpsGet(sni, host string, cfg *tls.Config) (status int, body string, err error) {
	c := &tls.Config{}
	if cfg != nil {
		c = cfg.Clone()
	}
	c.ServerName, c.InsecureSkipVerify = sni, true
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: c, DisableKeepAlives: true}}
	req, _ := http.NewRequest("GET", "https://"+l.https+"/", nil)
	req.Host = host
	res, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b), nil
}

// gopath2, gotls2, conssites2: "require" holds for every way in.
func TestClientCertificateCannotBeAvoided(t *testing.T) {
	ca, other := newTestCA(t), newTestCA(t)
	certs := t.TempDir()
	t.Setenv("CERTS_DIR", certs)
	for _, name := range []string{"secret.test", "open.test"} {
		cert, key := ca.issue(t, false, name, name, "www."+name)
		storeCert(t, certs, name, cert, key)
	}
	o := testOrigin(t, echoHeaders)
	lab := startOriginLab(t,
		site{Domain: "secret.test", Aliases: []string{"www.secret.test"}, Origins: []origin{o}, Mtls: siteMTLS{Enabled: true, CAPem: ca.pem}},
		site{Domain: "open.test", Origins: []origin{o}})
	pair := func(ca *testCA, cn string) *tls.Config {
		certPEM, keyPEM := ca.issue(t, false, cn)
		c, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Config{Certificates: []tls.Certificate{c}}
	}
	good := pair(ca, "budi")

	for _, name := range []string{"secret.test", "www.secret.test"} {
		status, body, err := lab.httpsGet(name, name, good)
		if err != nil || status != 200 {
			t.Fatalf("%s with certificate: %d %v", name, status, err)
		}
		if h := seenHeaders(t, body); h.Get("X-Client-Cert-Verify") != "SUCCESS" || h.Get("X-Client-Cert-Dn") != "CN=budi" {
			t.Errorf("origin was told %q %q", h.Get("X-Client-Cert-Verify"), h.Get("X-Client-Cert-Dn"))
		}
		if _, _, err := lab.httpsGet(name, name, nil); err == nil {
			t.Errorf("%s without certificate was served", name)
		}
	}
	if _, _, err := lab.httpsGet("secret.test", "secret.test", pair(other, "budi")); err == nil {
		t.Error("a certificate of another CA was accepted")
	}
	for _, sni := range []string{"open.test", "unknown.test"} {
		if status, _, err := lab.httpsGet(sni, "secret.test", nil); err == nil && status != 421 {
			t.Errorf("with the name %s in the handshake: %d, want 421", sni, status)
		}
	}
	if status, _, _ := lab.httpsGet("secret.test", "open.test", good); status != 421 {
		t.Errorf("a connection for secret.test was used for open.test: %d", status)
	}
	for _, name := range []string{"secret.test", "www.secret.test", "SECRET.test."} {
		if status := lab.get(name, "/", "X-Forwarded-Proto", "https", "X-Client-Cert-Verify", "SUCCESS"); status != 403 {
			t.Errorf("%s over plain HTTP: %d, want 403", name, status)
		}
	}

	// A session of an open site cannot be continued on the protected one.
	cache := &tls.Config{ClientSessionCache: tls.NewLRUClientSessionCache(8)}
	for range 2 {
		if status, _, err := lab.httpsGet("open.test", "open.test", cache); status != 200 {
			t.Fatalf("open.test: %d %v", status, err)
		}
	}
	if status, _, err := lab.httpsGet("secret.test", "secret.test", cache); err == nil && status == 200 {
		t.Error("a resumed session got in without a certificate")
	}
}

func (l *originLab) servedCert(name string) string {
	c, err := tls.Dial("tcp", l.https, &tls.Config{ServerName: name, InsecureSkipVerify: true})
	if err != nil {
		return "error"
	}
	defer c.Close()
	return c.ConnectionState().PeerCertificates[0].Subject.CommonName
}

// gotls15: a certificate that cannot be used never replaces a working one. Wildcard
// folders and aliases find their certificate; strange names never become a path.
func TestCertificateSelection(t *testing.T) {
	ca, certs := newTestCA(t), t.TempDir()
	t.Setenv("CERTS_DIR", certs)
	first, firstKey := ca.issue(t, false, "first", "a.test", "alias.test")
	storeCert(t, certs, "a.test", first, firstKey)
	wild, wildKey := ca.issue(t, true, "wild", "*.b.test")
	storeCert(t, certs, "_.b.test", wild, wildKey)
	o := testOrigin(t, answer("ok"))
	lab := startOriginLab(t, site{Domain: "a.test", Aliases: []string{"alias.test"}, Origins: []origin{o}}, site{Domain: "x.b.test", Origins: []origin{o}})
	for name, want := range map[string]string{
		"a.test": "first", "A.test": "first", "alias.test": "first", "x.b.test": "wild", "other.b.test": "wild",
		"deep.x.b.test": "error", "unknown.test": "error", "..": "error", "a.test/../a.test": "error",
	} {
		if got := lab.servedCert(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}

	second, secondKey := ca.issue(t, false, "second", "a.test")
	later := time.Now().Add(2 * time.Second)
	write := func(name, content string) {
		path := filepath.Join(certs, "a.test", name)
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		later = later.Add(time.Second)
		_ = os.Chtimes(path, later, later)
	}
	write(certFileName, second) // the key is still the old one
	if got := lab.servedCert("a.test"); got != "first" {
		t.Errorf("half replaced: %s", got)
	}
	write(keyFileName, secondKey)
	if got := lab.servedCert("a.test"); got != "second" {
		t.Errorf("replaced: %s", got)
	}
	write(certFileName, "garbage")
	if got := lab.servedCert("a.test"); got != "second" {
		t.Errorf("damaged: %s", got)
	}
	_ = os.RemoveAll(filepath.Join(certs, "a.test"))
	if got := lab.servedCert("a.test"); got != "second" {
		t.Errorf("deleted while running: %s", got)
	}
}

// gotls19: the minimum version of a site is what clients really get, 1.1 included.
func TestMinimumTLSVersion(t *testing.T) {
	ca, certs := newTestCA(t), t.TempDir()
	t.Setenv("CERTS_DIR", certs)
	o := testOrigin(t, answer("ok"))
	var sites []site
	for _, v := range []string{"", "1.1", "1.3"} {
		name := "v" + strings.ReplaceAll(v, ".", "") + ".test"
		cert, key := ca.issue(t, true, name, name)
		storeCert(t, certs, name, cert, key)
		sites = append(sites, site{Domain: name, TLSMin: v, Origins: []origin{o}})
	}
	lab := startOriginLab(t, sites...)
	for _, c := range []struct {
		name    string
		version uint16
		ok      bool
	}{
		{"v.test", tls.VersionTLS11, false}, {"v.test", tls.VersionTLS12, true}, {"v.test", tls.VersionTLS13, true},
		{"v11.test", tls.VersionTLS11, true}, {"v11.test", tls.VersionTLS10, false}, {"v11.test", tls.VersionTLS13, true},
		{"v13.test", tls.VersionTLS12, false}, {"v13.test", tls.VersionTLS13, true},
	} {
		status, _, err := lab.httpsGet(c.name, c.name, &tls.Config{MinVersion: c.version, MaxVersion: c.version})
		if (err == nil && status == 200) != c.ok {
			t.Errorf("%s with %s: %d %v", c.name, tls.VersionName(c.version), status, err)
		}
	}
	if status, _, _ := lab.httpsGet("v.test", "v13.test", &tls.Config{MaxVersion: tls.VersionTLS12}); status != 421 {
		t.Errorf("TLS 1.2 connection of another site: %d, want 421", status)
	}
}

// https origins are verified; ca_pem, server_name and tls_verify change how.
func TestOriginCertificateIsVerified(t *testing.T) {
	ca := newTestCA(t)
	certPEM, keyPEM := ca.issue(t, false, "origin", "internal.lan")
	pair, _ := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	srv := httptest.NewUnstartedServer(answer("ok"))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.Config.ErrorLog = nil
	srv.StartTLS()
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	o := []origin{{Scheme: "https", Addr: u.Host}}
	off := false
	lab := startOriginLab(t,
		site{Domain: "unknown-ca.test", Origins: o},
		site{Domain: "wrong-name.test", Origins: o, OriginOptions: originOptions{CAPem: ca.pem}},
		site{Domain: "right.test", Origins: o, OriginOptions: originOptions{CAPem: ca.pem, ServerName: "internal.lan"}},
		site{Domain: "unchecked.test", Origins: o, OriginOptions: originOptions{TLSVerify: &off}})
	for host, want := range map[string]int{"unknown-ca.test": 502, "wrong-name.test": 502, "right.test": 200, "unchecked.test": 200} {
		if got := lab.get(host, "/"); got != want {
			t.Errorf("%s: %d, want %d", host, got, want)
		}
	}
}

// The client address in front of TLS: the PROXY header comes before the handshake.
func TestProxyProtocolBeforeTLS(t *testing.T) {
	ca, certs := newTestCA(t), t.TempDir()
	t.Setenv("CERTS_DIR", certs)
	cert, key := ca.issue(t, false, "a.test", "a.test")
	storeCert(t, certs, "a.test", cert, key)
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, echoHeaders)}})
	raw, err := net.Dial("tcp", lab.https)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_, _ = io.WriteString(raw, proxyV2("203.0.113.5"))
	c := tls.Client(raw, &tls.Config{ServerName: "a.test", InsecureSkipVerify: true})
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
	b, _ := io.ReadAll(c)
	_, body, _ := strings.Cut(string(b), "\r\n\r\n")
	if h := seenHeaders(t, body); h.Get("X-Real-Ip") != "203.0.113.5" || h.Get("X-Forwarded-Proto") != "https" {
		t.Errorf("origin saw %q %q", h.Get("X-Real-Ip"), h.Get("X-Forwarded-Proto"))
	}
}

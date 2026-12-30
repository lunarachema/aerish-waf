package main

// HTTPS: which certificate a name gets, which TLS version it needs and whether a client
// certificate is asked for. Everything is looked up at handshake time from the live
// configuration and the certificate folder the Console writes:
//
//	<CERTS_DIR>/<domain>/fullchain.pem, privkey.pem   certificate of a site
//	<CERTS_DIR>/_.<domain>/...                        wildcard for every name directly below
//	<CERTS_DIR>/_default/...                          for everybody else; optional
//	<CERTS_DIR>/<domain>/client-ca.pem                CA of client certificates, if not in sites.json

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	certFileName     = "fullchain.pem"
	keyFileName      = "privkey.pem"
	clientCAFileName = "client-ca.pem"
	// defaultCertFolder is for names without a certificate and for clients without SNI. It
	// starts with "_", so no host name can lead to it.
	defaultCertFolder = "_default"
)

// modernCipherSuites is for TLS 1.2; Go fixes the ones of TLS 1.3.
var modernCipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
}

// legacyCipherSuites are the only ones TLS 1.1 knows (still with forward secrecy). Used
// only for sites whose owner chose tls_min 1.1 for old devices.
var legacyCipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
}

// tlsMinVersion reads tls_min: "1.1", "1.2" or "1.3"; anything else is 1.2.
func tlsMinVersion(s string) uint16 {
	switch strings.TrimSpace(s) {
	case "1.1":
		return tls.VersionTLS11
	case "1.3":
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

// certStore serves certificates and TLS settings by server name.
type certStore struct {
	dir     string
	siteFor func(host string) *siteHandler
	// missing returns the domain of the site that should answer for host and cannot, because
	// its settings do not work. Visitors need a certificate to read that. nil = nobody knows.
	missing func(host string) string

	mu      sync.Mutex
	certs   map[string]*certEntry  // by folder name
	configs map[string]*siteConfig // by site domain
	pools   map[string]*caEntry    // by site domain, for client-ca.pem
}

func newCertStore(dir string, siteFor func(string) *siteHandler) *certStore {
	return &certStore{
		dir: dir, siteFor: siteFor,
		certs: map[string]*certEntry{}, configs: map[string]*siteConfig{}, pools: map[string]*caEntry{},
	}
}

func (s *certStore) config() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		CipherSuites:       modernCipherSuites,
		GetCertificate:     s.certificate,
		GetConfigForClient: s.configFor,
		NextProtos:         []string{"h2", "http/1.1"},
	}
}

// ---- Certificates ---------------------------------------------------------------

// certEntry is the last usable certificate of one folder. A pair that does not work (half
// written, key of another certificate) never replaces a working one.
type certEntry struct {
	cert   *tls.Certificate // nil = there never was a usable one
	seen   [2]fileStamp     // of the files last read
	err    error            // of that reading
	logged time.Time
}

func (s *certStore) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := hostOnly(hello.ServerName)
	err := errors.New("aerish-tls: the client did not say which site it wants (no SNI)")
	if name != "" {
		var cert *tls.Certificate
		if cert, err = s.certificateFor(name); err == nil {
			return cert, nil
		}
	}
	// The ingress controller always stores one; elsewhere the folder does not exist.
	if cert, defaultErr := s.load(defaultCertFolder); defaultErr == nil {
		return cert, nil
	}
	return nil, err
}

// certificateFor returns the first certificate that really covers name; failing that,
// any the site has, so the visitor sees a browser warning and not a dead connection.
func (s *certStore) certificateFor(name string) (*tls.Certificate, error) {
	var fallback *tls.Certificate
	var firstErr error
	for _, folder := range s.certFolders(name) {
		cert, err := s.load(folder)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if cert.Leaf.VerifyHostname(name) == nil && time.Now().Before(cert.Leaf.NotAfter) {
			return cert, nil
		}
		if fallback == nil {
			fallback = cert
		}
	}
	if fallback != nil {
		return fallback, nil
	}
	if firstErr == nil {
		firstErr = errors.New("not a valid name")
	}
	return nil, fmt.Errorf("aerish-tls: no certificate for %q: %w", name, firstErr)
}

// certFolders lists where the certificate for name may be, best first. name comes from
// the network, so nothing but a plain host name may become part of a path.
func (s *certStore) certFolders(name string) []string {
	var out []string
	add := func(folder string) {
		if !safeFolderName(folder) {
			return
		}
		for _, have := range out {
			if have == folder {
				return
			}
		}
		out = append(out, folder)
	}
	add(name)
	domain := ""
	if sh := s.siteFor(name); sh != nil {
		domain = sh.domain
	} else if s.missing != nil {
		domain = s.missing(name)
	}
	add(domain)
	if parent, ok := strings.CutPrefix(domain, "*."); ok {
		add("_." + parent) // the visitor's name may lie deeper (wildcard_deep)
	}
	if _, parent, ok := strings.Cut(name, "."); ok {
		add("_." + parent)
	}
	return out
}

func safeFolderName(name string) bool {
	if name == "" || len(name) > 255 || strings.HasPrefix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	return strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-_.") == ""
}

// load returns the certificate of a folder, reading it again when a file changed.
func (s *certStore) load(folder string) (*tls.Certificate, error) {
	certPath, keyPath := filepath.Join(s.dir, folder, certFileName), filepath.Join(s.dir, folder, keyFileName)
	certStamp, err := stampOf(certPath)
	keyStamp, keyErr := stampOf(keyPath)
	if err == nil {
		err = keyErr
	}
	seen := [2]fileStamp{certStamp, keyStamp}

	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.certs[folder]
	if e == nil {
		if err != nil {
			return nil, err // nothing is kept for names that never had a certificate
		}
		e = &certEntry{}
		s.certs[folder] = e
	}
	if err == nil {
		if e.seen != seen {
			e.seen = seen
			var cert tls.Certificate
			if cert, e.err = readCertificate(certPath, keyPath); e.err == nil {
				e.cert = &cert
			}
		}
		err = e.err
	}
	if err != nil && time.Since(e.logged) >= time.Minute {
		e.logged = time.Now()
		log.Printf("[aerish-coraza-tls] the certificate in %s cannot be used (still serving the previous one: %v): %v", folder, e.cert != nil, err)
	}
	if e.cert == nil {
		return nil, err
	}
	return e.cert, nil
}

func readCertificate(certPath, keyPath string) (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return cert, err
	}
	if cert.Leaf == nil {
		cert.Leaf, err = x509.ParseCertificate(cert.Certificate[0])
	}
	return cert, err
}

// expiry returns when the certificate served for a site ends.
func (s *certStore) expiry(domain string) (time.Time, bool) {
	cert, err := s.certificateFor(domain)
	if err != nil {
		return time.Time{}, false
	}
	return cert.Leaf.NotAfter, true
}

// ---- Settings per site ------------------------------------------------------------

// siteConfig caches the TLS settings of a site that differs from the standard. Keeping
// one tls.Config per site also keeps its session tickets separate: a session that began
// without a client certificate cannot be resumed on a site that needs one.
type siteConfig struct {
	minVersion uint16
	auth       tls.ClientAuthType
	pool       *x509.CertPool
	cfg        *tls.Config
}

// configFor returns nil for sites with standard settings.
func (s *certStore) configFor(hello *tls.ClientHelloInfo) (*tls.Config, error) {
	if c, ok := hello.Conn.(*proxyConn); ok && slices.Contains(hello.SupportedProtos, "h2") {
		c.unfolds.http2.Store(true) // it is our first choice
	}
	sh := s.siteFor(hostOnly(hello.ServerName))
	if sh == nil || (sh.tlsMin == tls.VersionTLS12 && !sh.mtls.Enabled) {
		return nil, nil
	}
	want := siteConfig{minVersion: sh.tlsMin, auth: tls.NoClientCert}
	if sh.mtls.Enabled {
		pool, err := s.clientCAs(sh)
		switch {
		case err == nil && sh.mtls.required():
			want.auth, want.pool = tls.RequireAndVerifyClientCert, pool
		case err == nil:
			want.auth, want.pool = tls.VerifyClientCertIfGiven, pool
		case sh.mtls.required():
			return nil, fmt.Errorf("aerish-tls: %s needs client certificates but has no usable CA: %w", sh.domain, err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	have := s.configs[sh.domain]
	if have != nil && have.minVersion == want.minVersion && have.auth == want.auth && have.pool == want.pool {
		return have.cfg, nil
	}
	cfg := s.config()
	cfg.GetConfigForClient = nil
	cfg.MinVersion, cfg.ClientAuth, cfg.ClientCAs = want.minVersion, want.auth, want.pool
	if want.minVersion < tls.VersionTLS12 {
		cfg.CipherSuites = append(append([]uint16{}, modernCipherSuites...), legacyCipherSuites...)
	}
	want.cfg = cfg
	s.configs[sh.domain] = &want
	return cfg, nil
}

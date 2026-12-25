package main

// Client certificates (mTLS) per site. The handshake asks for one by server name (SNI),
// but requests are routed by Host, so every request is checked again here.

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// siteMTLS is a site's mtls setting.
type siteMTLS struct {
	Enabled bool   `json:"enabled"`
	Mode    string `json:"mode"`   // optional | require; anything else means require
	CAPem   string `json:"ca_pem"` // missing: client-ca.pem in the site's certificate folder
}

func (m siteMTLS) required() bool {
	return m.Enabled && !strings.EqualFold(strings.TrimSpace(m.Mode), "optional")
}

// caEntry caches a parsed CA bundle. The same pool must come back as long as the bundle
// is the same, because configFor compares pools by address.
type caEntry struct {
	pem   string
	stamp fileStamp
	pool  *x509.CertPool
}

func (s *certStore) clientCAs(sh *siteHandler) (*x509.CertPool, error) {
	entry := caEntry{}
	path := filepath.Join(s.dir, sh.domain, clientCAFileName)
	if strings.Contains(sh.mtls.CAPem, "-----BEGIN CERTIFICATE-----") {
		entry.pem = sh.mtls.CAPem
	} else {
		if !safeFolderName(sh.domain) {
			return nil, errors.New("no CA certificate is configured")
		}
		var err error
		if entry.stamp, err = stampOf(path); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if have := s.pools[sh.domain]; have != nil && have.pem == entry.pem && have.stamp == entry.stamp {
		return have.pool, nil
	}
	bundle := []byte(entry.pem)
	if entry.pem == "" {
		var err error
		if bundle, err = os.ReadFile(path); err != nil {
			return nil, err
		}
	}
	entry.pool = x509.NewCertPool()
	if !entry.pool.AppendCertsFromPEM(bundle) {
		return nil, errors.New("the CA bundle contains no certificate")
	}
	s.pools[sh.domain] = &entry
	return entry.pool, nil
}

// checkTLS refuses a request that reached a site on a connection made for another one,
// without the protection this site asks for. 421 tells browsers that share a connection
// between sites to open a new one. Zero status = fine.
func (e *engine) checkTLS(r *http.Request, q *reqInfo) (status int, reason string) {
	s := q.site
	if r.TLS == nil {
		if s.mtls.required() {
			return http.StatusForbidden, "a client certificate is required, the request came over plain HTTP"
		}
		return 0, ""
	}
	asked := e.siteFor(hostOnly(r.TLS.ServerName))
	if asked == nil || asked.domain != s.domain {
		if s.mtls.Enabled || (asked != nil && asked.mtls.Enabled) {
			return http.StatusMisdirectedRequest, "client certificate connection made for another site"
		}
	}
	if s.mtls.required() && len(r.TLS.VerifiedChains) == 0 {
		return http.StatusForbidden, "a verified client certificate is required"
	}
	if r.TLS.Version < s.tlsMin {
		return http.StatusMisdirectedRequest, "the connection uses an older TLS version than this site allows"
	}
	return 0, ""
}

// clientCertHeaders returns the values of X-Client-Cert-Verify and X-Client-Cert-DN: the
// same as nginx's $ssl_client_verify and $ssl_client_s_dn.
func clientCertHeaders(cs *tls.ConnectionState) (verify, dn string) {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return "NONE", ""
	}
	dn = cs.PeerCertificates[0].Subject.String()
	if len(cs.VerifiedChains) == 0 {
		return "FAILED:certificate not verified", dn
	}
	return "SUCCESS", dn
}

// setClientCertHeaders tells the origin who the visitor's certificate belongs to.
func setClientCertHeaders(h http.Header, cs *tls.ConnectionState) {
	if cs == nil {
		return
	}
	verify, dn := clientCertHeaders(cs)
	h.Set("X-Client-Cert-Verify", verify)
	if dn != "" {
		h.Set("X-Client-Cert-DN", dn)
	}
}

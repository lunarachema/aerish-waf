package main

// Security headers of every answer: a small baseline plus what the owner configured.

import (
	"bufio"
	"net"
	"net/http"
	"strconv"
	"strings"
)

type securityHeadersCfg struct {
	HSTS              hstsCfg `json:"hsts"`
	CSP               string  `json:"csp"`
	XFrameOptions     string  `json:"x_frame_options"`
	ReferrerPolicy    string  `json:"referrer_policy"`
	PermissionsPolicy string  `json:"permissions_policy"`
	COOP              string  `json:"coop"`
	CORP              string  `json:"corp"`
}

type hstsCfg struct {
	Enabled           bool `json:"enabled"`
	MaxAge            *int `json:"max_age"` // seconds; missing = one year, 0 = withdraw HSTS
	IncludeSubdomains bool `json:"include_subdomains"`
	Preload           bool `json:"preload"`
}

const defaultHSTSMaxAge = 31536000 // one year

// securityHeaderWriter sets the headers at the last moment, so that they also reach
// blocked answers and win over what the origin sent.
type securityHeaderWriter struct {
	http.ResponseWriter
	q       *reqInfo
	applied bool
}

func wrapSecurityHeaders(w http.ResponseWriter, q *reqInfo) http.ResponseWriter {
	return &securityHeaderWriter{ResponseWriter: w, q: q}
}

func (s *securityHeaderWriter) applyOnce() {
	if s.applied {
		return
	}
	s.applied = true
	cfg := s.q.site.secHeaders
	if s.q.ownPage {
		cfg.CSP = "" // our pages carry their own, which allows exactly their inline style
	}
	applySecurityHeaders(s.Header(), cfg, s.q.secure)
}

func (s *securityHeaderWriter) WriteHeader(code int) {
	if code >= 200 || code == http.StatusSwitchingProtocols {
		s.applyOnce()
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *securityHeaderWriter) Write(b []byte) (int, error) {
	s.applyOnce()
	return s.ResponseWriter.Write(b)
}

func (s *securityHeaderWriter) Flush() { _ = s.FlushError() }

func (s *securityHeaderWriter) FlushError() error {
	s.applyOnce()
	return http.NewResponseController(s.ResponseWriter).Flush()
}

func (s *securityHeaderWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(s.ResponseWriter).Hijack()
}

func (s *securityHeaderWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// applySecurityHeaders: a configured value replaces the origin's, the baseline only fills
// a gap. No header is ever sent twice.
func applySecurityHeaders(h http.Header, cfg securityHeadersCfg, secure bool) {
	h.Set("X-Content-Type-Options", "nosniff")
	if h.Get("Referrer-Policy") == "" {
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
	}
	for _, configured := range [][2]string{
		{"Referrer-Policy", cfg.ReferrerPolicy},
		{"Content-Security-Policy", cfg.CSP},
		{"X-Frame-Options", cfg.XFrameOptions},
		{"Permissions-Policy", cfg.PermissionsPolicy},
		{"Cross-Origin-Opener-Policy", cfg.COOP},
		{"Cross-Origin-Resource-Policy", cfg.CORP},
	} {
		if value := strings.TrimSpace(configured[1]); value != "" {
			h.Set(configured[0], value)
		}
	}
	if secure && cfg.HSTS.Enabled { // browsers ignore HSTS over plain HTTP
		h.Set("Strict-Transport-Security", buildHSTS(cfg.HSTS))
	}
}

func buildHSTS(c hstsCfg) string {
	maxAge := defaultHSTSMaxAge
	if c.MaxAge != nil && *c.MaxAge >= 0 {
		maxAge = *c.MaxAge
	}
	value := "max-age=" + strconv.Itoa(maxAge)
	if c.IncludeSubdomains {
		value += "; includeSubDomains"
	}
	if c.Preload && maxAge > 0 {
		value += "; preload"
	}
	return value
}

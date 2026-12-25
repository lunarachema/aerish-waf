// Aerish WAF - Coraza data plane: auxiliary listeners that must sit OUTSIDE the
// WAF request chain.
//
// Two features live here, both of them "plumbing" that the main :8080/:8443 data
// plane deliberately does not own because they must never be filtered:
//
//	0.2  A separate PLAIN-HTTP health listener on :18081 (HEALTH_PORT) serving
//	     /healthz. It is plain on purpose: docker-compose's healthcheck and
//	     HAProxy's `check` probe it DIRECTLY, without speaking the PROXY protocol
//	     that fronts the public :8080/:8443 sockets. Mirrors the nginx path's
//	     dedicated `listen 18081; location = /healthz` block (aerish-default.conf),
//	     whose comment spells out exactly this reason.
//
//	0.3  An ACME HTTP-01 handler for GET/HEAD /.well-known/acme-challenge/<token>,
//	     served from a webroot (ACME_WEBROOT, default /etc/aerish/acme). Let's
//	     Encrypt renewal depends on this responding in the clear, so it MUST bypass
//	     every WAF/geo/vpn/bot/threat gate. It mirrors the nginx `location ^~
//	     /.well-known/acme-challenge/ { root /etc/aerish/acme; try_files $uri =404; }`
//	     block that appears on BOTH the :8080 and :8443 catch-all servers.
//
// Why a handler rather than a whole listener for 0.3: the challenge must be
// reachable on the SAME public :8080/:8443 sockets a client's HTTP-01 validation
// hits (there is no separate ACME port), so main.go registers this handler on its
// existing mux BEFORE the catch-all "/" - Go's ServeMux longest-prefix match then
// routes /.well-known/acme-challenge/ here and everything else stays on the WAF
// path. See the integration notes returned with this file.
package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// acmeChallengePrefix is the fixed URL prefix Let's Encrypt HTTP-01 probes. It is
// also the leaf directory under the webroot where certbot/lego drop the token file,
// so the on-disk layout is <webroot>/.well-known/acme-challenge/<token> - identical
// to the nginx `root /etc/aerish/acme; try_files $uri` mapping.
const acmeChallengePrefix = "/.well-known/acme-challenge/"

// newACMEChallengeHandler returns an http.Handler that serves ACME HTTP-01 tokens
// from webroot, bypassing the entire WAF/geo/vpn/bot/threat chain.
//
// It is intentionally a bare file server, NOT http.FileServer: FileServer would
// add directory listings, redirect trailing slashes, honour If-Modified-Since, and
// resolve "index.html" - none of which an ACME validator wants, and some of which
// (listings) leak. We instead read exactly one file, guard the token against path
// traversal, and reply text/plain or 404 - matching nginx's `try_files $uri =404`.
//
// webroot defaults to /etc/aerish/acme (env ACME_WEBROOT) when empty. The handler
// re-reads the file per request: challenge files are tiny, short-lived, and written
// by certbot moments before validation, so there is nothing worth caching and a
// stale cache would break renewal.
func newACMEChallengeHandler(webroot string) http.Handler {
	if strings.TrimSpace(webroot) == "" {
		webroot = "/etc/aerish/acme"
	}
	// Resolve once so traversal checks compare against a clean absolute base.
	base, err := filepath.Abs(webroot)
	if err != nil {
		base = webroot
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// HTTP-01 validation is a plain GET; allow HEAD for probes/curl -I. Anything
		// else on this path is not a real challenge - refuse without touching disk.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		token := acmeToken(r.URL.Path)
		if token == "" || !safeToken(token) {
			// Empty (a bare .../acme-challenge/ probe) or a token containing path
			// separators / traversal - never a valid Let's Encrypt token, so 404
			// exactly like a missing file rather than revealing the distinction.
			http.NotFound(w, r)
			return
		}

		// filepath.Join cleans the path; because token is already proven separator-
		// free by safeToken, the result cannot escape base. We re-verify anyway
		// (belt-and-braces) so a future change to safeToken can't silently open a
		// traversal hole.
		full := filepath.Join(base, acmeChallengePrefix, token)
		if !within(base, full) {
			http.NotFound(w, r)
			return
		}

		info, err := os.Stat(full)
		if err != nil || info.IsDir() {
			// Absent token (the common case between renewals) or someone pointing at
			// the directory itself -> 404, mirroring `try_files $uri =404`.
			http.NotFound(w, r)
			return
		}

		f, err := os.Open(full)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()

		// text/plain is what the ACME spec expects for the key authorization, and
		// matches nginx's `default_type "text/plain"`. Setting it explicitly stops
		// net/http from sniffing the (short, tokenish) body into some other type.
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
		w.Header().Set("X-Aerish-WAF", "acme-challenge")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodHead {
			return
		}
		// Stream the (tiny) token body. Any error here means the client hung up
		// mid-response; there is nothing to recover, so we swallow it like the
		// standard file server does.
		_, _ = io.Copy(w, f)
	})
}

// acmeToken extracts the <token> segment from a request path under the challenge
// prefix. It returns "" if the path is not under the prefix or has no token.
func acmeToken(urlPath string) string {
	if !strings.HasPrefix(urlPath, acmeChallengePrefix) {
		return ""
	}
	return urlPath[len(acmeChallengePrefix):]
}

// safeToken enforces that a challenge token is a single flat path segment: no path
// separators (foils ../ and absolute-path traversal), no NUL, and non-empty. Real
// ACME tokens are base64url ([A-Za-z0-9_-]) and never contain a slash, so this
// rejects nothing legitimate while closing the traversal vector at the source.
func safeToken(token string) bool {
	if token == "" {
		return false
	}
	if strings.ContainsAny(token, "/\\\x00") {
		return false
	}
	// A leftover "." or ".." after stripping the prefix would still be a directory
	// reference rather than a token; reject explicitly.
	if token == "." || token == ".." {
		return false
	}
	return true
}

// within reports whether target is the base directory or lies inside it, using
// cleaned absolute paths. It is the second, defence-in-depth traversal guard behind
// safeToken so no single mistake can serve a file outside the webroot.
func within(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

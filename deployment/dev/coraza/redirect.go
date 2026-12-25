package main

// The per-site "redirect" setting: plain HTTP answers with 301 to HTTPS. The Let's
// Encrypt challenge path is served before this (serve_aux.go).

import (
	"net/http"
	"strings"
)

func redirectToHTTPS(w http.ResponseWriter, r *http.Request, host string) {
	target := "https://" + host + r.URL.RequestURI()
	w.Header().Set("Location", target)
	w.WriteHeader(http.StatusMovedPermanently)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte("<a href=\"" + htmlEscapeAttr(target) + "\">Moved Permanently</a>.\n"))
	}
}

func htmlEscapeAttr(s string) string {
	return strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		`"`, "&#34;",
		"'", "&#39;",
	).Replace(s)
}

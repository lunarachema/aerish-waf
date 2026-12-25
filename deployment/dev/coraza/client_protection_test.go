package main

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestCDPInjectorInjectsHTMLAndClearsAcceptEncoding(t *testing.T) {
	var acceptEncoding string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acceptEncoding = r.Header.Get("Accept-Encoding")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("ETag", `"origin"`)
		page := "<!doctype html><html><head></head><body>ok</body></html>"
		w.Header().Set("Content-Length", strconv.Itoa(len(page)))
		_, _ = w.Write([]byte(page))
	})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	req.Header.Set("Accept-Encoding", "gzip")

	cdpInjector(next).ServeHTTP(rec, req)

	if acceptEncoding != "" {
		t.Fatalf("origin Accept-Encoding = %q, want empty", acceptEncoding)
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `<script src="/__aerish/cdp.js" defer></script></head>`) {
		t.Fatalf("CDP script not injected before </head>: %s", body)
	}
	if got := rec.Header().Get("ETag"); got != "" {
		t.Fatalf("ETag = %q, want stripped after body rewrite", got)
	}
	if got, want := rec.Header().Get("Content-Length"), strconv.Itoa(len(body)); got != want {
		t.Fatalf("Content-Length = %q, want %q", got, want)
	}
}

func TestCDPInjectorLeavesNonHTMLAlone(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"head":"</head>"}`))
	})

	rec := httptest.NewRecorder()
	cdpInjector(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.test/api", nil))

	if strings.Contains(rec.Body.String(), "/__aerish/cdp.js") {
		t.Fatalf("CDP script injected into non-HTML response: %s", rec.Body.String())
	}
}

func TestCDPInjectorBuffersChunkedHTMLAcrossFlush(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<!doctype html><html><head>"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		_, _ = w.Write([]byte("</head><body>ok</body></html>"))
	})

	rec := httptest.NewRecorder()
	cdpInjector(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.test/", nil))

	body := rec.Body.String()
	if !strings.Contains(body, `<script src="/__aerish/cdp.js" defer></script></head>`) {
		t.Fatalf("CDP script not injected across flush: %s", body)
	}
}

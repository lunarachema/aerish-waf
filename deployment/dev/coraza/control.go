package main

// The control port (HEALTH_PORT): state for Docker, load balancers, monitoring and the
// Console, and the two commands the Console sends. Plain HTTP on the internal network;
// everything except /healthz pretends not to exist for other peers.

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"
)

const (
	maxCandidateBytes = 16 << 20
	validateTimeLimit = 50 * time.Second // the Console waits 60 s
)

func (e *engine) controlServer(addr string) *http.Server {
	return &http.Server{
		Addr: addr, Handler: e.controlHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func (e *engine) controlHandler() http.Handler {
	inner := http.NewServeMux()
	inner.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, http.StatusOK, e.status()) })
	inner.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		e.writeMetrics(w)
	})
	inner.HandleFunc("POST /validate", e.withKey(e.serveValidate))
	inner.HandleFunc("POST /reload", e.withKey(e.serveReload))
	inner.HandleFunc("GET /logs", e.withKey(e.serveLogList))
	inner.HandleFunc("GET /logs/{name}", e.withKey(e.serveLogPart))
	inner.HandleFunc("/bans", e.withKey(e.handleBans))
	inner.HandleFunc("/bans/{ip}", e.withKey(e.handleBans))

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", e.serveHealth)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if ip := peerIP(r); ip == nil || !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()) {
			http.NotFound(w, r)
			return
		}
		inner.ServeHTTP(w, r)
	})
	return mux
}

func (e *engine) withKey(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !e.settings.controlKeyValid(r.Header.Get("X-Aerish-Key")) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "wrong or missing X-Aerish-Key"})
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// serveHealth answers 503 when this node should get no (new) traffic.
func (e *engine) serveHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("X-Aerish-WAF-Engine", "coraza")
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("Cache-Control", "no-store")
	sites := " sites=" + strconv.Itoa(e.siteCount()) + "\n"
	if e.draining.Load() {
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "draining"+sites)
		return
	}
	if reason := e.notReady(); reason != "" {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "not ready: "+reason+"\n")
		return
	}
	_, _ = io.WriteString(w, "ok"+sites)
}

// serveReload loads what the Console has just written and answers like /status.
func (e *engine) serveReload(w http.ResponseWriter, _ *http.Request) {
	e.settings.refresh()
	e.lists.refresh()
	e.load(true)
	writeJSON(w, http.StatusOK, e.status())
}

// serveValidate compiles a candidate sites.json without using it. One at a time: it
// costs as much as a restart.
func (e *engine) serveValidate(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCandidateBytes))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "the configuration is larger than 16 MiB or was not sent completely"})
		return
	}
	limit := time.NewTimer(validateTimeLimit)
	defer limit.Stop()
	select {
	case e.validating <- struct{}{}:
	case <-limit.C:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "another validation is still running"})
		return
	}
	done := make(chan verdict, 1)
	go func() {
		defer func() { <-e.validating }() // only when it really ended, not when we stopped waiting
		done <- e.validate(body)
	}()
	select {
	case v := <-done:
		writeJSON(w, http.StatusOK, v)
	case <-limit.C:
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the validation took too long"})
	}
}

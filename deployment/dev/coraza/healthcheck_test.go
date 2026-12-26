package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWantHealthcheck(t *testing.T) {
	t.Setenv("HEALTHCHECK_URL", "")
	on, got := wantHealthcheck([]string{"coraza-waf", "--healthcheck"})
	if !on || got != defaultHealthcheckURL {
		t.Fatalf("wantHealthcheck() = %v, %q", on, got)
	}

	on, got = wantHealthcheck([]string{"coraza-waf", "healthcheck", "http://waf:18081/healthz"})
	if !on || got != "http://waf:18081/healthz" {
		t.Fatalf("wantHealthcheck(custom) = %v, %q", on, got)
	}
}

func TestRunHealthcheck(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok sites=4\n"))
	}))
	defer server.Close()

	if code := runHealthcheck(server.URL); code != 0 {
		t.Fatalf("runHealthcheck() = %d, want 0", code)
	}
}

func TestRunHealthcheckRejectsNon200(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
	}))
	defer server.Close()

	if code := runHealthcheck(server.URL); code == 0 {
		t.Fatal("runHealthcheck() accepted a non-200 response")
	}
}

func TestHealthAnswers(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "site.test", Origins: []origin{testOrigin(t, answer("site health"))}})
	for host, want := range map[string]string{
		"site.test": "site health", "SITE.test:443": "site health", // the site's own page
		"127.0.0.1:8080": "ok sites=1\n", "localhost": "ok sites=1\n", "unknown.test": "ok sites=1\n",
	} {
		if status, body, _ := lab.do("GET", host, "/healthz", nil); status != 200 || body != want {
			t.Errorf("host %s: %d %q, want %q", host, status, body, want)
		}
	}

	lab.e.draining.Store(true)
	rec := httptest.NewRecorder()
	lab.e.controlHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 503 || rec.Body.String() != "draining sites=1\n" || rec.Header().Get("Connection") != "close" {
		t.Errorf("draining: %d %q", rec.Code, rec.Body.String())
	}
	if status := lab.get("site.test", "/"); status != 200 {
		t.Errorf("a draining engine must keep serving, got %d", status)
	}
}

func TestWantWait(t *testing.T) {
	for args, want := range map[string]time.Duration{"--wait 30": 30 * time.Second, "--wait 0": 0, "--wait": 0, "--wait x": 0, "--wait -1": 0} {
		if on, got := wantWait(append([]string{"coraza-waf"}, strings.Fields(args)...)); !on || got != want {
			t.Errorf("%s: %v %v, expected %v", args, on, got, want)
		}
	}
	for _, args := range []string{"", "--validate 30"} {
		if on, _ := wantWait(append([]string{"coraza-waf"}, strings.Fields(args)...)); on {
			t.Errorf("%q does not start the engine", args)
		}
	}
}

package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The security log records WHERE a rule matched (variable + cookie/arg name), never
// the value: a token that trips a rule must not end up on disk.
func TestMatchedVarNamesHasNamesNotValues(t *testing.T) {
	s := site{Domain: crsTestHost, Mode: "block", Policy: "standard"}
	waf, err := buildSiteWAF(s, "standard", "")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://"+crsTestHost+"/admin", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("Cookie", "tema=gelap/.env-rahasia")
	res := serveCoraza(waf, okOrigin(), httptest.NewRecorder(), req, "crs-test")
	if !res.Blocked {
		t.Fatalf("want blocked, got %#v", res)
	}
	if !strings.Contains(res.MatchedVars, "930120 REQUEST_COOKIES:tema") {
		t.Errorf("MatchedVars = %q, want the 930120 cookie name", res.MatchedVars)
	}
	if strings.Contains(res.MatchedVars, "rahasia") || strings.Contains(res.MatchedVars, ".env") {
		t.Errorf("MatchedVars leaks the value: %q", res.MatchedVars)
	}
}

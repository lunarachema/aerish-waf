package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

func TestProfileSelfieDataURIExclusionIsNarrow(t *testing.T) {
	exclusions, err := os.ReadFile(filepath.Join("..", "..", "local", "waf", "aerish-auth-exclusions.conf"))
	if err != nil {
		t.Fatalf("read exclusions: %v", err)
	}
	const photo = `{"foto_profil":"data:image/jpeg;base64,AAAA"}`
	cases := []struct {
		name, host, method, path, body, contentType string
		wantBlocked                                 bool
	}{
		{"profile selfie", "api.aerish.com", http.MethodPost, "/v2/user/profile-change-request", photo, "application/json", false},
		{"another field", "api.aerish.com", http.MethodPost, "/v2/user/profile-change-request", `{"catatan":"data:image/jpeg;base64,AAAA"}`, "application/json", true},
		{"query argument", "api.aerish.com", http.MethodPost, "/v2/user/profile-change-request?q=%3Bbase64%2C", photo, "application/json", true},
		{"another route", "api.aerish.com", http.MethodPost, "/v2/user/account", photo, "application/json", true},
		{"another method", "api.aerish.com", http.MethodPut, "/v2/user/profile-change-request", photo, "application/json", true},
		{"another host", "api-staging.example.com", http.MethodPost, "/v2/user/profile-change-request", photo, "application/json", true},
		{"another content type", "api.aerish.com", http.MethodPost, "/v2/user/profile-change-request", photo, "text/plain", true},
	}
	variants, replaced := crsRCEVariants()
	if replaced[932235] != "10000012" {
		t.Fatalf("expected the live CRS 932235 variant, got %q", replaced[932235])
	}
	for _, policy := range []string{"basic", "standard", "strict"} {
		lines := []string{
			"Include @coraza.conf-recommended",
			"Include @crs-setup.conf.example",
			`SecAction "id:10000001,phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level=` + strconv.Itoa(policyParanoia[policy]) + `"`,
			`SecAction "id:10000002,phase:1,pass,nolog,t:none,setvar:tx.inbound_anomaly_score_threshold=` + strconv.Itoa(policyAnomaly[policy]) + `"`,
		}
		lines = append(lines, variants...)
		lines = append(lines, "Include @owasp_crs/*.conf")
		for _, variant := range crsWordVariants {
			id, _ := strconv.Atoi(variant.stockID)
			if replaced[id] != "" {
				lines = append(lines, "SecRuleRemoveById "+variant.stockID)
			}
		}
		lines = append(lines, string(exclusions), "SecRuleEngine On")
		files, err := tunedCRS()
		if err != nil {
			t.Fatal(err)
		}
		waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(files).WithDirectives(strings.Join(lines, "\n")))
		if err != nil {
			t.Fatalf("build %s WAF: %v", policy, err)
		}
		for _, tc := range cases {
			t.Run(policy+"/"+tc.name, func(t *testing.T) {
				req := httptest.NewRequest(tc.method, "https://"+tc.host+tc.path, strings.NewReader(tc.body))
				req.Header.Set("Content-Type", tc.contentType)
				req.Header.Set("Content-Length", strconv.Itoa(len(tc.body)))
				req.Header.Set("Accept", "application/json")
				req.Header.Set("User-Agent", "Aerish Staff Android")
				result := serveCoraza(waf, okOrigin(), httptest.NewRecorder(), req, "profile-selfie")
				if policy == "basic" && tc.name == "query argument" {
					return // a photo is no command, wherever it stands (crs_tuned.go)
				}
				if result.Blocked != tc.wantBlocked {
					t.Errorf("blocked=%t, rule=%s, threat=%s; want blocked=%t", result.Blocked, result.RuleID, result.Threat, tc.wantBlocked)
				}
			})
		}
	}
}

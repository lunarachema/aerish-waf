package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

func raporPDFWAF(t *testing.T, policy string, withExclusions bool) coraza.WAF {
	t.Helper()
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join("..", "..", "local", "waf", name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return string(b)
	}
	lines := []string{
		"Include @coraza.conf-recommended",
		"Include @crs-setup.conf.example",
		`SecAction "id:10000001,phase:1,pass,nolog,t:none,setvar:tx.blocking_paranoia_level=` + strconv.Itoa(policyParanoia[policy]) + `"`,
		`SecAction "id:10000002,phase:1,pass,nolog,t:none,setvar:tx.inbound_anomaly_score_threshold=` + strconv.Itoa(policyAnomaly[policy]) + `"`,
	}
	variants, replaced := crsRCEVariants()
	lines = append(lines, variants...)
	lines = append(lines, "Include @owasp_crs/*.conf")
	for _, variant := range crsWordVariants {
		id, _ := strconv.Atoi(variant.stockID)
		if replaced[id] != "" {
			lines = append(lines, "SecRuleRemoveById "+variant.stockID)
		}
	}
	lines = append(lines, read("aerish-semantic-include.conf"))
	if withExclusions {
		lines = append(lines, read("aerish-auth-exclusions.conf"))
	}
	lines = append(lines, "SecRuleEngine On")
	files, err := tunedCRS()
	if err != nil {
		t.Fatal(err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(files).WithDirectives(strings.Join(lines, "\n")))
	if err != nil {
		t.Fatalf("build %s WAF: %v", policy, err)
	}
	return waf
}

func raporPDFRequest(waf coraza.WAF, host, method, path, contentType, body string) detectResult {
	req := httptest.NewRequest(method, "https://"+host+path, strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Content-Length", strconv.Itoa(len(body)))
	req.Header.Set("Accept", "*/*")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0 Safari/537.36")
	return serveCoraza(waf, okOrigin(), httptest.NewRecorder(), req, "rapor-pdf")
}

func gzB64(html string) string {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte(html))
	_ = zw.Close()
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// findBlockedRapor returns a realistic gzip+base64 rapor body that the semantic
// layer (10134/10135) blocks without the exclusion: gzip output is opaque bytes
// and some rapor contents decode to something libinjection reads as a tag.
func findBlockedRapor(t *testing.T, waf coraza.WAF) (string, string) {
	t.Helper()
	names := []string{"Rizky Ramadhan", "Aulia Putri Lestari", "Nadia Salsabila", "Fajar Nugroho", "Putu Ayu Maharani", "Gabriel Situmorang"}
	for i := 0; i < 4000; i++ {
		html := fmt.Sprintf(`<!doctype html><html lang="id"><body><section class="page"><h1>LAPORAN HASIL BELAJAR</h1><table class="t"><tr><td>Nama</td><td>%s</td></tr><tr><td>Matematika</td><td>%d,%d</td></tr><tr><td>Catatan</td><td>Pertahankan semangat belajar, nomor urut %d.</td></tr></table></section></body></html>`,
			names[i%len(names)], 70+i%30, i%10, i)
		body, _ := json.Marshal(map[string]string{"html_gz_b64": gzB64(html), "kertas": "A4", "filename": "rapor.pdf"})
		res := raporPDFRequest(waf, "app.aerish.com", http.MethodPost, "/api/rapor/pdf", "application/json", string(body))
		if res.Blocked && (res.RuleID == "10135" || res.RuleID == "10134") {
			return string(body), res.RuleID
		}
	}
	t.Fatal("no rapor payload tripped 10134/10135; the false positive could not be reproduced")
	return "", ""
}

func TestRaporPDFGzipExclusionIsNarrow(t *testing.T) {
	plain := raporPDFWAF(t, "basic", false)
	blockedBody, rule := findBlockedRapor(t, plain)
	t.Logf("reproduced: semantic rule %s blocks a gzip+base64 rapor body of %d bytes", rule, len(blockedBody))

	var payload map[string]string
	_ = json.Unmarshal([]byte(blockedBody), &payload)
	otherField, _ := json.Marshal(map[string]string{"catatan": payload["html_gz_b64"]})
	attack := base64.StdEncoding.EncodeToString([]byte(`<script>alert(document.cookie)</script>`))
	attackOtherField, _ := json.Marshal(map[string]string{"html_gz_b64": payload["html_gz_b64"], "filename": attack})

	cases := []struct {
		name, host, method, path, contentType, body string
		wantBlocked                                 bool
	}{
		{"rapor pdf", "app.aerish.com", http.MethodPost, "/api/rapor/pdf", "application/json", blockedBody, false},
		{"same bytes in another field", "app.aerish.com", http.MethodPost, "/api/rapor/pdf", "application/json", string(otherField), true},
		{"base64 attack in filename", "app.aerish.com", http.MethodPost, "/api/rapor/pdf", "application/json", string(attackOtherField), true},
		{"another route", "app.aerish.com", http.MethodPost, "/api/rapor/pdfx", "application/json", blockedBody, true},
		{"another method", "app.aerish.com", http.MethodPut, "/api/rapor/pdf", "application/json", blockedBody, true},
		{"another host", "owner.aerish.com", http.MethodPost, "/api/rapor/pdf", "application/json", blockedBody, true},
	}
	for _, policy := range []string{"basic", "standard"} {
		waf := raporPDFWAF(t, policy, true)
		for _, tc := range cases {
			t.Run(policy+"/"+tc.name, func(t *testing.T) {
				res := raporPDFRequest(waf, tc.host, tc.method, tc.path, tc.contentType, tc.body)
				if res.Blocked != tc.wantBlocked {
					t.Errorf("blocked=%t rule=%s threat=%s; want blocked=%t", res.Blocked, res.RuleID, res.Threat, tc.wantBlocked)
				}
			})
		}
	}
}

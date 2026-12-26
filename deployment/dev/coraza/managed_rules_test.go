package main

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aerish.com/coraza-waf/crs"
	"github.com/corazawaf/coraza/v3"
)

func managedRulesWAF(t *testing.T) coraza.WAF {
	t.Helper()
	rulesPath := filepath.Join("..", "..", "local", "waf", "aerish-managed-rules.conf")
	rules, err := os.ReadFile(rulesPath)
	if err != nil {
		t.Fatalf("read managed rules: %v", err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(crs.FS).WithDirectives(strings.Join([]string{
		"Include @coraza.conf-recommended",
		"SecRuleEngine On",
		string(rules),
	}, "\n")))
	if err != nil {
		t.Fatalf("compile managed rules: %v", err)
	}
	return waf
}

func managedRequest(t *testing.T, waf coraza.WAF, contentType, userAgent, body string) detectResult {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://example.test/api/aerish-waf-probe", strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	return serveCoraza(waf, okOrigin(), httptest.NewRecorder(), req, "managed-test")
}

func TestManagedRulesBlockScannerUserAgent(t *testing.T) {
	result := managedRequest(t, managedRulesWAF(t), "application/json", "acunetix-product", `{}`)
	if !result.Blocked || result.Status != http.StatusForbidden || result.RuleID != "10040" {
		t.Fatalf("Acunetix result = %#v, want rule 10040 HTTP 403", result)
	}
}

func TestManagedRulesBlockXXEButAllowOrdinaryXML(t *testing.T) {
	waf := managedRulesWAF(t)
	malicious := `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>`
	for _, contentType := range []string{"application/xml", "text/xml", "application/soap+xml; charset=utf-8"} {
		result := managedRequest(t, waf, contentType, "Aerish-Test/1.0", malicious)
		if !result.Blocked || result.Status != http.StatusForbidden || result.RuleID != "10041" {
			t.Errorf("%s XXE result = %#v, want rule 10041 HTTP 403", contentType, result)
		}
	}

	// The text of such a document is checked too, for sites with an exception for 10041.
	if got := string(withoutEntities([]byte(`<!DOCTYPE a [<!ENTITY x "1">]><a b="&x;">Tom &amp; &x;Ani</a>`))); got != `<a b="">Tom &amp; Ani</a>` {
		t.Errorf("without entities: %s", got)
	}

	benign := `<?xml version="1.0"?><student><name>Aerish Test</name><active>true</active></student>`
	result := managedRequest(t, waf, "application/xml", "Aerish-Test/1.0", benign)
	if result.Blocked {
		t.Fatalf("ordinary XML was blocked: %#v", result)
	}
}

func multipartRequest(t *testing.T, filename, partContentType, content string) *http.Request {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	header := make(textproto.MIMEHeader)
	header.Set("Content-Disposition", `form-data; name="file"; filename="`+filename+`"`)
	header.Set("Content-Type", partContentType)
	part, err := w.CreatePart(header)
	if err != nil {
		t.Fatalf("create multipart file: %v", err)
	}
	if _, err := part.Write([]byte(content)); err != nil {
		t.Fatalf("write multipart file: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "https://example.test/api/upload", bytes.NewReader(body.Bytes()))
	req.Header.Set("Content-Type", w.FormDataContentType())
	return req
}

func TestManagedRulesBlockDangerousUploadFilenames(t *testing.T) {
	waf := managedRulesWAF(t)
	for _, filename := range []string{"shell.php", "avatar.jpg.php", ".htaccess", "../avatar.jpg"} {
		req := multipartRequest(t, filename, "application/octet-stream", "harmless fixture")
		result := serveCoraza(waf, okOrigin(), httptest.NewRecorder(), req, "upload-test")
		if !result.Blocked || result.Status != http.StatusForbidden || result.RuleID != "10042" {
			t.Errorf("upload %q result = %#v, want rule 10042 HTTP 403", filename, result)
		}
	}
}

func TestManagedRulesAllowOrdinaryDocumentUpload(t *testing.T) {
	req := multipartRequest(t, "student-report.pdf", "application/pdf", "harmless fixture")
	result := serveCoraza(managedRulesWAF(t), okOrigin(), httptest.NewRecorder(), req, "upload-benign")
	if result.Blocked {
		t.Fatalf("ordinary document upload was blocked: %#v", result)
	}
}

func TestManagedRulesBlockServerScriptDisguisedAsImage(t *testing.T) {
	req := multipartRequest(t, "avatar.jpg", "image/jpeg", `GIF89a<?php echo "waf-test"; ?>`)
	result := serveCoraza(managedRulesWAF(t), okOrigin(), httptest.NewRecorder(), req, "upload-content")
	if !result.Blocked || result.Status != http.StatusForbidden || result.RuleID != "10043" {
		t.Fatalf("disguised image result = %#v, want rule 10043 HTTP 403", result)
	}
}

func TestManagedRulesAllowOrdinaryImageUpload(t *testing.T) {
	req := multipartRequest(t, "avatar.gif", "image/gif", "GIF89a harmless fixture")
	result := serveCoraza(managedRulesWAF(t), okOrigin(), httptest.NewRecorder(), req, "upload-image-benign")
	if result.Blocked {
		t.Fatalf("ordinary image upload was blocked: %#v", result)
	}
}

// The values of password fields are taken out of the SQL rules, 942290 among them.
func TestManagedRulesNoSQLOperators(t *testing.T) {
	checkManagedForms(t, "10044", []url.Values{
		{"password": {"[$ne]=1"}},
		{"password": {" [$GT]"}},
		{"_token": {`"[$regex]=.*`}},
	}, []url.Values{
		{"filters[kelas][$in][0]": {"7A"}, "harga[$lt]": {"5000"}}, // names: 942290 judges them
		{"password": {"$negara#[$5]Kopi"}},
		{"harga": {"[$5 off]"}},
		{"q": {"cara pakai $where di mongodb"}},
		{"isi": {"$where = []; $function = 'cari'; // [$ne] berarti tidak sama"}},
	})
}

func TestManagedRulesPackedObjects(t *testing.T) {
	java := "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA=="
	checkManagedForms(t, "10045", []url.Values{
		{"state": {java}},
		{"state": {`"` + java + `"`}},
		{"state": {"AAEAAAD/////AQAAAAAAAAAMAgAAAE"}},
		{"state": {`O:8:"stdClass":1:{s:3:"cmd";s:2:"id";}`}},
		{"state": {`O:+17:"App\Models\Report":0:{}`}},
		{"state": {`a:2:{i:0;s:1:"x";i:1;O:8:"stdClass":0:{}}`}},
	}, []url.Values{
		{"isi": {"Objek Java dalam base64 selalu diawali " + java}},
		{"isi": {`unserialize('O:8:"stdClass":0:{}') menghasilkan objek kosong`}},
		{"foto": {"iVBORw0KGgo+rO0ABXNyABFqYXZhLnV0aWwu/rO0ABXNyABFq"}}, // by chance inside a picture
		{"font": {"AAEAAAARAQAABAAQR0RFRgAA"}},                          // a TrueType font
		{"menu": {`a:1:{i:0;s:4:"Kopi";}`}},                             // a PHP array without objects
	})

	for cookie, blocked := range map[string]bool{
		"session=" + java: true,
		"session=" + url.QueryEscape(`O:8:"stdClass":1:{s:3:"cmd";s:2:"id";}`):                           true,
		"__Secure-next-auth.session-token=eyJhbGciOiJkaXIifQ..rO0ABXNyABFq; laravel_session=eyJpdiI6In0": false,
	} {
		req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
		req.Header.Set("Cookie", cookie)
		result := serveCoraza(managedRulesWAF(t), okOrigin(), httptest.NewRecorder(), req, "managed-test")
		if result.Blocked != blocked || blocked && result.RuleID != "10045" {
			t.Errorf("cookie %q = %#v, want blocked %v", cookie, result, blocked)
		}
	}
}

// A site that switches a protection off also switches our rules of that kind off.
func TestManagedRulesFollowProtection(t *testing.T) {
	off := false
	for rule, target := range map[string]string{
		"10044": "/x?password=%5B%24ne%5D%3D1",
		"10045": "/x?state=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==",
	} {
		for blocked, protection := range map[bool]protectionCfg{true: {}, false: {SQLi: &off, Injection: &off}} {
			waf, err := buildSiteWAF(site{Domain: crsTestHost, Mode: "block", Policy: "standard", Protection: protection}, "standard", "")
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "https://"+crsTestHost+target, nil)
			if result := serveCoraza(waf, okOrigin(), httptest.NewRecorder(), req, "managed-test"); result.Blocked != blocked || blocked && result.RuleID != rule {
				t.Errorf("%s = %#v, want blocked %v by %s", target, result, blocked, rule)
			}
		}
	}
}

// checkManagedForms sends every form in the address and in the body.
func checkManagedForms(t *testing.T, rule string, attacks, honest []url.Values) {
	t.Helper()
	waf := managedRulesWAF(t)
	for i, form := range append(attacks, honest...) {
		inAddress := httptest.NewRequest(http.MethodGet, "https://example.test/x?"+form.Encode(), nil)
		for place, result := range map[string]detectResult{
			"address": serveCoraza(waf, okOrigin(), httptest.NewRecorder(), inAddress, "managed-test"),
			"body":    managedRequest(t, waf, "application/x-www-form-urlencoded", "Aerish-Test/1.0", form.Encode()),
		} {
			if i < len(attacks) && (!result.Blocked || result.RuleID != rule) {
				t.Errorf("%v in the %s = %#v, want rule %s", form, place, result, rule)
			}
			if i >= len(attacks) && result.Blocked {
				t.Errorf("honest %v in the %s was blocked: %#v", form, place, result)
			}
		}
	}
}

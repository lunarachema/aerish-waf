package main

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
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

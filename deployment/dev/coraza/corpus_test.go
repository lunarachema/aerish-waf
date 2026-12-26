package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
)

// The rules are judged by two lists of requests: honest ones, which should pass, and
// attacks, which should not. The numbers below may only get better. When a change of the
// rules makes one worse, look at the printed lines before touching a number. Before the
// changes of crs_tuned.go they were 25, 91 and 114 honest requests of 171.
var corpusLimits = map[string]struct {
	honestRefused int // at most
	attacksMissed int // at most
}{
	"basic":    {0, 23},
	"standard": {3, 1},
	"strict":   {10, 1},
}

type corpusRequest struct{ line, method, path, kind, data string }

func readCorpus(t *testing.T, name string) []corpusRequest {
	t.Helper()
	content, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var out []corpusRequest
	for _, line := range strings.Split(string(content), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := append(strings.SplitN(line, " ", 4), "", "")
		if strings.HasPrefix(parts[1], "/<script") { // the only path with a space in it
			parts = []string{parts[0], strings.SplitN(line, " ", 2)[1], "", ""}
		}
		out = append(out, corpusRequest{line, parts[0], parts[1], parts[2], parts[3]})
	}
	return out
}

func (c corpusRequest) fields(t *testing.T) map[string]string {
	t.Helper()
	fields := map[string]string{}
	if err := json.Unmarshal([]byte(c.data), &fields); err != nil {
		t.Fatalf("%s: %v", c.line, err)
	}
	return fields
}

func (c corpusRequest) build(t *testing.T) *http.Request {
	t.Helper()
	target, contentType, body := "https://"+crsTestHost+c.path, "", ""
	headers := map[string]string{}
	values := func() string {
		v := url.Values{}
		for name, value := range c.fields(t) {
			v.Set(name, value)
		}
		return v.Encode()
	}
	switch {
	case c.kind == "query":
		target += "?" + values()
	case c.kind == "form":
		contentType, body = "application/x-www-form-urlencoded", values()
	case c.kind == "json":
		contentType, body = "application/json", c.data
	case c.kind == "multipart":
		contentType, body = multipartOf(t, c.fields(t))
	case c.kind == "header":
		headers = c.fields(t)
	case c.kind == "cookie":
		var pairs []string
		for name, value := range c.fields(t) {
			pairs = append(pairs, name+"="+value)
		}
		headers["Cookie"] = strings.Join(pairs, "; ")
	case strings.HasPrefix(c.kind, "type:"):
		contentType, body = strings.TrimPrefix(c.kind, "type:"), strings.ReplaceAll(c.data, `\n`, "\n")
	}
	req := httptest.NewRequest(c.method, "https://"+crsTestHost+"/", strings.NewReader(body))
	u, err := url.Parse(target)
	if err != nil {
		u = &url.URL{Path: c.path}
	}
	req.URL, req.RequestURI = &url.URL{Path: u.Path, RawPath: u.RawPath, RawQuery: u.RawQuery}, u.RequestURI()
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Content-Length", itoa(len(body)))
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	return req
}

// multipartOf: a value that starts with @ is the name of an uploaded file.
func multipartOf(t *testing.T, fields map[string]string) (contentType, body string) {
	t.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for name, value := range fields {
		if !strings.HasPrefix(value, "@") {
			_ = w.WriteField(name, value)
			continue
		}
		part, err := w.CreateFormFile(name, value[1:])
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprint(part, "isi berkas")
	}
	_ = w.Close()
	return w.FormDataContentType(), buf.String()
}

func TestRulesAgainstBothLists(t *testing.T) {
	honest, attacks := readCorpus(t, "honest_requests.txt"), readCorpus(t, "attack_requests.txt")
	for _, policy := range []string{"basic", "standard", "strict"} {
		waf, err := buildSiteWAF(site{Domain: crsTestHost, Mode: "block", Policy: policy}, "standard", "")
		if err != nil {
			t.Fatal(err)
		}
		var refused, missed []string
		for _, c := range honest {
			if res := serveCoraza(waf, okOrigin(), httptest.NewRecorder(), c.build(t), "honest"); res.Blocked {
				refused = append(refused, res.MatchedVars+"  <=  "+c.line)
			}
		}
		for _, c := range attacks {
			if res := serveCoraza(waf, okOrigin(), httptest.NewRecorder(), c.build(t), "attack"); !res.Blocked {
				missed = append(missed, c.line)
			}
		}
		limit := corpusLimits[policy]
		t.Logf("%s: %d of %d honest requests refused (limit %d), %d of %d attacks missed (limit %d)",
			policy, len(refused), len(honest), limit.honestRefused, len(missed), len(attacks), limit.attacksMissed)
		if len(refused) > limit.honestRefused || len(missed) > limit.attacksMissed || os.Getenv("CORPUS_LINES") != "" {
			sort.Strings(refused)
			t.Logf("%s refused:\n%s\n\nmissed:\n%s", policy, strings.Join(refused, "\n"), strings.Join(missed, "\n"))
		}
		if len(refused) > limit.honestRefused || len(missed) > limit.attacksMissed {
			t.Errorf("%s: the rules got worse", policy)
		}
	}
}

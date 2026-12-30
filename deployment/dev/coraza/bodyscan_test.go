package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	sqliText = `1' UNION SELECT username,password FROM users-- -`
	browser  = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)

var testWAFs = map[string]*siteHandler{}

// policyHandler returns a site handler with only the attack inspection.
func policyHandler(t testing.TB, mode, policy string) *siteHandler {
	t.Helper()
	key := mode + "/" + policy
	if sh := testWAFs[key]; sh != nil {
		return sh
	}
	waf, err := buildSiteWAF(site{Domain: crsTestHost, Mode: mode, Policy: policy}, "standard", "")
	if err != nil {
		t.Fatal(err)
	}
	testWAFs[key] = &siteHandler{}
	testWAFs[key].rules.Store(&liveRules{waf: waf})
	return testWAFs[key]
}

// originThatReads answers 200 and keeps the complete body; nil when it broke off.
type originThatReads struct{ body []byte }

func (o *originThatReads) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	var attack attackInBody
	switch {
	case errors.As(err, &attack):
		w.WriteHeader(attack.status) // what the proxy does
	case err == nil:
		o.body = body
	}
}

func postBody(t testing.TB, sh *siteHandler, contentType string, body []byte) (detectResult, *originThatReads) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://"+crsTestHost+"/simpan", bytes.NewReader(body))
	req.Header.Set("Content-Length", itoa(len(body)))
	req.Header.Set("User-Agent", browser)
	req.Header.Set("Accept", "*/*")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	origin := &originThatReads{}
	return sh.inspect(origin, httptest.NewRecorder(), req, "body"), origin
}

func partOf(headers, content string) string {
	return "--b0undary\r\n" + headers + "\r\n\r\n" + content + "\r\n"
}

const (
	multipartType = "multipart/form-data; boundary=b0undary"
	formType      = "application/x-www-form-urlencoded"
	jsonType      = "application/json"
)

func TestAttacksHiddenByTheShapeOfTheBody(t *testing.T) {
	pad := strings.Repeat("A ", 600<<10)
	field := `Content-Disposition: form-data; name="q"`
	photo := `Content-Disposition: form-data; name="f"; filename="a.jpg"`
	end := "--b0undary--\r\n"
	big := string(randomPNG(3, 3<<20, 0))
	utf7 := `+ADw-script src+AD0AIgAv-/evil.test+ACIAPgA8-/script+AD4-`
	for name, c := range map[string]struct{ contentType, body string }{
		"plain form":                 {formType, "q=" + sqliText},
		"form after 1 MiB":           {formType, "a=" + pad + "&q=" + strings.ReplaceAll(sqliText, " ", "+")},
		"JSON after 1 MiB of spaces": {jsonType, strings.Repeat(" ", 1<<20) + `{"q":"` + sqliText + `"}`},
		"JSON after a long value":    {jsonType, `{"a":"` + pad + `","q":"` + sqliText + `"}`},
		"JSON after many values":     {jsonType, `{"a":[` + strings.Repeat(`"kursi rotan",`, 30000) + `"x"],"q":"` + sqliText + `"}`},
		"JSON after distinct values": {jsonType, `{"a":[` + manyValues(3000) + `"x"],"q":"` + sqliText + `"}`},
		"JSON with a BOM":            {jsonType, "\xef\xbb\xbf" + `{"q":"` + sqliText + `"}`},
		"JSON with escapes":          {jsonType, `{"q":"1\u0027 UNION\u0020SELECT username,password FROM users-- -"}`},
		"JSON name twice":            {jsonType, `{"q":"` + sqliText + `","q":"a"}`},
		"JSON as text/plain":         {"text/plain;charset=UTF-8", `[{"q":"` + sqliText + `"}]`},
		"JSON without a type":        {"", `{"q":"` + sqliText + `"}`},
		"several JSON documents":     {"application/x-ndjson", `{"q":"a"}` + "\n" + `{"q":"` + sqliText + `"}`},
		"text field after a file":    {multipartType, partOf(photo, big) + partOf(field, sqliText) + end},
		"text field, long":           {multipartType, partOf(field, pad+sqliText+" "+pad+"<script>alert(1)</script>") + end},
		"only filename*":             {multipartType, partOf(`Content-Disposition: form-data; name="q"; filename*=x''a.jpg`, sqliText) + end},
		"after the last boundary":    {multipartType, partOf(field, "a") + end + partOf(field, sqliText) + end},
		"filename* with .php":        {multipartType, partOf(`Content-Disposition: form-data; name="f"; filename="a.jpg"; filename*=iso-8859-1''shell.php`, "x") + end},
		"script, octet-stream":       {multipartType, partOf(photo+"\r\nContent-Type: application/octet-stream", "GIF89a<?php system($_GET[1]); ?>") + end},
		"script, no type":            {multipartType, partOf(photo, "<?php system($_GET[1]); ?>") + end},
		"script late in a picture":   {multipartType, partOf(photo, big+"<?php system($_GET[1]); ?>") + end},
		"UTF-7 part first":           {multipartType, partOf(field+"\r\nContent-Type: text/plain; charset=utf-7", utf7) + partOf(`Content-Disposition: form-data; name="b"`+"\r\nContent-Type: text/plain; charset=utf-8", "x") + end},
		"UTF-7 part last":            {multipartType, partOf(`Content-Disposition: form-data; name="b"`+"\r\nContent-Type: text/plain; charset=utf-8", "x") + partOf(field+"\r\nContent-Type: text/plain; charset=utf-7", utf7) + end},
		"XML entity":                 {"application/xml", `<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>`},
		"XML entity after 1 MiB":     {"application/xml", `<a><!--` + pad + pad + `--><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]></a>`},
	} {
		for _, policy := range []string{"basic", "standard", "strict"} {
			if policy == "basic" && strings.Contains(name, "values") {
				continue // needs more rules than one hit of basic
			}
			res, origin := postBody(t, policyHandler(t, "block", policy), c.contentType, []byte(c.body))
			if !res.Blocked || res.Status != http.StatusForbidden || origin.body != nil {
				t.Errorf("%s, %s: %+v, origin got the whole body: %v", name, policy, res, origin.body != nil)
			}
		}
		res, origin := postBody(t, policyHandler(t, "monitor", "standard"), c.contentType, []byte(c.body))
		if !res.Detected || res.RuleID == "" || res.Status != http.StatusOK || !bytes.Equal(origin.body, []byte(c.body)) {
			t.Errorf("%s, monitor: %+v, body complete: %v", name, res, bytes.Equal(origin.body, []byte(c.body)))
		}
	}
}

// An attack that is only watched often ends in an error page. CRS 950100 reports the page, but
// the log must name what caused it.
func TestErrorPageDoesNotHideItsCause(t *testing.T) {
	sh := &siteHandler{uploads: compileUploadCheck(uploadCheckCfg{Mode: "monitor"}, "On", func(string, string) {})}
	sh.rules.Store(&liveRules{waf: policyHandler(t, "monitor", "standard").waf()})
	pad := "a=" + strings.Repeat("A+", 600<<10) // what follows is inspected on its way to the origin
	file := string(uploadForm(upload{"foto.jpg", "image/jpeg", "", sampleFiles()["zip"]}))
	const fileType = "multipart/form-data; boundary=batas"
	for name, c := range map[string]struct{ path, contentType, body, rule string }{
		"ordinary form":                  {"/simpan", formType, pad, ""},
		"late attack":                    {"/simpan", formType, pad + "&q=" + strings.ReplaceAll(sqliText, " ", "+"), "942100"},
		"watched file":                   {"/simpan", fileType, file, "upload:mismatch"},
		"search for an admin page":       {"/adminer.php", formType, "a=b", "10030"},
		"the same with a watched file":   {"/adminer.php", fileType, file, "10030"},
		"weak hint, far below an attack": {"/simpan?q=%252541", formType, "a=b", "920230"},
	} {
		for _, status := range []int{http.StatusOK, http.StatusNotFound, http.StatusBadGateway} {
			origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(status)
			})
			req := httptest.NewRequest(http.MethodPost, "https://"+crsTestHost+c.path, strings.NewReader(c.body))
			req.Header.Set("Content-Type", c.contentType)
			req.Header.Set("Content-Length", itoa(len(c.body)))
			req.Header.Set("User-Agent", browser)
			req.Header.Set("Accept", "*/*")
			want := c.rule
			if want == "" && status >= 500 {
				want = "950100"
			}
			if res := sh.inspect(origin, httptest.NewRecorder(), req, "cause"); res.RuleID != want || res.Detected != (want != "") || res.Blocked || res.Status != status {
				t.Errorf("%s, answer %d: %+v, want %s", name, status, res, want)
			}
		}
	}
}

func manyValues(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, `"kursi nomor %d",`, i)
	}
	return b.String()
}

func TestContradictingContentTypes(t *testing.T) {
	for _, policy := range []string{"basic", "standard", "strict"} {
		req := httptest.NewRequest(http.MethodPost, "https://"+crsTestHost+"/", strings.NewReader(`{"q":"a"}`))
		req.Header.Set("Content-Length", "9")
		req.Header.Set("User-Agent", browser)
		req.Header.Set("Accept", "*/*")
		req.Header["Content-Type"] = []string{multipartType, jsonType}
		res := policyHandler(t, "block", policy).inspect(okOrigin(), httptest.NewRecorder(), req, "ct")
		if !res.Blocked {
			t.Errorf("%s: %+v", policy, res)
		}
	}
}

// Ordinary bodies arrive complete and unchanged, whatever their size and type.
func TestHonestBodiesPassUnchanged(t *testing.T) {
	text := strings.Repeat("Dengan hormat, kami sampaikan laporan kegiatan belajar siswa kelas tujuh. ", 40000)
	photo := string(randomPNG(5, 5<<20, 4))
	end := "--b0undary--\r\n"
	rng := rand.New(rand.NewSource(4))
	noise := make([]byte, 700<<10)
	rng.Read(noise)
	for name, c := range map[string]struct{ contentType, body string }{
		"no type, empty JSON": {jsonType, `{}`},
		"numbers":             {jsonType, `{"a":[` + strings.Repeat("1.5,-2,null,true,", 100000) + `3]}`},
		"long text JSON":      {jsonType, `{"a":"` + text + `"}`},
		"long form":           {formType, "a=" + strings.ReplaceAll(text, " ", "+") + "&b=2"},
		"photo and fields":    {multipartType, partOf(`Content-Disposition: form-data; name="nama"`, "Siti Aminah") + partOf(`Content-Disposition: form-data; name="f"; filename="foto kelas.png"`+"\r\nContent-Type: image/png", photo) + partOf(`Content-Disposition: form-data; name="ket"`, "foto kelas") + end},
		"signature data URI":  {jsonType, `{"ttd":"data:image/png;base64,` + strings.TrimRight(base64Of(noise), "=") + `"}`},
		"signature in a form": {formType, "nama=Budi&ttd=" + strings.NewReplacer("+", "%2B", "/", "%2F", "=", "%3D").Replace("data:image/png;base64,"+base64Of(noise[:9000]))},
		"photo as body":       {"image/png", photo},
	} {
		res, origin := postBody(t, policyHandler(t, "block", "standard"), c.contentType, []byte(c.body))
		if res.Blocked || !bytes.Equal(origin.body, []byte(c.body)) {
			t.Errorf("%s: %+v, body complete: %v", name, res, bytes.Equal(origin.body, []byte(c.body)))
		}
	}
}

// The cost of a request is bounded: a small body with a deep structure took 31 s.
func TestCostOfStrangeBodies(t *testing.T) {
	sh := policyHandler(t, "block", "standard")
	postBody(t, sh, jsonType, []byte(`{"a":"warm up"}`))
	for name, body := range map[string]string{
		"lists":   strings.Repeat("[", 8000) + strings.Repeat("]", 8000),
		"objects": strings.Repeat(`{"a":`, 8000) + "1" + strings.Repeat("}", 8000),
	} {
		start := time.Now()
		res, _ := postBody(t, sh, jsonType, []byte(body))
		if !res.Blocked || res.RuleID != "10000030" {
			t.Errorf("%s: %+v", name, res)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("%s took %v", name, took)
		}
	}
	for name, body := range map[string]string{
		"4000 numbers": "[" + strings.Repeat("7,", 4000) + "7]",
		"many names":   "{" + strings.Repeat(`"a":1,"b":2,`, 20000) + `"c":3}`,
	} {
		start := time.Now()
		if res, _ := postBody(t, sh, jsonType, []byte(body)); res.Blocked {
			t.Errorf("%s: %+v", name, res)
		}
		if took := time.Since(start); took > 2*time.Second {
			t.Errorf("%s took %v", name, took)
		}
	}
}

func TestTooManyArguments(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://"+crsTestHost+"/?"+strings.Repeat("a=1&", 1200)+"q=1", nil)
	req.Header.Set("User-Agent", browser)
	req.Header.Set("Accept", "*/*")
	if res := policyHandler(t, "block", "standard").inspect(okOrigin(), httptest.NewRecorder(), req, "args"); !res.Blocked || res.RuleID != "10000034" {
		t.Errorf("%+v", res)
	}
}

// brokenBody ends with an error, like an upload that stops.
type brokenBody struct {
	io.Reader
	err error
}

func (b brokenBody) Read(p []byte) (int, error) {
	n, err := b.Reader.Read(p)
	if err == io.EOF {
		err = b.err
	}
	return n, err
}
func (brokenBody) Close() error { return nil }

// What broke off before the origin heard of the request never gets there. Later on the
// origin's side sees the error, so it cannot take the piece for a whole body.
func TestBodyThatBreaksOffKeepsItsError(t *testing.T) {
	for _, size := range []int{10, 2 << 20} {
		req := httptest.NewRequest(http.MethodPost, "https://"+crsTestHost+"/", nil)
		req.Header.Set("Content-Type", jsonType)
		req.Header.Set("User-Agent", browser)
		req.Header.Set("Accept", "*/*")
		req.Header.Set("Content-Length", "9999999")
		req.Body = brokenBody{strings.NewReader(`{"a":"` + strings.Repeat("a ", size/2)), errBodyTooLarge}
		var got error
		asked := false
		origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { asked = true; _, got = io.ReadAll(r.Body) })
		res := policyHandler(t, "block", "standard").inspect(origin, httptest.NewRecorder(), req, "broken")
		if size < firstPart {
			if asked || res.Status != http.StatusRequestEntityTooLarge {
				t.Errorf("%d bytes: %+v, the origin was asked: %v", size, res, asked)
			}
		} else if !errors.Is(got, errBodyTooLarge) {
			t.Errorf("%d bytes: the origin's side sees %v", size, got)
		}
	}
}

// An upload does not stay in memory: the guard passes it on while it arrives.
func TestLargeUploadIsNotHeld(t *testing.T) {
	const size = 40 << 20
	head := partOf(`Content-Disposition: form-data; name="f"; filename="film.mp4"`, "")
	head = head[:len(head)-2]
	most := 0
	req := httptest.NewRequest(http.MethodPost, "https://"+crsTestHost+"/", nil)
	req.Header.Set("Content-Type", multipartType)
	req.Body = io.NopCloser(io.MultiReader(strings.NewReader(head), io.LimitReader(rand.New(rand.NewSource(1)), size), strings.NewReader("\r\n--b0undary--\r\n")))
	origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		guard := r.Body.(*bodyGuard)
		buf, total := make([]byte, 32<<10), 0
		for {
			n, err := guard.Read(buf)
			total += n
			most = max(most, cap(guard.held))
			if err != nil {
				if err != io.EOF || total != size+len(head)+len("\r\n--b0undary--\r\n") {
					t.Errorf("%d bytes, %v", total, err)
				}
				return
			}
		}
	})
	res := policyHandler(t, "monitor", "standard").inspect(origin, httptest.NewRecorder(), req, "large")
	if res.Status != 200 || most > 3<<20 {
		t.Errorf("held %d bytes, %+v", most, res)
	}
}

func base64Of(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// At policy basic one weak hint is no attack. It must not end the inspection of the rest.
func TestWeakHintDoesNotEndTheInspection(t *testing.T) {
	filler := strings.Repeat("aman ", 100<<10) // 500 KB
	field := func(name, value string) string {
		return "--batas\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
	}
	for _, hint := range []string{"", "information_schema"} {
		var whole atomic.Bool
		lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "basic", Origins: []origin{testOrigin(t, func(_ http.ResponseWriter, r *http.Request) {
			if _, err := io.Copy(io.Discard, r.Body); err == nil {
				whole.Store(true)
			}
		})}})
		start := field("a", filler) + field("b", filler) + field("c", filler)
		body := func(end string) io.Reader {
			return strings.NewReader(start + field("hint", hint) + field("d", filler) + field("e", filler) + end + "--batas--\r\n")
		}
		const kind = "multipart/form-data; boundary=batas"
		if status, _, _ := lab.do("POST", "a.test", "/", body(""), "Content-Type", kind); status != http.StatusOK {
			t.Errorf("hint %q alone: %d", hint, status)
		}
		whole.Store(false)
		attack := field("id", "1' UNION SELECT user, password FROM mysql.user-- -")
		if status, _, _ := lab.do("POST", "a.test", "/", body(attack), "Content-Type", kind); status != http.StatusForbidden || whole.Load() {
			t.Errorf("attack after hint %q: %d, complete at the origin: %v", hint, status, whole.Load())
		}
	}
}

// A text that consists of escapes is cut into windows like any other. In one piece it kept
// the rules busy for minutes.
func TestTextOfEscapesIsCut(t *testing.T) {
	body := `{"a":"` + strings.Repeat(`\"`, 1<<20) + `"}`
	r := httptest.NewRequest("POST", "http://a.test/", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	g := newBodyGuard(r, nil)
	g.check = func(b *fieldBatch) error {
		for _, arg := range b.args {
			if len(arg.value) > valueWindow+valueOverlap {
				t.Fatalf("a value of %d bytes in one piece", len(arg.value))
			}
		}
		return nil
	}
	if n, err := io.Copy(io.Discard, g); n != int64(len(body)) || err != nil {
		t.Errorf("%d of %d bytes, %v", n, len(body), err)
	}
}

// Two words behind the last boundary must not grow together where the network cuts them.
func TestTextBehindTheLastBoundaryKeepsItsBlanks(t *testing.T) {
	first, second := "--b0undary\r\n"+`Content-Disposition: form-data; name="a"`+"\r\n\r\n1\r\n--b0undary--\r\nrapat wali ", "murid"
	r := httptest.NewRequest("POST", "http://a.test/", io.MultiReader(strings.NewReader(first), strings.NewReader(second)))
	r.Header.Set("Content-Type", multipartType)
	found := newBodyGuard(r, nil).readFirst()
	for _, arg := range found.args {
		if strings.Contains(arg.value, "rapat wali murid") {
			return
		}
	}
	t.Errorf("%q", found.args)
}

package main

import (
	"bufio"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func packingSite(o origin, html bool) site {
	return site{Domain: "a.test", Compression: compressionCfg{Enabled: true, HTML: html}, Origins: []origin{o}}
}

func unzip(t *testing.T, body string) string {
	t.Helper()
	z, err := gzip.NewReader(strings.NewReader(body))
	if err != nil {
		t.Fatalf("not packed: %v", err)
	}
	plain, err := io.ReadAll(z)
	if err != nil {
		t.Fatalf("after %d bytes: %v", len(plain), err)
	}
	return string(plain)
}

var longText = strings.Repeat("Ujian akhir semester dimulai hari Senin pukul 07.30. ", 200)

func TestCompressionPacksWhatGains(t *testing.T) {
	type answer struct {
		status  int
		kind    string
		headers string // "Name: value" by lines
		body    string
		chunked bool
	}
	var give answer
	lab := startOriginLab(t, packingSite(testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		for _, line := range strings.Split(give.headers, "\n") {
			if name, value, ok := strings.Cut(line, ": "); ok {
				w.Header().Add(name, value)
			}
		}
		w.Header()["Content-Type"] = nil // or the server of the origin finds one
		if give.kind != "" {
			w.Header().Set("Content-Type", give.kind)
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Accept-Ranges", "bytes")
		if !give.chunked {
			w.Header().Set("Content-Length", strconv.Itoa(len(give.body)))
		}
		w.WriteHeader(give.status)
		if give.status != 204 && give.status != 304 && r.Method != "HEAD" {
			_, _ = io.WriteString(w, give.body)
		}
	}), false))
	js := answer{200, "text/javascript", "", longText, false}
	with := func(a answer, change func(*answer)) answer { change(&a); return a }
	kind := func(k string) answer { return with(js, func(a *answer) { a.kind = k }) }
	header := func(h string) answer { return with(js, func(a *answer) { a.headers = h }) }
	for _, c := range []struct {
		title   string
		give    answer
		method  string
		ask     string // further headers of the visitor
		packed  bool
		varies  bool // Vary names Accept-Encoding, also for whoever gets it plain
		noAsked bool // without Accept-Encoding: gzip
	}{
		{title: "script", give: js, packed: true, varies: true},
		{title: "script of unknown length", give: with(js, func(a *answer) { a.chunked = true }), packed: true, varies: true},
		{title: "style", give: kind("text/css; charset=utf-8"), packed: true, varies: true},
		{title: "drawing", give: kind("image/svg+xml"), packed: true, varies: true},
		{title: "font", give: kind("font/ttf"), packed: true, varies: true},
		{title: "WebAssembly", give: kind("application/wasm"), packed: true, varies: true},
		{title: "JSON", give: kind("application/json"), packed: true, varies: true},
		{title: "JSON with a suffix", give: kind("application/problem+json"), packed: true, varies: true},
		{title: "XML", give: kind("application/xml"), packed: true, varies: true},
		{title: "text", give: kind("text/plain"), packed: true, varies: true},
		{title: "not found", give: with(js, func(a *answer) { a.status = 404 }), packed: true, varies: true},
		{title: "Set-Cookie", give: with(kind("application/json"), func(a *answer) { a.headers = "Set-Cookie: s=1" }), packed: true, varies: true},
		{title: "page", give: kind("text/html")},
		{title: "XHTML page", give: kind("application/xhtml+xml")},
		{title: "woff2", give: kind("font/woff2")},
		{title: "photo", give: kind("image/jpeg")},
		{title: "event stream", give: kind("text/event-stream")},
		{title: "gRPC", give: kind("application/grpc-web+json")},
		{title: "no type", give: kind("")},
		{title: "small", give: with(js, func(a *answer) { a.body = longText[:worthPacking-1] })},
		{title: "just large enough", give: with(js, func(a *answer) { a.body = longText[:worthPacking] }), packed: true, varies: true},
		{title: "packed by the origin", give: header("Content-Encoding: br")},
		{title: "identity", give: header("Content-Encoding: identity"), packed: true, varies: true},
		{title: "no-transform", give: header("Cache-Control: public, No-Transform")},
		{title: "error", give: with(js, func(a *answer) { a.status = 500 })},
		{title: "created", give: with(js, func(a *answer) { a.status = 201 })},
		{title: "piece", give: with(js, func(a *answer) { a.status, a.headers = 206, "Content-Range: bytes 0-9/99" })},
		{title: "no body", give: with(js, func(a *answer) { a.status = 204 })},
		{title: "not modified", give: with(js, func(a *answer) { a.status = 304 })},
		{title: "HEAD", give: js, method: "HEAD", varies: true},
		{title: "Range that the origin ignores", give: js, ask: "Range: bytes=0-9", varies: true},
		{title: "gzip refused", give: js, ask: "Accept-Encoding: gzip;q=0, *", noAsked: true, varies: true},
		{title: "gzip not asked for", give: js, ask: "Accept-Encoding: br", noAsked: true, varies: true},
		{title: "Vary is there already", give: header("Vary: Origin, accept-encoding"), packed: true, varies: true},
	} {
		give = c.give
		headers := []string{"Accept-Encoding", "gzip, deflate, br"}
		if c.noAsked {
			headers = nil
		}
		if name, value, ok := strings.Cut(c.ask, ": "); ok {
			headers = append(headers, name, value)
		}
		method := c.method
		if method == "" {
			method = "GET"
		}
		status, body, h := lab.do(method, "a.test", "/app.js", nil, headers...)
		if status != c.give.status {
			t.Errorf("%s: status %d, want %d", c.title, status, c.give.status)
			continue
		}
		if vary := strings.ToLower(strings.Join(h["Vary"], ",")); strings.Contains(vary, "accept-encoding") != c.varies || strings.Count(vary, "accept-encoding") > 1 {
			t.Errorf("%s: Vary %q", c.title, vary)
		}
		if got := h.Get("Content-Encoding") == "gzip"; got != c.packed {
			t.Errorf("%s: packed %v, want %v", c.title, got, c.packed)
			continue
		}
		if !c.packed {
			if h.Get("Etag") != `"v1"` || h.Get("Accept-Ranges") == "" {
				t.Errorf("%s: the headers of a plain answer were changed: %v", c.title, h)
			}
			continue
		}
		if got := unzip(t, body); got != c.give.body {
			t.Errorf("%s: %d bytes arrived, want %d", c.title, len(got), len(c.give.body))
		}
		if len(body) > len(c.give.body)/2 {
			t.Errorf("%s: %d of %d bytes were sent", c.title, len(body), len(c.give.body))
		}
		if h.Get("Etag") != `W/"v1-wgz"` || h.Get("Accept-Ranges") != "" || h.Get("Content-Length") == strconv.Itoa(len(c.give.body)) {
			t.Errorf("%s: headers of a packed answer: %v", c.title, h)
		}
	}
}

func TestCompressionOfPagesIsAChoice(t *testing.T) {
	lab := startOriginLab(t, packingSite(testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, longText)
	}), true))
	for _, c := range []struct {
		site, dest string
		packed     bool
	}{{"none", "document", true}, {"cross-site", "document", true}, {"same-origin", "empty", true}, {"", "", true}, {"cross-site", "image", false}, {"cross-site", "iframe", false}} {
		_, _, h := lab.do("GET", "a.test", "/", nil, "Accept-Encoding", "gzip", "Sec-Fetch-Site", c.site, "Sec-Fetch-Dest", c.dest)
		if got := h.Get("Content-Encoding") == "gzip"; got != c.packed {
			t.Errorf("%+v: packed %v", c, got)
		}
	}
}

// Without the setting nothing is touched.
func TestNoCompressionWithoutTheSetting(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Seen", r.Header.Get("If-None-Match"))
		_, _ = io.WriteString(w, longText)
	})}})
	_, body, h := lab.do("GET", "a.test", "/a.css", nil, "Accept-Encoding", "gzip", "If-None-Match", `W/"v1-wgz"`)
	if body != longText || h.Get("Etag") != `"v1"` || h.Get("Vary") != "" || h.Get("Seen") != `W/"v1-wgz"` {
		t.Errorf("%d bytes, %v", len(body), h)
	}
}

// Data can hold a secret. It is packed only when no other site can have asked for it in the
// name of the visitor.
func TestDataIsNotPackedForOtherSites(t *testing.T) {
	for _, c := range []struct {
		title   string
		headers []string
		others  bool
	}{
		{"no cookies", []string{"Sec-Fetch-Site", "cross-site"}, false},
		{"own page", []string{"Cookie", "s=1", "Sec-Fetch-Site", "same-origin"}, false},
		{"own subdomain", []string{"Cookie", "s=1", "Sec-Fetch-Site", "same-site"}, false},
		{"typed in", []string{"Cookie", "s=1", "Sec-Fetch-Site", "none"}, false},
		{"another site", []string{"Cookie", "s=1", "Sec-Fetch-Site", "cross-site"}, true},
		{"password that the browser remembers", []string{"Authorization", "Basic YTpi", "Sec-Fetch-Site", "cross-site"}, true},
		{"token of a script", []string{"Authorization", "Bearer abc", "Sec-Fetch-Site", "cross-site"}, false},
		{"old browser, own page", []string{"Cookie", "s=1", "Referer", "https://a.test/x"}, false},
		{"old browser, other page", []string{"Cookie", "s=1", "Referer", "https://b.test/a.test"}, true},
		{"old browser, other origin", []string{"Cookie", "s=1", "Origin", "null", "Referer", "https://a.test/"}, true},
		{"old browser that says nothing", []string{"Cookie", "s=1"}, true},
	} {
		r := httptest.NewRequest("GET", "https://a.test/api", nil)
		for i := 0; i < len(c.headers); i += 2 {
			r.Header.Set(c.headers[i], c.headers[i+1])
		}
		r.TLS = &tls.ConnectionState{}
		if got := sentByOthers(r); got != c.others {
			t.Errorf("%s: %v", c.title, got)
		}
		r.Header.Set("Accept-Encoding", "gzip")
		give := func(kind string) bool {
			rec := httptest.NewRecorder()
			(&compression{}).answers(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", kind)
				_, _ = io.WriteString(w, longText)
			})).ServeHTTP(rec, r)
			return rec.Header().Get("Content-Encoding") == "gzip"
		}
		if give("application/json") == c.others || !give("text/css") {
			t.Errorf("%s: JSON packed %v, style packed %v", c.title, give("application/json"), give("text/css"))
		}
	}
	r := httptest.NewRequest("GET", "https://a.test/api", nil)
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{}}}
	if !sentByOthers(r) {
		t.Error("a client certificate is sent by the browser as well")
	}
}

// An origin that compares tags as text, as many applications do, still understands them.
func TestCompressionKeepsTagsWorking(t *testing.T) {
	version := `"v1"`
	lab := startOriginLab(t, packingSite(testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", version)
		switch {
		case r.Method == "PUT" && r.Header.Get("If-Match") != version:
			w.WriteHeader(http.StatusPreconditionFailed)
		case r.Method == "PUT":
			w.WriteHeader(http.StatusNoContent)
		case r.Header.Get("If-None-Match") == version:
			w.WriteHeader(http.StatusNotModified)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Seen", r.Header.Get("If-Range"))
			_, _ = io.WriteString(w, longText)
		}
	}), false))
	_, _, h := lab.do("GET", "a.test", "/api/1", nil, "Accept-Encoding", "gzip")
	tag := h.Get("Etag")
	status, body, h := lab.do("GET", "a.test", "/api/1", nil, "Accept-Encoding", "gzip", "If-None-Match", tag)
	if status != 304 || body != "" || h.Get("Etag") != tag || h.Get("Vary") != "Accept-Encoding" {
		t.Errorf("asked again with %s: %d %v", tag, status, h)
	}
	if status, _, _ = lab.do("PUT", "a.test", "/api/1", strings.NewReader("{}"), "If-Match", tag); status != 204 {
		t.Errorf("PUT with If-Match %s: %d", tag, status)
	}
	// Half of a packed answer must not go on with a piece of the plain one.
	if status, _, h = lab.do("GET", "a.test", "/api/1", nil, "If-Range", tag, "Range", "bytes=100-"); status != 200 || h.Get("Seen") != tag {
		t.Errorf("If-Range: %d %v", status, h)
	}
	version = `"3,14"`
	_, _, h = lab.do("GET", "a.test", "/api/1", nil, "Accept-Encoding", "gzip")
	if status, _, _ = lab.do("PUT", "a.test", "/api/1", strings.NewReader("{}"), "If-Match", h.Get("Etag")); status != 204 {
		t.Errorf("PUT with a comma in the tag, If-Match %s: %d", h.Get("Etag"), status)
	}
	version = `"v2"`
	if status, body, h = lab.do("GET", "a.test", "/api/1", nil, "Accept-Encoding", "gzip", "If-None-Match", tag); status != 200 || unzip(t, body) != longText || h.Get("Etag") == tag {
		t.Errorf("after a change: %d %v", status, h)
	}
	if status, _, _ = lab.do("PUT", "a.test", "/api/1", strings.NewReader("{}"), "If-Match", tag); status != 412 {
		t.Errorf("PUT after a change: %d", status)
	}
}

func TestTagsAreTranslated(t *testing.T) {
	for in, want := range map[string]string{
		`W/"a-wgz"`:               `"a"`,
		`"b", W/"a-wgz",W/"c"`:    `"b", "a",W/"c"`,
		`W/"a"`:                   `W/"a"`,
		`"a-wgz"`:                 `"a-wgz"`, // of the origin itself
		`*`:                       `*`,
		`W/"-wgz"`:                `""`,
		`W/"a,b-wgz"`:             `"a,b"`,
		`W/"a", "b-wgz", W/"c`:    `W/"a", "b-wgz", W/"c`,
		`-wgz"`:                   `-wgz"`,
		`W/"a-wgz", W/"a-wgz-wgz`: `"a", W/"a-wgz-wgz`,
	} {
		if got := originTags(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
	for in, want := range map[string]string{`"a"`: `W/"a-wgz"`, `W/"a"`: `W/"a"`, `a`: `a`, ``: ``, `"`: `"`, `"a,b"`: `W/"a,b-wgz"`, `W/"a-wgz"`: `W/"a-wgz"`} {
		h := http.Header{"Etag": {in}}
		if markTag(h); h.Get("Etag") != want {
			t.Errorf("%s: %s, want %s", in, h.Get("Etag"), want)
		}
	}
}

func FuzzTags(f *testing.F) {
	for _, s := range []string{`"a"`, `"a", W/"b-wgz"`, `W/"`, `,,-wgz",`, "\"\xff\""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got := originTags(s); len(got) > len(s) {
			t.Fatalf("%q became %q", s, got)
		}
		h := http.Header{"Etag": {s}}
		if markTag(h); h.Get("Etag") != s && strings.Count(s, `"`) == 2 && originTags(h.Get("Etag")) != s {
			t.Fatalf("%q does not come back from %q", s, h.Get("Etag"))
		}
	})
}

func TestCompressionLetsStreamsThrough(t *testing.T) {
	next := make(chan string)
	lab := startOriginLab(t, packingSite(testOrigin(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.(http.Flusher).Flush()
		for line := range next {
			_, _ = io.WriteString(w, line)
			w.(http.Flusher).Flush()
		}
	}), false))
	conn, err := net.Dial("tcp", lab.http)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(patience))
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a.test\r\nAccept-Encoding: gzip\r\n\r\n")
	res, err := http.ReadResponse(bufio.NewReader(conn), nil) // the header alone comes at once
	if err != nil || res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatal(err, res)
	}
	next <- "satu\n"
	z, err := gzip.NewReader(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewReader(z)
	for i, want := range []string{"satu\n", "dua\n", "tiga\n"} {
		if i > 0 {
			next <- want
		}
		if got, err := lines.ReadString('\n'); got != want || err != nil {
			t.Fatalf("%q %v, want %q before the next line is sent", got, err, want)
		}
	}
	close(next)
	if rest, err := io.ReadAll(lines); len(rest) > 0 || err != nil {
		t.Errorf("at the end: %q %v", rest, err)
	}
}

// Half an answer must not look like a whole one, neither to the browser nor to gzip.
func TestBrokenAnswerStaysBrokenWhenPacked(t *testing.T) {
	for _, length := range []string{"Transfer-Encoding: chunked", "Content-Length: 99999"} {
		lab := startOriginLab(t, packingSite(testOrigin(t, func(w http.ResponseWriter, _ *http.Request) {
			c, _, _ := w.(http.Hijacker).Hijack()
			defer c.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n"+length+"\r\n\r\n")
			if strings.HasPrefix(length, "Transfer") {
				_, _ = fmt.Fprintf(c, "%x\r\n%s\r\n", len(longText), longText)
			} else {
				_, _ = io.WriteString(c, longText)
			}
		}), false))
		used := packersUsed.Load()
		req, _ := http.NewRequest("GET", "http://"+lab.http+"/a.css", nil)
		req.Host = "a.test"
		req.Header.Set("Accept-Encoding", "gzip")
		res, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: patience}).Do(req)
		if err != nil {
			continue // not even the header arrived: broken as well
		}
		body, err := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err == nil {
			t.Errorf("%s: %d bytes arrived as a complete answer", length, len(body))
		}
		if z, zErr := gzip.NewReader(strings.NewReader(string(body))); zErr == nil {
			if _, zErr = io.ReadAll(z); zErr == nil {
				t.Errorf("%s: gzip takes it for complete", length)
			}
		}
		waitFor(t, "the packer to come back", func() bool { return packersUsed.Load() <= used })
	}
}

func TestPackedAnswerHasToBeWhole(t *testing.T) {
	for length, broken := range map[string]bool{strconv.Itoa(len(longText)): false, "99999": true} {
		func() {
			defer func() {
				if p := recover(); (p == http.ErrAbortHandler) != broken {
					t.Errorf("%s bytes were announced: %v", length, p)
				}
			}()
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set("Accept-Encoding", "gzip")
			(&compression{}).answers(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "text/css")
				w.Header().Set("Content-Length", length)
				_, _ = io.WriteString(w, longText)
			})).ServeHTTP(httptest.NewRecorder(), r)
		}()
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for end := time.Now().Add(patience / 4); !done(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("waited in vain for %s", what)
		}
	}
}

// Whoever changes answers gets plain text and the visitor a packed answer.
func TestCompressionWithDLPAndScript(t *testing.T) {
	const nik = "3173051206900001"
	text := `{"nik":"` + nik + `","isi":"` + longText + `"}`
	page := "<html><head><title>x</title></head><body>" + nik + " " + longText + "</body></html>"
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		kind, body := "application/json", text
		switch r.URL.Path {
		case "/page":
			kind, body = "text/html", page
		case "/clean":
			kind, body = "text/html", strings.ReplaceAll(page, nik, "")
		case "/style":
			kind, body = "text/css", longText
		}
		packingOrigin(kind, body)(w, r)
	})
	for _, c := range []struct {
		mode, path string
		html       bool
		status     int
		packed     bool
		has, not   string
	}{
		{"redact", "/data", false, 200, true, "317305********01", nik},
		{"redact", "/page", false, 200, false, "317305********01", nik},
		{"redact", "/page", true, 200, true, "317305********01", nik},
		{"redact", "/clean", true, 200, true, string(scriptTag), nik},
		{"block", "/data", false, 403, false, "blocked", nik},
		{"block", "/clean", true, 200, true, string(scriptTag), nik},
		{"block", "/style", false, 200, true, "Ujian", nik},
		{"monitor", "/data", false, 200, true, nik, "***"},
	} {
		s := packingSite(o, c.html)
		s.Mode, s.Dynamic.Enabled = "block", true
		s.Dlp = dlpCfg{Enabled: true, Mode: c.mode, Detectors: dlpDetectors{NIK: true}}
		lab := startOriginLab(t, s)
		status, body, h := lab.do("GET", "a.test", c.path, nil, "User-Agent", "Mozilla/5.0", "Accept", "text/html, application/json", "Accept-Encoding", "gzip, br")
		if packed := h.Get("Content-Encoding") == "gzip"; status != c.status || packed != c.packed {
			t.Errorf("%+v: %d, packed %v", c, status, packed)
			continue
		}
		if c.packed {
			body = unzip(t, body)
		}
		if strings.Contains(body, c.not) || c.status == 200 && !strings.Contains(body, c.has) {
			t.Errorf("%+v: %.300s", c, body)
		}
	}
}

func TestPackingHasALimit(t *testing.T) {
	for limit, want := range map[int64]int64{0: 128, 64 << 20: 8, 1 << 30: 40, 64 << 30: 256} {
		if got := packersFor(limit); got != want {
			t.Errorf("%d MB: %d, want %d", limit>>20, got, want)
		}
	}
	lab := startOriginLab(t, packingSite(testOrigin(t, packingOrigin("text/css", longText)), false))
	_, _, h := lab.do("GET", "a.test", "/", nil, "Accept-Encoding", "gzip, br")
	if h.Get("Content-Encoding") != "gzip" {
		t.Fatal(h)
	}
	plain := startOriginLab(t, packingSite(testOrigin(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		_, _ = io.WriteString(w, longText)
	}), false))
	packersUsed.Add(packersMost())
	defer packersUsed.Add(-packersMost())
	if _, body, h := plain.do("GET", "a.test", "/", nil, "Accept-Encoding", "gzip"); h.Get("Content-Encoding") != "" || body != longText || h.Get("Vary") == "" {
		t.Errorf("without a free packer: %d bytes, %v", len(body), h)
	}
}

func TestPackedBytesAreCounted(t *testing.T) {
	in, out := packedBytes.in.Load(), packedBytes.out.Load()
	lab := startOriginLab(t, packingSite(testOrigin(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		_, _ = io.WriteString(w, longText)
	}), false))
	_, body, _ := lab.do("GET", "a.test", "/", nil, "Accept-Encoding", "gzip")
	waitFor(t, "the count", func() bool { return packedBytes.in.Load() > in })
	if gotIn, gotOut := packedBytes.in.Load()-in, packedBytes.out.Load()-out; gotIn != int64(len(longText)) || gotOut != int64(len(body)) {
		t.Errorf("counted %d and %d, want %d and %d", gotIn, gotOut, len(longText), len(body))
	}
	if text := metricsText(lab.e); !strings.Contains(text, `aerish_compressed_bytes_total{kind="in"} `) || !strings.Contains(text, `aerish_compressed_bytes_total{kind="out"} `) {
		t.Error("the metric is missing")
	}
}

func metricsText(e *engine) string {
	var b strings.Builder
	e.writeMetrics(&b)
	return b.String()
}

// go test -run '^$' -bench Packing: what one answer of 100 KB costs. For other levels change
// packLevel.
func BenchmarkPacking(b *testing.B) {
	line := `<li class="item" data-id="%d"><a href="/kelas/%d/siswa">Siswa %d</a></li>` + "\n"
	var text strings.Builder
	for i := 0; text.Len() < 100<<10; i++ {
		fmt.Fprintf(&text, line, i*7919%10007, i%37, i*31%997)
	}
	body := []byte(text.String())
	h := (&compression{}).answers(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(body)
	}))
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		h.ServeHTTP(&discardWriter{header: http.Header{}}, r)
	}
}

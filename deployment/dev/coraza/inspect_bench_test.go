package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// inspectCase is a request whose inspection is measured. mostAllocs is the limit of
// TestInspectionStaysCheap.
type inspectCase struct {
	name, method, query, cookie, kind, body string
	mostAllocs                              float64
}

func inspectCases() []inspectCase {
	sentence := "Rapat wali murid kelas tujuh diadakan pada hari Senin di aula sekolah. "
	many := func(n int, format, separator string) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = fmt.Sprintf(format, i, i)
		}
		return strings.Join(parts, separator)
	}
	// Rows with the same few texts, as in an app, and rows with a new text in each, as in an export.
	list := func(size int, row func(i int) string) string {
		var json strings.Builder
		json.WriteString(`{"siswa":[`)
		for i := 0; json.Len() < size; i++ {
			json.WriteString(row(i) + ",")
		}
		return json.String() + `{}]}`
	}
	pupils := func(size int) string {
		return list(size, func(i int) string {
			return fmt.Sprintf(`{"id":%d,"nama":"Siti Aminah %d","kelas":"7A","nilai":%d.5,"aktif":true}`, i, i, i%100)
		})
	}
	goods := func(size int) string {
		return list(size, func(i int) string {
			return fmt.Sprintf(`{"id":%d,"sku":"BRG-%05d","title":"Buku tulis %d lembar, isi %d","price":%d,"note":"Dikirim tanggal %d Maret ke gudang %d."}`, i, i*7, i, i*3, i*1000, i%28, i)
		})
	}
	photo := bytes.Repeat([]byte("\x89\xff\x01photo\x00\x7f"), 1<<20)
	const form, json = "application/x-www-form-urlencoded", "application/json"
	const browserCookies = "sesi=8f14e45fceea167a5a36dedd4bea2543; tema=gelap; _ga=GA1.1.1234567890.1700000000; _gid=GA1.1.987654321.1700000000; " +
		"XSRF-TOKEN=eyJpdiI6IkZ5b2RkN2pHSjN3PT0ifQ; laravel_session=eyJpdiI6IjZ3V2VZSk9wdz09In0"
	return []inspectCase{
		{name: "GET", mostAllocs: 5700, method: "GET", query: "id=5"},
		{name: "GETbrowser", mostAllocs: 8400, method: "GET", query: "id=5", cookie: browserCookies},
		{name: "GET300args", mostAllocs: 62000, method: "GET", query: many(300, "a%d=x%d", "&")},
		{name: "GET999args", mostAllocs: 195000, method: "GET", query: many(999, "a%d=x%d", "&")},
		{name: "GET180cookies", mostAllocs: 26500, method: "GET", query: "id=5", cookie: many(180, "a%d=x%d", "; ")},
		{name: "Login", mostAllocs: 7000, method: "POST", kind: form, body: "username=siti&password=Rahasia%2Banget%2712&_token=8f14e45fceea167a5a36dedd4bea2543"},
		{name: "Form2KB", mostAllocs: 7700, method: "POST", kind: form, body: "judul=Rapat&isi=" + strings.ReplaceAll(strings.Repeat(sentence, 28), " ", "+")},
		{name: "Form299fields", mostAllocs: 54000, method: "POST", kind: form, body: many(299, "a%d=x%d", "&")},
		{name: "JSON1KB", mostAllocs: 8300, method: "POST", kind: json, body: pupils(1 << 10)},
		{name: "JSON10KB", mostAllocs: 22000, method: "POST", kind: json, body: pupils(10 << 10)},
		{name: "JSON100KB", mostAllocs: 86000, method: "POST", kind: json, body: pupils(100 << 10)},
		{name: "Rows100KB", mostAllocs: 117000, method: "POST", kind: json, body: goods(100 << 10)},
		{name: "Upload10MB", mostAllocs: 13500, method: "POST", kind: "multipart/form-data; boundary=x", body: "--x\r\nContent-Disposition: form-data; name=\"foto\"; filename=\"a.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n" + string(photo) + "\r\n--x--\r\n"},
	}
}

// send runs the case once. A browser's headers go with it, because they are most of a GET.
func (c inspectCase) send(waf coraza.WAF) detectResult {
	r := httptest.NewRequest(c.method, "https://"+crsTestHost+"/halaman?"+c.query, strings.NewReader(c.body))
	if c.body == "" {
		r.Body = http.NoBody // as net/http does
	}
	for name, value := range map[string]string{
		"User-Agent":      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"Accept-Language": "id-ID,id;q=0.9,en-US;q=0.8,en;q=0.7",
		"Accept-Encoding": "gzip, deflate, br, zstd",
		"Sec-Fetch-Dest":  "document",
		"Sec-Fetch-Mode":  "navigate",
		"Sec-Fetch-Site":  "same-origin",
		"Referer":         "https://" + crsTestHost + "/beranda",
		"Cookie":          c.cookie,
		"Content-Type":    c.kind,
	} {
		if value != "" {
			r.Header.Set(name, value)
		}
	}
	origin := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) })
	return serveCoraza(waf, origin, httptest.NewRecorder(), r, "bench")
}

// BenchmarkInspect measures one request through the rules of policy standard.
func BenchmarkInspect(b *testing.B) {
	waf, err := buildSiteWAF(site{Domain: crsTestHost, Mode: "block", Policy: "standard"}, "standard", "")
	if err != nil {
		b.Fatal(err)
	}
	for _, c := range inspectCases() {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(c.body)))
			for range b.N {
				if res := c.send(waf); res.Blocked {
					b.Fatalf("%+v", res)
				}
			}
		})
	}
}

// withRace: built with -race, which makes everything about ten times slower.
func withRace() bool {
	info, ok := debug.ReadBuildInfo()
	return ok && slices.Contains(info.Settings, debug.BuildSetting{Key: "-race", Value: "true"})
}

// TestInspectionStaysCheap fails when a change makes the inspection dearer. It counts
// allocations, which grow with the number of values and rules and are the same on every
// machine. An update of CRS or Coraza may need higher limits: look at BenchmarkInspect first.
func TestInspectionStaysCheap(t *testing.T) {
	if withRace() {
		t.Skip("with -race the pools drop objects at random")
	}
	waf, err := buildSiteWAF(site{Domain: crsTestHost, Mode: "block", Policy: "standard"}, "standard", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range inspectCases() {
		got := testing.AllocsPerRun(3, func() {
			if res := c.send(waf); res.Blocked {
				t.Fatalf("%s: %+v", c.name, res)
			}
		})
		t.Logf("%s: %.0f allocations, limit %.0f", c.name, got, c.mostAllocs)
		if got > c.mostAllocs {
			t.Errorf("%s: %.0f allocations, at most %.0f are expected", c.name, got, c.mostAllocs)
		}
	}
}

package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// BenchmarkInspect measures one request through the rules of policy standard.
func BenchmarkInspect(b *testing.B) {
	waf, err := buildSiteWAF(site{Domain: crsTestHost, Mode: "block", Policy: "standard"}, "standard", "")
	if err != nil {
		b.Fatal(err)
	}
	sentence := "Rapat wali murid kelas tujuh diadakan pada hari Senin di aula sekolah. "
	var json strings.Builder
	json.WriteString(`{"siswa":[`)
	for i := 0; json.Len() < 100<<10; i++ {
		fmt.Fprintf(&json, `{"id":%d,"nama":"Siti Aminah %d","kelas":"7A","nilai":%d.5,"aktif":true},`, i, i, i%100)
	}
	json.WriteString(`{}]}`)
	photo := bytes.Repeat([]byte("\x89\xff\x01photo\x00\x7f"), 1<<20)
	for _, c := range []struct{ name, method, kind, body string }{
		{"GET", "GET", "", ""},
		{"Form2KB", "POST", "application/x-www-form-urlencoded", "judul=Rapat&isi=" + strings.ReplaceAll(strings.Repeat(sentence, 28), " ", "+")},
		{"JSON100KB", "POST", "application/json", json.String()},
		{"Upload10MB", "POST", "multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"foto\"; filename=\"a.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n" + string(photo) + "\r\n--x--\r\n"},
	} {
		b.Run(c.name, func(b *testing.B) {
			origin := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) })
			b.ReportAllocs()
			b.SetBytes(int64(len(c.body)))
			for range b.N {
				r := httptest.NewRequest(c.method, "https://"+crsTestHost+"/halaman?id=5", strings.NewReader(c.body))
				r.Header.Set("User-Agent", "Mozilla/5.0")
				r.Header.Set("Accept", "*/*")
				if c.kind != "" {
					r.Header.Set("Content-Type", c.kind)
				}
				if res := serveCoraza(waf, origin, httptest.NewRecorder(), r, "bench"); res.Blocked {
					b.Fatalf("%+v", res)
				}
			}
		})
	}
}

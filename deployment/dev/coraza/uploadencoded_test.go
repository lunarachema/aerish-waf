package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// uploadLab has one site per setting. send returns the status and whether the origin got
// the whole body.
type uploadLab struct {
	*originLab
	rules map[string]*uploadRules
	whole atomic.Int64
}

func newUploadLab(t *testing.T) *uploadLab {
	t.Helper()
	lab := &uploadLab{rules: map[string]*uploadRules{}}
	o := testOrigin(t, func(_ http.ResponseWriter, r *http.Request) {
		if n, err := io.Copy(io.Discard, r.Body); err == nil {
			lab.whole.Store(n)
		}
	})
	list := []string{"jpg", "png", "pdf"}
	sites := []site{}
	for name, check := range map[string]uploadCheckCfg{
		"any.test": {Mode: "block"}, "list.test": {Mode: "block", Allow: &list}, "watch.test": {Mode: "monitor"},
		"noarchives.test": {Mode: "block", BlockArchives: true}, "off.test": {},
	} {
		lab.rules[name] = compileUploadCheck(check, "On", func(string, string) {})
		sites = append(sites, site{Domain: name, Mode: "block", Policy: "standard", Origins: []origin{o}, UploadCheck: check})
	}
	lab.originLab = startOriginLab(t, sites...)
	return lab
}

func (l *uploadLab) send(host, method, path, contentType string, body []byte, headers ...string) int {
	l.t.Helper()
	l.whole.Store(-1)
	headers = append(headers, "User-Agent", browser, "Accept", "*/*")
	if contentType != "" {
		headers = append(headers, "Content-Type", contentType)
	}
	status, _, _ := l.do(method, host, path, bytes.NewReader(body), headers...)
	if got := l.whole.Load(); status == http.StatusOK && got != int64(len(body)) || status != http.StatusOK && got >= 0 {
		l.t.Errorf("%s %s: status %d, the origin got %d of %d bytes", method, path, status, got, len(body))
	}
	return status
}

// decision is what the upload check alone says about a request. Without it a test could
// not tell whether another rule stopped the file.
func (l *uploadLab) decision(host, method, path, contentType string, body []byte, headers ...string) *uploadProblem {
	r := httptest.NewRequest(method, "http://"+host+path, bytes.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	var found *uploadProblem
	rules := l.rules[host]
	if found = checkRawUpload(rules, r); found != nil {
		return found
	}
	g := newBodyGuard(r, rules)
	if g == nil {
		return nil
	}
	g.check = func(b *fieldBatch) error {
		if found == nil {
			found = b.upload
		}
		return nil
	}
	if got, err := io.ReadAll(g); err != nil || !bytes.Equal(got, body) {
		l.t.Errorf("%s %s: %d of %d bytes, %v", method, path, len(got), len(body), err)
	}
	return found
}

func jsonOf(v any) []byte { b, _ := json.Marshal(v); return b }

type object = map[string]any

func TestRawUploads(t *testing.T) {
	lab := newUploadLab(t)
	f := sampleFiles()
	ps1 := []byte("$u = 'http://example.test/a'\r\nInvoke-WebRequest $u -OutFile a.txt\r\n")
	noise := make([]byte, 200<<10)
	rand.New(rand.NewSource(1)).Read(noise)
	photo := append(bytes.Clone(f["jpg"]), noise...)
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	_, _ = z.Write(ps1)
	_ = z.Close()
	const octets = "application/octet-stream"
	for _, c := range []struct {
		title, host, method, path, contentType string
		body                                   []byte
		want                                   int
		headers                                []string
	}{
		{"photo", "any.test", "POST", "/upload", "image/jpeg", photo, 200, nil},
		{"photo with its name", "any.test", "PUT", "/files/foto.jpg", octets, photo, 200, nil},
		{"photo in base64", "any.test", "POST", "/upload", "image/jpeg", []byte(base64Of(photo)), 200, nil},
		{"bat", "any.test", "POST", "/upload", "image/jpeg", batFile, 403, nil},
		{"bat without a name", "any.test", "POST", "/upload", octets, batFile, 403, nil},
		{"ps1 as a photo", "any.test", "POST", "/upload", "image/jpeg", ps1, 403, nil},
		{"ps1, allow list", "list.test", "POST", "/upload", octets, ps1, 403, nil},
		{"ps1 in base64", "any.test", "POST", "/upload", "image/jpeg", []byte(base64Of(ps1)), 403, nil},
		{"iso in base64", "any.test", "POST", "/upload", "image/jpeg", []byte(base64Of(f["iso"])), 403, nil},
		{"iso, name in the address", "any.test", "POST", "/upload?filename=foto.jpg", octets, f["iso"], 403, nil},
		{"iso, name in the path", "any.test", "PUT", "/files/foto.jpg", octets, f["iso"], 403, nil},
		{"iso, name in a header", "any.test", "POST", "/upload", octets, f["iso"], 403, []string{"X-File-Name", "foto%20kelas.jpg"}},
		{"iso, name in the disposition", "any.test", "POST", "/upload", octets, f["iso"], 403, []string{"Content-Disposition", `attachment; filename="foto.jpg"`}},
		{"iso without a type", "any.test", "PUT", "/files/foto.jpg", "", f["iso"], 403, nil},
		{"iso with its own name", "any.test", "PUT", "/files/linux.iso", octets, f["iso"], 200, nil},
		{"iso, no archives", "noarchives.test", "POST", "/upload", "text/plain", f["iso"], 403, nil},
		{"exe as text", "any.test", "POST", "/upload", "text/plain", f["exe"], 403, nil},
		{"exe, unknown type", "any.test", "POST", "/upload", "application/x-foo", f["exe"], 403, nil},
		{"ps1, false encoding", "any.test", "POST", "/upload", "image/jpeg", ps1, 403, []string{"Content-Encoding", "gzip"}},
		{"ps1, packed", "any.test", "POST", "/upload", "image/jpeg", packed.Bytes(), 403, []string{"Content-Encoding", "gzip"}},
		{"name of a program", "any.test", "POST", "/upload?filename=a.php", octets, []byte("halo dunia, ini teks"), 403, nil},
		{"later piece of a photo", "any.test", "PUT", "/files/foto.jpg", octets, noise, 200, []string{"Content-Range", "bytes 200-400/900"}},
		{"later piece, S3", "any.test", "PUT", "/files/foto.jpg?partNumber=2&uploadId=x", octets, noise, 200, nil},
		{"ps1 as a later piece", "any.test", "PUT", "/files/foto.jpg", "image/jpeg", ps1, 403, []string{"Content-Range", "bytes 200-400/900"}},
		{"noise as the whole photo", "any.test", "PUT", "/files/foto.jpg", octets, noise, 403, nil},
		{"binary messages", "any.test", "POST", "/api/rpc", "application/x-protobuf", noise[:4000], 200, nil},
		{"binary messages, allow list", "list.test", "POST", "/api/rpc", "application/x-protobuf", noise[:4000], 200, nil},
		{"JSON to a named address", "any.test", "PUT", "/files/foto.jpg", jsonType, []byte(`{"judul":"Liburan"}`), 200, nil},
		{"JSON, name in the query", "any.test", "POST", "/ubah?file=foto.jpg", "text/plain", []byte(`{"judul":"Liburan"}`), 200, nil},
		{"text to a program", "any.test", "POST", "/index.php", octets, []byte("halo dunia, ini teks"), 200, nil},
		{"plain text", "list.test", "POST", "/catat", "text/plain", []byte("Rapat hari Senin di aula sekolah."), 200, nil},
		{"only watched", "watch.test", "POST", "/upload", "image/jpeg", ps1, 200, nil},
		{"off", "off.test", "POST", "/upload", "image/jpeg", ps1, 200, nil},
	} {
		if no := lab.decision(c.host, c.method, c.path, c.contentType, c.body, c.headers...); (no != nil) != (c.want == 403 || c.host == "watch.test") {
			t.Errorf("%s: %+v", c.title, no)
		}
		if len(c.headers) > 0 && c.headers[0] == "Content-Range" {
			continue // CRS refuses this header by default
		}
		if got := lab.send(c.host, c.method, c.path, c.contentType, c.body, c.headers...); got != c.want {
			t.Errorf("%s: status %d instead of %d", c.title, got, c.want)
		}
	}
}

func TestFilesInBase64(t *testing.T) {
	lab := newUploadLab(t)
	f := sampleFiles()
	ps1 := []byte("$u = 'http://example.test/a'\r\nInvoke-WebRequest $u -OutFile a.txt\r\n")
	noise := make([]byte, 300<<10)
	rand.New(rand.NewSource(1)).Read(noise)
	photo := append(bytes.Clone(f["jpg"]), noise...)
	iso := append(bytes.Clone(f["iso"]), noise...)
	b64 := base64Of
	uri := func(media string, b []byte) string { return "data:" + media + ";base64," + b64(b) }
	lines := func(s string) string { // like the encoder of a mail program
		var out strings.Builder
		for i := 0; i < len(s); i += 76 {
			out.WriteString(s[i:min(len(s), i+76)] + "\r\n")
		}
		return out.String()
	}
	filler := strings.Repeat("Rapat wali murid di aula sekolah. ", 40000) // 1.3 MB
	form := func(pairs ...string) []byte {
		var parts []string
		for i := 0; i < len(pairs); i += 2 {
			parts = append(parts, url.QueryEscape(pairs[i])+"="+url.QueryEscape(pairs[i+1]))
		}
		return []byte(strings.Join(parts, "&"))
	}
	fields := func(pairs ...string) []byte {
		var b strings.Builder
		for i := 0; i < len(pairs); i += 2 {
			b.WriteString(partOf(`Content-Disposition: form-data; name="`+pairs[i]+`"`, pairs[i+1]))
		}
		return []byte(b.String() + "--b0undary--\r\n")
	}
	for _, c := range []struct {
		title, host, contentType string
		body                     []byte
		want                     int
	}{
		// What it says.
		{"photo", "any.test", jsonType, jsonOf(object{"filename": "foto.jpg", "file": uri("image/jpeg", photo)}), 200},
		{"photo, bare", "any.test", jsonType, jsonOf(object{"filename": "foto.jpg", "file": b64(photo)}), 200},
		{"photo, allow list", "list.test", jsonType, jsonOf(object{"filename": "foto.jpg", "file": b64(photo)}), 200},
		{"iso with its own name", "any.test", jsonType, jsonOf(object{"filename": "linux.iso", "file": b64(iso)}), 200},
		{"photo in a form", "any.test", formType, form("filename", "foto.jpg", "file", uri("image/jpeg", photo)), 200},

		// A type or a name that is wrong.
		{"exe, data:", "any.test", jsonType, jsonOf(object{"file": uri("image/jpeg", f["exe"])}), 403},
		{"iso, data:", "any.test", jsonType, jsonOf(object{"file": uri("image/jpeg", iso)}), 403},
		{"bat, data:", "any.test", jsonType, jsonOf(object{"file": uri("image/jpeg", batFile)}), 403},
		{"ps1, data:", "any.test", jsonType, jsonOf(object{"file": uri("image/jpeg", ps1)}), 403},
		{"data: in capitals", "any.test", jsonType, jsonOf(object{"file": strings.Replace(uri("IMAGE/JPEG", ps1), "data:", "DATA:", 1)}), 403},
		{"exe, bare", "any.test", jsonType, jsonOf(object{"foto": b64(f["exe"])}), 403},
		{"php, bare", "any.test", jsonType, jsonOf(object{"foto": b64([]byte("<?php system($_GET[0]);"))}), 403},
		{"bat, bare", "any.test", jsonType, jsonOf(object{"foto": b64(batFile)}), 403},
		{"iso and a name", "any.test", jsonType, jsonOf(object{"filename": "foto.jpg", "file": b64(iso)}), 403},
		{"iso, name after it", "any.test", jsonType, []byte(`{"data":"` + b64(iso) + `","name":"foto.jpg"}`), 403},
		{"iso, name after 1 MiB", "any.test", jsonType, []byte(`{"data":"` + b64(append(bytes.Clone(iso), make([]byte, 2<<20)...)) + `","name":"foto.jpg"}`), 403},
		{"iso and a type", "any.test", jsonType, jsonOf(object{"type": "image/jpeg", "size": 3, "data": b64(iso)}), 403},
		{"ps1 and a name", "any.test", jsonType, jsonOf(object{"fileName": "foto.jpg", "content": b64(ps1)}), 403},
		{"ps1, other field", "any.test", jsonType, jsonOf(object{"fileName": "foto.jpg", "x": b64(ps1)}), 403},
		{"noise and a name", "any.test", jsonType, jsonOf(object{"fileName": "foto.jpg", "content": b64(noise[:3000])}), 403},
		{"name outside", "any.test", jsonType, jsonOf(object{"filename": "foto.jpg", "isi": object{"data": b64(iso)}}), 403},
		{"name inside", "any.test", jsonType, jsonOf(object{"meta": object{"filename": "foto.jpg"}, "data": b64(iso)}), 403},
		{"second of a list", "any.test", jsonType, jsonOf(object{"files": []object{{"name": "a.jpg", "data": b64(photo)}, {"name": "b.jpg", "data": b64(iso)}}}), 403},
		{"second name to deceive", "any.test", jsonType, jsonOf(object{"filename": "foto.jpg", "name": "a.iso", "file": b64(iso)}), 403},
		{"extra photo to deceive", "any.test", jsonType, jsonOf(object{"filename": "foto.jpg", "file": b64(iso), "x": b64(f["jpg"])}), 403},
		{"name of a program", "any.test", jsonType, jsonOf(object{"filename": "a.php", "content": b64([]byte("halo dunia, ini sebuah teks biasa"))}), 403},
		{"misleading name", "any.test", jsonType, jsonOf(object{"filename": "foto.php.jpg", "content": b64(photo)}), 403},
		{"after 1 MiB", "any.test", jsonType, []byte(`{"a":"` + filler + `","file":"` + uri("image/jpeg", iso) + `"}`), 403},
		{"inside a long text", "any.test", jsonType, jsonOf(object{"html": filler + `<img src="` + uri("image/png", iso) + `">` + filler}), 403},

		// Written in another way.
		{"letters of an address", "any.test", jsonType, jsonOf(object{"filename": "foto.jpg", "file": base64.RawURLEncoding.EncodeToString(iso)}), 403},
		{"in lines", "any.test", jsonType, jsonOf(object{"filename": "foto.jpg", "file": lines(b64(iso))}), 403},
		{"with rubbish", "any.test", jsonType, jsonOf(object{"file": "TV!!" + b64(f["exe"])[2:]}), 403},
		{"escaped", "any.test", jsonType, []byte(`{"file":"` + strings.ReplaceAll(b64(f["exe"]), "T", `\u0054`) + `"}`), 403},
		{"after a comma", "any.test", jsonType, jsonOf(object{"file": "image/jpeg," + b64(f["exe"])}), 403},

		// Other bodies.
		{"form", "any.test", formType, form("filename", "foto.jpg", "file", b64(iso)), 403},
		{"form, small", "any.test", formType, form("foto", b64(f["exe"])), 403},
		{"form, ps1", "any.test", formType, form("file[0][name]", "foto.jpg", "file[0][data]", b64(ps1)), 403},
		{"form, plus not escaped", "any.test", formType, []byte("filename=foto.jpg&file=" + b64(iso)), 403},
		{"form, data:", "any.test", formType, form("foto", uri("image/jpeg", ps1)), 403},
		{"form fields", "any.test", multipartType, fields("filename", "foto.jpg", "file", b64(iso)), 403},
		{"form fields, data:", "any.test", multipartType, fields("foto", uri("image/png", ps1)), 403},
		{"plain text", "any.test", "text/plain", []byte(uri("image/png", iso)), 403},
		{"no type", "any.test", "", []byte(b64(f["exe"])), 403},
		{"type with a character set", "any.test", jsonType + "; charset=utf-8", jsonOf(object{"x": 1, "file": b64(f["exe"])}), 403},

		// The list of allowed types, and archives.
		{"docx, not in the list", "list.test", jsonType, jsonOf(object{"file": b64(f["ooxml"])}), 403},
		{"name not in the list", "list.test", jsonType, jsonOf(object{"filename": "a.dwg", "file": b64(noise[:3000])}), 403},
		{"ps1 without a name, list", "list.test", jsonType, jsonOf(object{"file": b64(ps1)}), 403},
		{"zip, no archives", "noarchives.test", jsonType, jsonOf(object{"file": b64(f["zip"])}), 403},
		{"zip without a name", "any.test", jsonType, jsonOf(object{"file": b64(f["zip"])}), 200},

		// Other settings.
		{"only watched", "watch.test", jsonType, jsonOf(object{"filename": "foto.jpg", "file": b64(iso)}), 200},
		{"off", "off.test", jsonType, jsonOf(object{"filename": "foto.jpg", "file": b64(iso)}), 200},
	} {
		if no := lab.decision(c.host, "POST", "/upload", c.contentType, c.body); (no != nil) != (c.want == 403 || c.host == "watch.test") {
			t.Errorf("%s: %+v", c.title, no)
		}
		if got := lab.send(c.host, "POST", "/upload", c.contentType, c.body); got != c.want {
			t.Errorf("%s: status %d instead of %d", c.title, got, c.want)
		}
	}
	if no := lab.decision("any.test", "POST", "/upload?filename=foto.jpg", jsonType, jsonOf(object{"data": b64(iso)})); no == nil {
		t.Error("a name in the address does not count")
	}
}

// Values that only look like base64, or that are other things in base64, are no uploads.
func TestHonestValuesAreNoFiles(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	random := func(n int) []byte { b := make([]byte, n); rng.Read(b); return b }
	const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlNpdGkgQW1pbmFoIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	beside := object{"filename": "foto.jpg", "name": "foto.jpg", "type": "image/jpeg"}
	png := sampleFiles()["png"]
	list := []string{"jpg", "png", "pdf"}
	report := func(string, string) {}
	for _, rules := range []*uploadRules{compileUploadCheck(uploadCheckCfg{Mode: "block"}, "On", report), compileUploadCheck(uploadCheckCfg{Mode: "block", Allow: &list}, "On", report)} {
		refused := func(value object) *uploadProblem {
			r, _ := http.NewRequest("POST", "http://a.test/simpan", bytes.NewReader(jsonOf(value)))
			r.Header.Set("Content-Type", jsonType)
			if no := checkRawUpload(rules, r); no != nil {
				return no
			}
			return newBodyGuard(r, rules).readFirst().upload
		}
		for title, value := range map[string]any{
			"word": "pemandangan", "word of 24 letters": "pertanggungjawabannyaaaa", "sentence": "Foto keluarga saya di Balikpapan waktu liburan sekolah",
			"long text": strings.Repeat("Dengan hormat kami sampaikan laporan kegiatan belajar ", 60), "capitals": strings.Repeat("PENGUMUMAN LIBUR SEKOLAH ", 30),
			"uuid": "550e8400-e29b-41d4-a716-446655440000", "hex": strings.Repeat("9f86d081884c7d65", 40), "token": jwt,
			"path": "/uploads/2026/12/foto-kelas-tujuh/abcdefghijklmnop", "address": "https://cdn.example.test/uploads/foto.jpg",
			"key": base64Of(random(256)), "nonce": base64Of(random(32)), "text about data:": "Tulis data:image/png;base64, lalu isinya",
			"small JSON in base64": base64Of(jsonOf(object{"lebar": 640, "tinggi": 480, "judul": "Foto kelas"})),
			"signature":            "data:image/png;base64," + base64Of(png), "empty picture": "data:image/png;base64,", "no picture": "data:image/png;base64,undefined",
			"HTML":                `<p>Halo</p><img src="data:image/png;base64,` + base64Of(png) + `"><p>Selesai</p>`,
			"text about a script": "Tutorial: ketik @echo off di baris pertama, lalu powershell -File a.ps1", "number": 12345678901234567,
			"PCU": "PCUmum dirawat di rumah sakit umum daerah Balikpapan", "list": []string{"foto.jpg", "a.pdf", "b.zip"},
		} {
			for _, key := range []string{"keterangan", "content", "token"} {
				doc := object{key: value}
				for k, v := range beside {
					doc[k] = v
				}
				if no := refused(doc); no != nil {
					t.Errorf("%s in %s beside a name: %+v", title, key, *no)
				}
				if no := refused(object{key: value}); no != nil {
					t.Errorf("%s in %s: %+v", title, key, *no)
				}
			}
		}
		// An encrypted body or a token must never be taken for a program.
		for i := range 30000 {
			size := []int{16, 33, 64, 256, 600}[i%5]
			for _, key := range []string{"token", "data"} {
				if no := refused(object{key: base64Of(random(size))}); no != nil {
					t.Fatalf("random value %d of %d bytes: %+v", i, size, *no)
				}
			}
		}
		for title, doc := range map[string]object{
			"shop":            {"name": "Toko Maju.com", "logo": "data:image/png;base64," + base64Of(png)},
			"icon of program": {"name": "setup.exe", "icon": base64Of(png)},
			"two files":       {"foto_filename": "a.jpg", "foto": base64Of(sampleFiles()["jpg"]), "dokumen": base64Of(sampleFiles()["pdf"])},
			"title":           {"name": "St. John v1.2", "content": base64Of([]byte("Sebuah catatan pendek tentang rapat kemarin."))},
		} {
			if no := refused(doc); no != nil {
				t.Errorf("%s: %+v", title, *no)
			}
		}
	}
}

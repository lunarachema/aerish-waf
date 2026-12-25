package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// batFile has no signature: only its words say what it is.
var batFile = []byte("\r\nREM pembaruan\r\n@echo off\r\ncopy \"%~f0\" \"%TEMP%\\a.bat\"\r\npause\r\n")

func padded(start string, size int) []byte {
	b := make([]byte, max(size, len(start)))
	copy(b, start)
	return b
}

func zipOf(names ...string) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, name := range names {
		w, _ := z.Create(name)
		_, _ = io.WriteString(w, strings.Repeat("isi berkas ", 20))
	}
	_ = z.Close()
	return b.Bytes()
}

// sampleFiles builds one small file per format.
func sampleFiles() map[string][]byte {
	pic := image.NewPaletted(image.Rect(0, 0, 40, 30), color.Palette{color.Black, color.White})
	var jpg, pngFile, gifFile, tarFile, gz bytes.Buffer
	_ = jpeg.Encode(&jpg, pic, nil)
	_ = png.Encode(&pngFile, pic)
	_ = gif.Encode(&gifFile, pic, nil)
	t := tar.NewWriter(&tarFile)
	_ = t.WriteHeader(&tar.Header{Name: "a.txt", Size: 2, Mode: 0o600})
	_, _ = t.Write([]byte("ab"))
	_ = t.Close()
	g := gzip.NewWriter(&gz)
	_, _ = g.Write([]byte("isi"))
	_ = g.Close()
	iso := make([]byte, 40000)
	copy(iso[32768:], "\x01CD001\x01")
	exe := padded("MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff", 300)
	copy(exe[128:], "PE\x00\x00")
	exe[60] = 128 // where the header stands
	return map[string][]byte{
		"jpg": jpg.Bytes(), "png": pngFile.Bytes(), "gif": gifFile.Bytes(), "tar": tarFile.Bytes(), "gz": gz.Bytes(),
		"webp": padded("RIFF\x24\x00\x00\x00WEBPVP8 ", 60), "bmp": padded("BM\x46\x00\x00\x00\x00\x00\x00\x00\x36\x00\x00\x00\x28", 70),
		"tiff": padded("II*\x00\x08\x00\x00\x00", 40), "ico": padded("\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00\x20\x00", 60),
		"heic": padded("\x00\x00\x00\x18ftypheic", 60), "pdf": []byte("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj"),
		"zip": zipOf("foto/a.jpg"), "ooxml": zipOf("[Content_Types].xml", "_rels/.rels", "word/document.xml"),
		"odf": zipOf("mimetype", "content.xml"), "jar": zipOf("META-INF/", "META-INF/MANIFEST.MF", "a/B.class"),
		"apk": zipOf("META-INF/MANIFEST.MF", "AndroidManifest.xml", "classes.dex"),
		"ole": padded("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 600),
		"msi": append(padded("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 600), "\x84\x10\x0c\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"...),
		"rar": padded("Rar!\x1a\x07\x01\x00", 40), "7z": padded("7z\xbc\xaf\x27\x1c\x00\x04", 40),
		"bz2": padded("BZh91AY&SY", 40), "xz": padded("\xfd7zXZ\x00", 40), "iso": iso, "cab": padded("MSCF\x00\x00\x00\x00", 40),
		"dmg": padded("\x78\x01\x73\x0d\x62\x62\x60", 40), "exe": exe, "elf": padded("\x7fELF\x02\x01\x01", 70),
		"macho": padded("\xcf\xfa\xed\xfe\x07\x00\x00\x01", 40), "class": padded("\xca\xfe\xba\xbe\x00\x00\x00\x41", 40),
		"wasm": padded("\x00asm\x01\x00\x00\x00", 40), "lnk": padded("L\x00\x00\x00\x01\x14\x02\x00", 80),
		"sqlite": padded("SQLite format 3\x00", 100), "mp3": padded("ID3\x04\x00", 40), "aac": padded("\xff\xf1\x50\x80", 40),
		"mp4": padded("\x00\x00\x00\x18ftypisom", 40), "mov": padded("\x00\x00\x00\x14ftypqt  ", 40),
		"avi": padded("RIFF\x24\x00\x00\x00AVI LIST", 40), "wav": padded("RIFF\x24\x00\x00\x00WAVEfmt ", 40),
		"mkv": padded("\x1a\x45\xdf\xa3", 40), "ogg": padded("OggS\x00\x02", 40), "flac": padded("fLaC\x00", 40),
		"svg":  []byte("<?xml version=\"1.0\"?>\n<!-- ikon -->\n<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"),
		"html": []byte("\xef\xbb\xbf\n<!DOCTYPE html><html><body>halo</body></html>"),
		"php":  []byte("<?php echo 1; ?>          "), "jsp": []byte("<%@ page import=\"java.io.*\" %>"), "sh": []byte("#!/bin/sh\necho halo dunia\n"),
		"bat": batFile,
	}
}

func TestFileTypes(t *testing.T) {
	samples := sampleFiles()
	for name := range fileTypes {
		if samples[name] == nil {
			t.Errorf("no sample for %s", name)
		}
	}
	for name, file := range samples {
		if got := fileTypeOf(file); got == nil || got.name != name {
			t.Errorf("%s is taken for %v", name, content{real: got})
		}
		for cut := range min(len(file), 700) { // never beyond the end
			contentOf(file[:cut])
		}
	}
	for _, text := range []string{"", "MZ,nama,alamat\n1,Budi,Jalan Melati\n", "BM 1234 AB, mobil", "BZh, kota", "# judul\nisi", "{\"a\":1}", "<catatan>x</catatan>", "nama;kota\n",
		"PK-01;barang", "GIF89a adalah format gambar", "echo adalah perintah", "setlocal tabstop=2\n", "Rem adalah penyanyi\n@budi halo", "ID3 dan mp3", "rem mdat\r\ncalc.exe\r\n", "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12"} {
		if got := fileTypeOf([]byte(text)); got != nil {
			t.Errorf("%q is taken for %s", text, got.name)
		}
	}
}

func TestUploadCheckDecisions(t *testing.T) {
	files := sampleFiles()
	files["text"] = []byte("nama,kota\nBudi,Bandung\nSari,Medan\n")
	files["ps1"] = []byte("$u = 'http://example.test/a'\r\nInvoke-WebRequest $u -OutFile a.txt\r\n")
	files["ps1 utf16"] = append([]byte{0xff, 0xfe}, utf16Of(string(files["ps1"]))...)
	files["latin1"] = []byte("copy a.txt \"caf\xe9.txt\"\r\ndel /q *.bak\r\n")
	files["short text"] = []byte("calc")
	files["gif in name"] = []byte("GIF89a;\r\n@echo off\r\ncalc\r\n")
	files["jpg and bat"] = append(bytes.Clone(files["jpg"]), "\r\n@echo off\r\ncalc\r\n"...)
	files["pdf and bat"] = []byte("rem\r\n@echo off\r\nrem %PDF-1.4\r\n")
	files["late pdf"] = []byte("@PJL JOB\r\n%PDF-1.7\n1 0 obj\n<<>>\nendobj\n")
	files["base64 jpg"] = []byte(base64.StdEncoding.EncodeToString(files["jpg"]))
	files["uri jpg"] = []byte("data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(files["jpg"]))
	files["base64 exe"] = []byte(base64.StdEncoding.EncodeToString(files["exe"]))
	files["base64 bat"] = []byte(base64.StdEncoding.EncodeToString(batFile))
	files["base64 ps1"] = []byte(base64.StdEncoding.EncodeToString(files["ps1"]))
	files["noise"] = bytes.Repeat([]byte{0x01, 0x9c, 0xf0, 0x00, 0x7e}, 40)
	files["empty"] = nil
	files["tiny"] = []byte{1, 0, 2}
	any := &uploadRules{block: true}
	only := func(words string) *uploadRules { return &uploadRules{block: true, allow: wordSet(words)} }
	noArchives := &uploadRules{block: true, blockArchives: true}
	for _, c := range []struct {
		rules                  *uploadRules
		name, declared, sample string
		want                   string
	}{
		{any, "foto.jpg", "image/jpeg", "jpg", ""},
		{any, "FOTO.JPEG", "image/jpeg", "jpg", ""},
		{any, "foto.jpg", "image/jpeg", "webp", ""},
		{any, "foto.png", "image/png", "heic", ""},
		{any, "laporan akhir v1.2 (final).docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "ooxml", ""},
		{any, "data.xlsx", "application/octet-stream", "ooxml", ""},
		{any, "terkunci.xlsx", "", "ole", ""},
		{any, "surat.doc", "application/msword", "ole", ""},
		{any, "ekspor.xls", "application/vnd.ms-excel", "html", ""},
		{any, "surat.odt", "", "odf", ""},
		{any, "invoice.pdf", "application/pdf", "pdf", ""},
		{any, "toko.com.pdf", "application/pdf", "pdf", ""},
		{any, "Belajar ASP.NET.pdf", "application/pdf", "pdf", ""},
		{any, "data.csv", "application/vnd.ms-excel", "text", ""},
		{any, "data.csv", "text/csv", "empty", ""},
		{any, "foto.jpg", "image/jpeg", "empty", ""},
		{any, "foto.jpg", "image/jpeg", "tiny", ""},
		{any, "foto.cr2", "image/x-canon-cr2", "tiff", ""},
		{any, "peta.kmz", "", "zip", ""},
		{any, "arsip.zip", "application/x-zip-compressed", "zip", ""},
		{any, "arsip.tar.gz", "application/gzip", "gz", ""},
		{any, "blob", "application/octet-stream", "noise", ""},
		{any, "data.dat", "", "noise", ""},
		{any, "blob", "image/png", "png", ""},
		{any, "ikon.svg", "image/svg+xml", "svg", ""},
		{any, "video.mp4", "video/mp4", "mov", ""},
		{any, "foto.jpg", "image/jpeg", "iso", "mismatch"},
		{any, "foto.jpg", "image/jpeg", "zip", "mismatch"},
		{any, "foto.jpg", "image/jpeg", "html", "mismatch"},
		{any, "foto.jpg", "image/jpeg", "svg", "mismatch"},
		{any, "foto.jpg", "image/jpeg", "noise", "mismatch"},
		{any, "invoice.pdf", "application/pdf", "zip", "mismatch"},
		{any, "surat.docx", "", "zip", "mismatch"},
		{any, "data.csv", "text/csv", "zip", "mismatch"},
		{any, "blob", "image/jpeg", "zip", "mismatch"},
		{any, "foto.jpg", "image/jpeg", "bat", "executable"},
		{any, "foto.jpg", "image/jpeg", "ps1", "mismatch"},
		{any, "foto.jpg", "", "ps1", "mismatch"},
		{any, "foto.jfif", "image/jpeg", "ps1 utf16", "mismatch"},
		{any, "film.mp4", "video/mp4", "ps1", "mismatch"},
		{any, "film.mp4", "video/mp4", "ps1 utf16", "mismatch"},
		{any, "film.mp4", "video/mp4", "latin1", "mismatch"},
		{any, "surat.pdf", "application/pdf", "ps1", "mismatch"},
		{any, "surat.docx", "", "text", "mismatch"},
		{any, "arsip.zip", "application/zip", "text", "mismatch"},
		{any, "citra.iso", "", "ps1", "mismatch"},
		{any, "ikon.svg", "image/svg+xml", "ps1", "mismatch"},
		{any, "foto.jpg", "image/jpeg", "short text", "mismatch"},
		{any, "foto.gif", "image/gif", "gif in name", "mismatch"},
		{any, "foto.jpg", "image/jpeg", "jpg and bat", "executable"},
		{any, "surat.pdf", "application/pdf", "pdf and bat", "executable"},
		{any, "surat.pdf", "application/pdf", "late pdf", ""},
		{any, "blob", "image/jpeg", "ps1", "mismatch"},
		{any, "catatan.txt", "text/plain", "bat", "executable"},
		{any, "catatan.txt", "text/plain", "ps1", ""},
		{any, "data.xls", "application/vnd.ms-excel", "text", ""},
		{any, "surat.doc", "application/msword", "text", ""},
		{any, "foto.jpg", "image/jpeg", "base64 jpg", ""},
		{any, "foto.jpg", "image/jpeg", "uri jpg", ""},
		{any, "foto.jpg", "image/jpeg", "base64 exe", "executable"},
		{any, "foto.jpg", "image/jpeg", "base64 bat", "executable"},
		{any, "foto.jpg", "image/jpeg", "base64 ps1", "mismatch"},
		{any, "blob", "application/octet-stream", "base64 exe", "executable"},
		{any, "kunci.txt", "text/plain", "base64 jpg", ""},
		{only("jpg pdf"), "foto.jpg", "image/jpeg", "base64 jpg", ""},
		{only("jpg pdf"), "foto.jpg", "image/jpeg", "ps1", "not_allowed"},
		{only("jpg pdf"), "blob", "", "ps1", "not_allowed"},
		{only("bat"), "a.bat", "", "bat", ""},
		{any, "foto.jpg", "image/jpeg", "exe", "executable"},
		{any, "foto.jpg", "image/jpeg", "php", "executable"},
		{any, "catatan.txt", "text/plain", "sh", "executable"},
		{any, "setup.exe", "", "exe", "executable"},
		{any, "berkas", "", "elf", "executable"},
		{any, "x.docx", "", "jar", "executable"},
		{any, "x.zip", "application/zip", "apk", "executable"},
		{any, "x.doc", "application/msword", "msi", "executable"},
		{any, "jalan.bat", "", "text", "executable"},
		{any, "foto.php.jpg", "image/jpeg", "jpg", "name"},
		{any, "invoice.pdf.exe", "", "text", "name"},
		{any, "foto.jpg.", "image/jpeg", "jpg", "name"},
		{any, "foto.php\x00.jpg", "image/jpeg", "jpg", "name"},
		{any, "foto.php%00.jpg", "image/jpeg", "jpg", "name"},
		{any, "foto\x01.jpg", "image/jpeg", "jpg", "name"},
		{any, "gpj.\u202eexe.jpg", "image/jpeg", "jpg", "name"},
		{only("jpg pdf"), "foto.jpeg", "image/jpeg", "jpg", ""},
		{only("jpg pdf"), "a.pdf", "application/pdf", "pdf", ""},
		{only("jpg pdf"), "blob", "image/jpeg", "jpg", ""},
		{only("jpg pdf"), "a.pdf", "application/pdf", "empty", ""},
		{only("jpg pdf"), "a.docx", "", "ooxml", "not_allowed"},
		{only("jpg pdf"), "a.jpg", "image/jpeg", "png", "not_allowed"},
		{only("jpg pdf"), "a.jpg", "image/jpeg", "text", "not_allowed"},
		{only("jpg pdf"), "blob", "", "noise", "not_allowed"},
		{only("docx"), "a.docx", "", "ooxml", ""},
		{only("docx"), "a.docx", "", "ole", ""},
		{only("csv"), "a.csv", "", "text", ""},
		{only("dwg"), "a.dwg", "", "noise", ""},
		{only("apk"), "app.apk", "", "apk", ""},
		{only("apk"), "app.apk", "", "exe", "executable"},
		{only(""), "a.jpg", "image/jpeg", "jpg", "not_allowed"},
		{noArchives, "a.zip", "", "zip", "not_allowed"},
		{noArchives, "a.docx", "", "ooxml", ""},
		{noArchives, "a.dat", "", "7z", "not_allowed"},
	} {
		content, ok := files[c.sample]
		if !ok {
			t.Fatalf("no sample %s", c.sample)
		}
		got := ""
		no := c.rules.checkPiece([]string{c.name}, c.declared, content[:min(len(content), fileStart)], false)
		if no != nil {
			got = strings.TrimPrefix(no.rule, uploadRulePrefix)
			if no.detail == "" || strings.Contains(no.detail, "foto") {
				t.Errorf("%q: detail %q", c.name, no.detail)
			}
		}
		if got != c.want {
			t.Errorf("%q declared %q containing %s: %q instead of %q (%+v)", c.name, c.declared, c.sample, got, c.want, no)
		}
	}
}

func utf16Of(s string) (b []byte) {
	for _, c := range []byte(s) {
		b = append(b, c, 0)
	}
	return b
}

type upload struct {
	name, contentType, extra string
	content                  []byte
}

func uploadForm(files ...upload) []byte {
	var b bytes.Buffer
	b.WriteString("--batas\r\nContent-Disposition: form-data; name=\"judul\"\r\n\r\nliburan\r\n")
	for i, f := range files {
		fmt.Fprintf(&b, "--batas\r\nContent-Disposition: form-data; name=\"berkas%d\"; filename=\"%s\"\r\nContent-Type: %s\r\n%s\r\n", i, f.name, f.contentType, f.extra)
		b.Write(f.content)
		b.WriteString("\r\n")
	}
	b.WriteString("--batas--\r\n")
	return b.Bytes()
}

func TestUploadCheck(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	var complete atomic.Int64 // bodies that reached the origin whole
	var got atomic.Int64
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if n, err := io.Copy(io.Discard, r.Body); err == nil {
			complete.Add(1)
			got.Store(n)
		}
	})
	sites := []site{}
	for _, s := range []struct{ name, mode, check string }{
		{"block.test", "block", "block"}, {"watch.test", "block", "monitor"}, {"monitor.test", "monitor", "block"},
		{"off.test", "block", "off"}, {"missing.test", "block", ""}, {"unprotected.test", "off", "block"},
	} {
		sites = append(sites, site{Domain: s.name, Mode: s.mode, Policy: "basic", Origins: []origin{o}, UploadCheck: uploadCheckCfg{Mode: s.check}})
	}
	lab := startOriginLab(t, sites...)
	files := sampleFiles()
	jpg := append(bytes.Clone(files["jpg"]), make([]byte, 300<<10)...)
	good := upload{"foto.jpg", "image/jpeg", "", jpg}
	bad := upload{"foto.jpg", "image/jpeg", "", files["exe"]}
	iso := upload{"foto.jpg", "image/jpeg", "", files["iso"]}
	encoded := upload{"foto.jpg", "image/jpeg", "Content-Transfer-Encoding: base64\r\n", []byte(base64.StdEncoding.EncodeToString(files["exe"]))}
	late := []upload{good, good, good, good, good, bad} // beyond the first MiB

	const form = "multipart/form-data; boundary=batas"
	for _, c := range []struct {
		title, host, method, contentType string
		body                             []byte
		chunked                          bool
		want                             int
	}{
		{"good", "block.test", "POST", form, uploadForm(good), false, 200},
		{"several good", "block.test", "POST", form, uploadForm(good, good, good, good, good), true, 200},
		{"exe", "block.test", "POST", form, uploadForm(bad), false, 403},
		{"iso", "block.test", "POST", form, uploadForm(iso), true, 403},
		{"second file", "block.test", "POST", form, uploadForm(good, bad), false, 403},
		{"base64", "block.test", "POST", form, uploadForm(encoded), false, 403},
		{"after 1 MiB", "block.test", "POST", form, uploadForm(late...), false, 403},
		{"after 1 MiB chunked", "block.test", "POST", form, uploadForm(late...), true, 403},
		{"check only watches", "watch.test", "POST", form, uploadForm(bad), false, 200},
		{"site only watches", "monitor.test", "POST", form, uploadForm(late...), true, 200},
		{"off", "off.test", "POST", form, uploadForm(bad), false, 200},
		{"not set", "missing.test", "POST", form, uploadForm(bad), false, 200},
		{"protection off", "unprotected.test", "POST", form, uploadForm(bad), false, 200},
		{"raw photo", "block.test", "PUT", "image/jpeg", jpg, true, 200},
		{"raw exe", "block.test", "PUT", "image/jpeg", files["exe"], false, 403},
		{"raw script", "block.test", "POST", "application/octet-stream", files["jar"], false, 403},
		{"raw unknown", "block.test", "POST", "application/octet-stream", []byte{1, 0, 2, 0}, false, 200},
	} {
		complete.Store(0)
		var body io.Reader = bytes.NewReader(c.body)
		if c.chunked {
			body = io.MultiReader(body)
		}
		status, _, _ := lab.do(c.method, c.host, "/unggah", body, "Content-Type", c.contentType)
		if status != c.want {
			t.Errorf("%s: status %d instead of %d", c.title, status, c.want)
		}
		if whole := complete.Load() == 1; whole != (c.want == 200) {
			t.Errorf("%s: whole body at the origin: %v", c.title, whole)
		}
		if c.want == 200 && got.Load() != int64(len(c.body)) {
			t.Errorf("%s: %d of %d bytes", c.title, got.Load(), len(c.body))
		}
	}
	day := time.Now().UTC().Format(logDayLayout)
	blocked := waitAuditRows(t, logs+"/blocked-"+day+".jsonl", 8)
	if len(blocked) != 8 {
		t.Errorf("%d blocked", len(blocked))
	}
	for _, row := range blocked {
		if row.Threat != "upload" || !strings.HasPrefix(row.RuleID, uploadRulePrefix) || row.Detail == "" {
			t.Errorf("%+v", row)
		}
	}
	if seen := waitAuditRows(t, logs+"/detected-"+day+".jsonl", 2); len(seen) != 2 {
		t.Errorf("%d detected", len(seen))
	}
}

// A file that only the upload check reports must not end the attack inspection.
func TestLaterPartsAreCheckedAfterAFinding(t *testing.T) {
	attack := upload{"catatan.txt", "text/plain", "", nil}
	filler := upload{"foto.jpg", "image/jpeg", "", append(bytes.Clone(sampleFiles()["jpg"]), make([]byte, 1200<<10)...)}
	bad := upload{"foto.jpg", "image/jpeg", "", sampleFiles()["zip"]}
	body := uploadForm(filler, bad, filler, attack)
	body = bytes.Replace(body, []byte("--batas--"), []byte("--batas\r\nContent-Disposition: form-data; name=\"id\"\r\n\r\n1' UNION SELECT password FROM users-- -\r\n--batas--"), 1)
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", UploadCheck: uploadCheckCfg{Mode: "monitor"},
		Origins: []origin{testOrigin(t, func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) })}})
	if status, _, _ := lab.do("POST", "a.test", "/", bytes.NewReader(body), "Content-Type", "multipart/form-data; boundary=batas"); status != http.StatusForbidden {
		t.Errorf("status %d", status)
	}
}

func TestUploadCheckSettings(t *testing.T) {
	list := func(s ...string) *[]string { return &s }
	for _, c := range []struct {
		cfg    uploadCheckCfg
		engine string
		on     bool
		block  bool
		warn   string
	}{
		{uploadCheckCfg{}, "On", false, false, ""},
		{uploadCheckCfg{Mode: "off"}, "On", false, false, ""},
		{uploadCheckCfg{Mode: "Block"}, "On", true, true, ""},
		{uploadCheckCfg{Mode: "block"}, "DetectionOnly", true, false, ""},
		{uploadCheckCfg{Mode: "block"}, "Off", false, false, "protection of this site is off"},
		{uploadCheckCfg{Mode: "ya"}, "On", false, false, "Unknown mode"},
		{uploadCheckCfg{Mode: "block", Allow: list()}, "On", true, true, ""},
		{uploadCheckCfg{Mode: "block", Allow: list(".JPG", "image/png")}, "On", true, true, "Not a file extension"},
		{uploadCheckCfg{Mode: "block", Allow: list("*")}, "On", true, true, "every upload is refused"},
		{uploadCheckCfg{Mode: "block", Allow: list("php")}, "On", true, true, "Programs are allowed"},
	} {
		var said string
		u := compileUploadCheck(c.cfg, c.engine, func(field, message string) { said += field + " " + message + "\n" })
		if (u != nil) != c.on || u != nil && u.block != c.block || !strings.Contains(said, c.warn) || c.warn == "" && said != "" {
			t.Errorf("%+v %s: %+v, said %q", c.cfg, c.engine, u, said)
		}
	}
	if w := gateWarnings(site{Domain: "a.test", UploadCheck: uploadCheckCfg{Mode: "salah"}}); len(w) != 1 || w[0].Field != "upload_check.mode" {
		t.Errorf("%+v", w)
	}
}

// A body that nobody can read is refused by the inspection, not by the upload check.
func TestUploadCheckWithBrokenForms(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "basic", UploadCheck: uploadCheckCfg{Mode: "block"},
		Origins: []origin{testOrigin(t, func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) })}})
	whole := uploadForm(upload{"foto.jpg", "image/jpeg", "", sampleFiles()["jpg"]})
	for title, body := range map[string][]byte{
		"cut off": whole[:len(whole)-30], "no boundary": []byte("foto"), "only a boundary": []byte("--batas"),
		"header without end": []byte("--batas\r\nContent-Disposition: form-data; name=\"a\"; filename=\"a.jpg\""),
	} {
		if status, _, _ := lab.do("POST", "a.test", "/", bytes.NewReader(body), "Content-Type", "multipart/form-data; boundary=batas"); status != http.StatusForbidden && status != http.StatusBadRequest {
			t.Errorf("%s: status %d", title, status)
		}
	}
}

// zeros is a file of any size that needs no memory.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestUploadCheckNeedsLittleMemory(t *testing.T) {
	const size = 200 << 20
	waf, err := buildSiteWAF(site{Domain: "a.test", Mode: "block"}, "standard", "")
	if err != nil {
		t.Fatal(err)
	}
	start := uploadForm(upload{"foto.jpg", "image/jpeg", "", sampleFiles()["jpg"]})
	at := bytes.LastIndex(start, []byte("\r\n--batas--"))
	body := io.MultiReader(bytes.NewReader(start[:at]), io.LimitReader(zeros{}, size), bytes.NewReader(start[at:]))
	r := httptest.NewRequest("POST", "/", body)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=batas")
	r.Header.Set("User-Agent", "Mozilla/5.0")
	in := &inspection{waf: waf, r: r, uploads: &uploadRules{block: true}}
	most := 0
	begin := time.Now()
	res := in.serve(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 32<<10)
		for {
			if guard, ok := r.Body.(*bodyGuard); ok {
				most = max(most, cap(guard.held))
			}
			if _, err := r.Body.Read(buf); err != nil {
				return
			}
		}
	}), httptest.NewRecorder())
	d := time.Since(begin)
	t.Logf("200 MB in %v (%.0f MB/s), at most %d KB held", d, 200/d.Seconds(), most>>10)
	if res.Blocked || most == 0 || most > mostHeld {
		t.Errorf("%+v, %d KB held", res, most>>10)
	}
}

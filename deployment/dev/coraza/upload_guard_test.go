package main

import (
	"bytes"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"testing"
)

// randomPNG returns a PNG-signed body of pseudo-random bytes (like compressed
// IDAT data) with "<?=" planted mid-stream, each followed by a binary byte, as
// happens by chance in real photos.
func randomPNG(seed int64, size int, plants int) []byte {
	rng := rand.New(rand.NewSource(seed))
	data := make([]byte, size)
	rng.Read(data)
	// Strip accidental markers so the planted ones are the only "<?=".
	data = bytes.ReplaceAll(data, []byte("<?="), []byte("<?\x00"))
	copy(data, "\x89PNG\r\n\x1a\n")
	for i := 1; i <= plants; i++ {
		at := size * i / (plants + 1)
		copy(data[at:], []byte{'<', '?', '=', 0x9c, 0x01})
	}
	return data
}

func TestImageGuardIgnoresChanceShortEchoInBinaryImages(t *testing.T) {
	cases := map[string][]byte{
		"png binary after tag": randomPNG(1, 380*1024, 3),
		// Short text run after the tag but no "?>": PHP would hit the binary
		// bytes and fail to parse, so this is not a runnable polyglot.
		"jpeg text run then binary": append(append([]byte{0xff, 0xd8, 0xff, 0xe0}, []byte("<?=Qk7;)")...), 0x00, 0xff, 0xd9),
		"jpeg empty echo":           append([]byte{0xff, 0xd8, 0xff, 0xe0}, []byte("<?=  ?>\x00")...),
		"gif tag at end":            []byte("GIF89a\x01\x00<?="),
	}
	for name, data := range cases {
		if imageHasServerScript(data) {
			t.Errorf("%s: flagged as server script", name)
		}
	}
	// Many chance hits across many photo-sized bodies: none may block.
	for seed := int64(2); seed < 40; seed++ {
		if data := randomPNG(seed, 256*1024, 8); imageHasServerScript(data) {
			t.Fatalf("seed %d: random PNG flagged", seed)
		}
	}
}

func TestImageGuardKeepsRealWebshellsInImages(t *testing.T) {
	jpegHead := []byte{0xff, 0xd8, 0xff, 0xe1, 0x00, 0x40}
	cases := map[string][]byte{
		"gif polyglot php":        []byte("GIF89a<?php system($_GET['c']); ?>"),
		"gif polyglot short echo": []byte("GIF89a\x01\x00\x01\x00<?=`$_GET[c]`?>\x00\x3b"),
		"jpeg exif short echo":    append(append(jpegHead, []byte("Exif\x00\x00<?=system($_GET['c']);?>")...), 0xff, 0xd9),
		"png short echo at eof":   append(randomPNG(7, 4096, 0), []byte("<?=passthru($_POST['x']);")...),
		"png php mid-stream":      append(randomPNG(8, 4096, 0), []byte("<?PHP eval($_POST[1]);")...),
		"jsp page directive":      []byte("\x89PNG\r\n\x1a\n<%@ page import=\"java.io.*\" %>"),
		"php script tag":          []byte("GIF89a<script language=\"php\">system('id');</script>"),
		// No binary image signature: any "<?=" still counts.
		"svg short echo":  []byte(`<svg xmlns="http://www.w3.org/2000/svg"><?= $x ?></svg>`),
		"forged image":    []byte("\x00\x01<?=\x9c"),
		"plain text shot": []byte("hello <?= 1 ?>"),
	}
	for name, data := range cases {
		if !imageHasServerScript(data) {
			t.Errorf("%s: not flagged", name)
		}
	}
}

// The search without a copy in lower case must find the same as the one with it.
func TestScriptSearchFindsTheSame(t *testing.T) {
	copied := func(data []byte) bool {
		lower := bytes.ToLower(data)
		for _, marker := range serverScriptMarkers {
			if bytes.Contains(lower, marker) {
				return true
			}
		}
		return false
	}
	for _, marker := range serverScriptMarkers {
		if marker[0] != '<' || len(marker) < 2 || !bytes.Equal(marker, bytes.ToLower(marker)) {
			t.Errorf("%q: namesServerScript looks only behind \"<\", for lower case", marker)
		}
	}
	rng := rand.New(rand.NewSource(4))
	// The Kelvin sign and the long s are the only other characters that count as ASCII letters.
	noise := []string{"<", "<<", "<?", "<%", "<s", "<\u017fcript language=\"php\"", "\u212a", "\u017f", "é", "\xff", "\x00", "php", "a", "<%@ pag", "<?ph", "<%@  page"}
	found := 0
	for range 20000 {
		var data []byte
		for range rng.Intn(12) {
			if rng.Intn(6) > 0 {
				data = append(data, noise[rng.Intn(len(noise))]...)
				continue
			}
			marker := bytes.Clone(serverScriptMarkers[rng.Intn(len(serverScriptMarkers))])
			for i := range marker {
				if rng.Intn(2) == 0 {
					marker[i] = bytes.ToUpper(marker[i : i+1])[0]
				}
			}
			if rng.Intn(3) == 0 { // the end of the piece is in the middle of it, or a byte is wrong
				marker = marker[:rng.Intn(len(marker))]
			} else if rng.Intn(4) == 0 {
				marker[rng.Intn(len(marker))] ^= 0x20
			}
			data = append(data, marker...)
		}
		want := copied(data)
		if want {
			found++
		}
		if got := namesServerScript(data); got != want {
			t.Fatalf("%q: %v, want %v", data, got, want)
		}
	}
	if found < 1000 || found > 19000 {
		t.Errorf("%d of 20000 had a marker: the test proves little", found)
	}
}

func TestBinaryImageSignatures(t *testing.T) {
	for name, head := range map[string]string{
		"png": "\x89PNG\r\n\x1a\n....", "jpeg": "\xff\xd8\xff\xe0", "gif87": "GIF87a", "gif89": "GIF89a",
		"webp": "RIFF\x10\x00\x00\x00WEBPVP8 ", "bmp": "BM\x36\x00", "tiff-le": "II*\x00", "tiff-be": "MM\x00*",
		"ico": "\x00\x00\x01\x00", "avif": "\x00\x00\x00\x1cftypavif", "heic": "\x00\x00\x00\x18ftypheic",
	} {
		if !binaryImageSignature([]byte(head)) {
			t.Errorf("%s signature not recognized", name)
		}
	}
	for _, head := range []string{"<svg", "<?xml", "RIFF\x10\x00\x00\x00WAVE", "\x00\x00\x00\x18ftypmp42", ""} {
		if binaryImageSignature([]byte(head)) {
			t.Errorf("%q must not count as a binary image", head)
		}
	}
}

func TestManagedRulesAllowPhotoWithChanceShortEcho(t *testing.T) {
	png := randomPNG(42, 380*1024, 2)
	if !bytes.Contains(png, []byte("<?=")) {
		t.Fatal("fixture must contain <?= (the bytes the old any-match check blocked)")
	}
	req := multipartRequest(t, "foto-kelas.png", "image/png", string(png))
	result := serveCoraza(managedRulesWAF(t), okOrigin(), httptest.NewRecorder(), req, "upload-png-chance")
	if result.Blocked || result.RuleID == "10043" {
		t.Fatalf("random PNG with mid-stream <?= was flagged: %#v", result)
	}
}

func TestManagedRulesBlockGIFPolyglotWebshell(t *testing.T) {
	waf := managedRulesWAF(t)
	for name, payload := range map[string]string{
		"php":        `GIF89a<?php system($_GET['c']); ?>`,
		"short echo": "GIF89a\x01\x00\x01\x00<?=`$_GET[c]`?>\x00;",
	} {
		req := multipartRequest(t, "avatar.gif", "image/gif", payload)
		result := serveCoraza(waf, okOrigin(), httptest.NewRecorder(), req, "upload-gif-polyglot")
		if !result.Blocked || result.Status != http.StatusForbidden || result.RuleID != "10043" {
			t.Errorf("%s GIF polyglot result = %#v, want rule 10043 HTTP 403", name, result)
		}
	}
}

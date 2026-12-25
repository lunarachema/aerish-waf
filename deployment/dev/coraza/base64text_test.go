package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/jpeg"
	"math/rand"
	"net/url"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// photoBytes looks like a photo to the rules: the head of a JPEG, then compressed data, in
// which every byte is as likely as any other.
func photoBytes(rnd *rand.Rand, size int) []byte {
	p := make([]byte, size)
	rnd.Read(p)
	copy(p, "\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
	return p
}

// Forms that send the "+" of base64 without escaping it, and scripts that send JSON with the
// type of a form. With t:base64Decode of Coraza 3.9.0 the two rules refused most of these
// photos. Other rules have their own opinion of a "data:" address.
func TestPhotosInFormsPass(t *testing.T) {
	sh := policyHandler(t, "block", "standard")
	for name, before := range map[string]string{
		"base64": "nama=Siti&foto=", "data:": "nama=Siti&foto=data:image/jpeg;base64,", "JSON as form": `{"nama":"Siti","foto":"`,
	} {
		rnd := rand.New(rand.NewSource(1))
		for range 3 {
			body := before + base64.StdEncoding.EncodeToString(photoBytes(rnd, 100<<10))
			if strings.HasPrefix(body, "{") {
				body += `"}`
			}
			if res, _ := postBody(t, sh, formType, []byte(body)); res.RuleID == "10134" || res.RuleID == "10135" {
				t.Errorf("%s: an honest photo is refused by rule %s", name, res.RuleID)
			}
		}
	}
}

var base64Attacks = []string{
	`<script>alert(1)</script>`, `<img src=x onerror=alert(1)>`, `<svg/onload=alert(1)>`, `<iframe src=javascript:alert(1)>`,
	`https://x/<script>alert(1)</script>`, `<p title="é ā 中" onclick="alert(1)">Halo</p>`,
	"<\x00i\x00m\x00g\x00 \x00s\x00r\x00c\x00=\x00x\x00 \x00o\x00n\x00e\x00r\x00r\x00o\x00r\x00=\x00a\x00>\x00", // UTF-16
	`' OR '1'='1`, `1' OR 1=1-- -`, `1 UNION SELECT password FROM users-- -`, `1' AND SLEEP(5)-- -`,
}

// Ways in which base64 arrives.
var base64Shapes = map[string]func(string) string{
	"as it is":      func(e string) string { return e },
	"data:":         func(e string) string { return "data:image/png;base64," + e },
	"a stray sign":  func(e string) string { return e[:5] + "!" + e[5:] },
	"a stray blank": func(e string) string { return e[:len(e)-6] + " " + e[len(e)-6:] },
	"lines":         func(e string) string { return e[:12] + "\r\n" + e[12:] },
}

func TestAttacksInBase64AreFound(t *testing.T) {
	sh := policyHandler(t, "block", "standard")
	refusedSQL := rule1013x(t, "detectSQLiText", "t:removeNulls,t:replaceComments")
	refusedXSS := rule1013x(t, "detectXSSContent", "t:jsDecode,t:removeNulls")
	for name, shape := range base64Shapes {
		for _, attack := range base64Attacks {
			value := shape(base64.StdEncoding.EncodeToString([]byte(attack)))
			if !refusedSQL(value) && !refusedXSS(value) {
				t.Errorf("%s: %q is not seen by the rules", name, attack)
			}
			if name == "data:" && strings.Contains(attack, "\x00") {
				continue // shortenBase64 takes UTF-16 in a data: address for a picture
			}
			if res, _ := postBody(t, sh, formType, []byte("foto="+url.QueryEscape(value))); !res.Blocked {
				t.Errorf("%s: %q is let through", name, attack)
			}
		}
	}
	if hidden := "data:image/png;doc=" + base64.StdEncoding.EncodeToString([]byte(base64Attacks[0])) + ";base64,AAAA"; !refusedXSS(hidden) {
		t.Errorf("%q is let through", hidden)
	}
}

// rule1013x is rule 10134 or 10135 alone.
func rule1013x(t *testing.T, operator, moreSteps string) func(value string) bool {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\nSecRequestBodyAccess On\nSecRule ARGS \"@" + operator +
		`" "id:1,phase:2,deny,t:none,t:base64DecodeText,t:urlDecodeUni,t:htmlEntityDecode,` + moreSteps + `"`))
	if err != nil {
		t.Fatal(err)
	}
	return func(value string) bool {
		tx := waf.NewTransaction()
		defer tx.Close()
		tx.ProcessRequestHeaders()
		tx.AddPostRequestArgument("foto", value)
		it, err := tx.ProcessRequestBody()
		if err != nil {
			t.Fatal(err)
		}
		return it != nil
	}
}

func TestBothRulesReadBase64AsText(t *testing.T) {
	aerishRulesOnce.Do(loadAerishRules)
	if n := strings.Count(aerishSemantic, ",t:base64DecodeText,"); n != 2 || strings.Contains(aerishSemantic, "t:base64Decode,") {
		t.Fatalf("t:base64DecodeText is in %d rules, want 10134 and 10135", n)
	}
}

// An attack in the middle of a photo is found nearly always, the photo alone passes.
func TestAttacksInsideAPhotoAreFound(t *testing.T) {
	refused := rule1013x(t, "detectXSSContent", "t:jsDecode,t:removeNulls")
	for name, shape := range base64Shapes {
		for _, size := range []int{90, 400, 3000, 12000} {
			rnd := rand.New(rand.NewSource(int64(size)))
			all, found, wrong := 0, 0, 0
			for range 10 {
				photo, rest := photoBytes(rnd, size), make([]byte, size)
				rnd.Read(rest)
				for _, attack := range base64Attacks {
					if !strings.HasPrefix(attack, "<") {
						continue // libinjection judges SQL from its beginning
					}
					all++
					if refused(shape(base64.StdEncoding.EncodeToString(append(append(photo[:size:size], attack...), rest...)))) {
						found++
					}
				}
				if refused(shape(base64.StdEncoding.EncodeToString(append(photo[:size:size], rest...)))) {
					wrong++
				}
			}
			if found*100 < all*90 || wrong > 1 {
				t.Errorf("%s, %d bytes on both sides: %d of %d attacks found, %d of 10 photos refused", name, size, found, all, wrong)
			}
		}
	}
}

// SQL is judged from its beginning, so nothing may be put in front of it or cut out of it:
// one stray character at any place, with and without bytes behind it that are no text.
func TestSQLInBase64WithAStrayCharacterIsFound(t *testing.T) {
	refused := rule1013x(t, "detectSQLiText", "t:removeNulls,t:replaceComments")
	noText := strings.Repeat("\x80\xff\x81", 9)
	for _, attack := range []string{
		"1 OR 1=1", "admin'--", "' or 1=1--", "1' WAITFOR DELAY '0:0:5'--", "1' UNION SELECT 1,2,3-- -", "1'\xa0OR\xa01=1-- -", "'\xa0OR\xa01\xa0=\xa01\xa0--\xa0-",
		"1' UNION SELECT 1,2,3-- " + noText, "1' OR 1=1-- " + noText, "1' OR SLEEP(5)-- " + noText, "1 OR 1=1-- \xff\xd8\xff" + noText,
	} {
		e := base64.StdEncoding.EncodeToString([]byte(attack))
		for at := range len(e) + 1 {
			for _, front := range []string{"", "data:image/png;base64,", "DATA:text/plain;charset=UTF-8;base64,", `{"foto":"`} {
				if value := front + e[:at] + " " + e[at:]; !refused(value) {
					t.Errorf("%q: %q is let through", attack, value)
				}
			}
		}
	}
}

// The tables at the beginning of a JPEG depend on the encoder and the quality only. Some are
// text that looks like SQL, if they are taken for the beginning of the value or read together.
// The heads are from libjpeg with quality 25, 54 and 57, and from libvips, which writes the
// tables without a JFIF header in front, with quality 25.
func TestTheTablesOfAJPEGAreNoSQL(t *testing.T) {
	refusedSQL := rule1013x(t, "detectSQLiText", "t:removeNulls,t:replaceComments")
	refusedXSS := rule1013x(t, "detectXSSContent", "t:jsDecode,t:removeNulls")
	rnd := rand.New(rand.NewSource(1))
	check := func(name string, photo []byte) {
		e := base64.StdEncoding.EncodeToString(photo)
		for _, value := range []string{e, strings.ReplaceAll(e, "+", " "), `{"foto":"` + strings.ReplaceAll(e, "+", " ") + `"}`} {
			if refusedSQL(value) || refusedXSS(value) {
				t.Errorf("%s: %.40q… is refused", name, value)
			}
		}
	}
	for i, head := range []string{
		"/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDACAWGBwYFCAcGhwkIiAmMFA0MCwsMGJGSjpQdGZ6eHJmcG6AkLicgIiuim5woNqirr7EztDOfJri8uDI8LjKzsb/2wBDASIkJDAqMF40NF7GhHCExsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsb/wgARCAMABAADASIAAhEBAxEB/8QA",
		"/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA8KCw0LCQ8NDA0REA8RFiUYFhQUFi0gIhslNS84NzQvNDM7QlVIOz9QPzM0SmRLUFdaX2BfOUdob2dcblVdX1v/2wBDARARERYTFisYGCtbPTQ9W1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1tbW1v/wAARCAKAAeADASIAAhEBAxEB/8QA",
		"/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA4JCgwKCQ4MCwwPDw4QFSIWFRMTFSoeIBkiMiw0NDEsMC83Pk9DNzpLOy8wRV5GS1JUWVlZNUJhaGBWZ09XWVX/2wBDAQ8PDxUSFSgWFihVOTA5VVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVX/wAARCAKAAoADAREAAhEBAxEB/8QA",
		"/9j/2wBDACAWGBwYFCAcGhwkIiAmMFA0MCwsMGJGSjpQdGZ6eHJmcG6AkLicgIiuim5woNqirr7EztDOfJri8uDI8LjKzsb/2wBDASIkJDAqMF40NF7GhHCExsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsbGxsb/wAARCAarBQADASIAAhEBAxEB/8QAGgABAQEBAQEBAAAAAAAAAAAA",
	} {
		b, err := base64.StdEncoding.DecodeString(head)
		if err != nil {
			t.Fatal(err)
		}
		check(fmt.Sprintf("head %d", i), append(b, photoBytes(rnd, 3000)[20:]...))
	}
	picture := image.NewRGBA(image.Rect(0, 0, 160, 120))
	for i := range picture.Pix {
		picture.Pix[i] = byte(i/640 + i%640/8 + rnd.Intn(24))
	}
	for quality := 1; quality <= 100; quality++ {
		var photo bytes.Buffer
		if err := jpeg.Encode(&photo, picture, &jpeg.Options{Quality: quality}); err != nil {
			t.Fatal(err)
		}
		check(fmt.Sprintf("quality %d", quality), photo.Bytes())
	}
}

// What is text from end to end is judged as a whole, in any language, as long as it is UTF-8.
func TestShortAttacksBehindOtherLettersAreFound(t *testing.T) {
	refused := rule1013x(t, "detectSQLiText", "t:removeNulls,t:replaceComments")
	for _, before := range []string{"中文中文中文", "中文 中文 中文 中文", "привет всем", "éééééééé", "\ufffd\ufffd\ufffd", strings.Repeat("中文", 70)} {
		e := base64.StdEncoding.EncodeToString([]byte(before + "' or 1=1-- -"))
		for _, value := range []string{e, e[:5] + "!" + e[5:]} {
			if !refused(value) {
				t.Errorf("%.40q… (%q) is let through", before, value[:12])
			}
		}
	}
}

// Sentences are no base64. What a decoder makes of them must not be taken for an attack.
func TestSentencesAreNoBase64(t *testing.T) {
	refusedSQL := rule1013x(t, "detectSQLiText", "t:removeNulls,t:replaceComments")
	refusedXSS := rule1013x(t, "detectXSSContent", "t:jsDecode,t:removeNulls")
	for _, s := range []string{
		// refused with t:base64Decode of Coraza 3.9.0
		"listrik januari mereka", "juni listrik jalan nilai", "telepon baik tidak minyak internet rumah listrik",
		"Slamet Saputra, Jalan Kartini Blok C-120, RT.04 RW.19 Kec. Nasution Kota Kupang 47150",
		"Ahmad Johnson, Komp. Pemuda Asri No 4 Rt 14 Rw 14 Ds. Lubis, Kab. Denpasar (10032)",
		// refused when every blank is read as "+"
		"klien merasa lebih baik setelah minum obat", "pemilik usaha atas nama maria hakim", "listrik pengajuan desa",
		"We need to send the report by email. Could you get an invoice by email?",
	} {
		if refusedSQL(s) || refusedXSS(s) {
			t.Errorf("%q is refused", s)
		}
	}
}

// looseBase64 must read like the transformation it replaces.
func TestLooseBase64ReadsLikeCoraza(t *testing.T) {
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(
		"SecRuleEngine On\nSecRequestBodyAccess On\n" + `SecRule ARGS_POST:x "@unconditionalMatch" "id:1,phase:2,pass,log,t:none,t:base64Decode"`))
	if err != nil {
		t.Fatal(err)
	}
	rnd := rand.New(rand.NewSource(1))
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/+/+/==--__  \r\n!{\":,\x00\xff"
	for range 3000 {
		in := make([]byte, 1+rnd.Intn(60))
		for i := range in {
			in[i] = letters[rnd.Intn(len(letters))]
		}
		tx := waf.NewTransaction()
		tx.ProcessRequestHeaders()
		tx.AddPostRequestArgument("x", string(in))
		if _, err := tx.ProcessRequestBody(); err != nil {
			t.Fatal(err)
		}
		if len(tx.MatchedRules()) != 1 {
			t.Fatalf("%q: no answer of Coraza", in)
		}
		if want, got := tx.MatchedRules()[0].MatchedDatas()[0].Value(), looseBase64(string(in)); got != want {
			t.Fatalf("%q: Coraza reads %q, we read %q", in, want, got)
		}
		tx.Close()
	}
}

func TestOnlyTheTextIsKept(t *testing.T) {
	noise := strings.Repeat("\x01\x8f\xfeab\x02", 200)
	before := textGap + noise[len(noise)-textAroundRow:]
	after := noise[:8+textAroundRow] // a text ends after eight bytes of it, six of them no text
	for _, c := range []struct{ in, want string }{
		{"", ""}, {"short", "short"}, {"\x01\x02 no", ""}, {noise, ""},
		{"admin'--" + noise, "admin'--" + after},
		{noise + "thirteen char" + noise, ""},
		{noise + "a row of letters", before + "a row of letters"},
		{noise + "a row of letters" + noise, before + "a row of letters" + after},
		{noise + "a row of" + "\x01" + "letters, one stray" + noise[:9], before + "a row of" + "\x01" + "letters, one stray" + noise[:9]},
		{noise + "a row of letters" + noise + "and another one" + noise, before + "a row of letters" + after + before + "and another one" + after},
		{noise[:textAroundRow+len(textGap)] + "a row of letters", noise[:textAroundRow+len(textGap)] + "a row of letters"},
		{strings.Repeat("only text, ", 100), strings.Repeat("only text, ", 100)},
		{strings.Repeat("Größe é 中文 text ", 100), strings.Repeat("Größe é 中文 text ", 100)},
	} {
		if got := textParts(c.in); got != c.want {
			t.Errorf("%.60q…: %q, want %q", c.in, got, c.want)
		}
	}
	for size, want := range map[int]string{383: noise[:383], 384: ""} {
		if got := base64Text(base64.StdEncoding.EncodeToString([]byte(noise[:size]))); got != want {
			t.Errorf("%d bytes: %.60q…, want %.60q…", size, got, want)
		}
	}
}

func BenchmarkBase64Text(b *testing.B) {
	photo := base64.StdEncoding.EncodeToString(photoBytes(rand.New(rand.NewSource(1)), 48<<10))
	for name, v := range map[string]string{"photo": photo, "photo with blanks": strings.ReplaceAll(photo, "+", " ")} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(v)))
			for b.Loop() {
				base64Text(v)
			}
		})
	}
}

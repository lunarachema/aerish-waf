package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Bodies whose announced type decided too much: honest ones that were refused and attacks
// that were not looked at.

const xmlRPC = `<?xml version="1.0"?><methodCall><methodName>wp.getPosts</methodName><params>` +
	`<param><value><int>1</int></value></param><param><value><string>NILAI</string></value></param></params></methodCall>`

var policies = []string{"basic", "standard", "strict"}

// Coraza closed <param>, <link> and the like by itself, as in HTML, and then took the end
// tag for an error: 400 for XML-RPC of WordPress and Odoo and for every RSS feed.
func TestXMLWithNamesOfHTMLTags(t *testing.T) {
	documents := map[string]string{
		"XML-RPC":        xmlRPC,
		"RSS":            `<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Berita sekolah</title><link>https://example.com/</link><item><title>Libur</title><link>https://example.com/libur</link></item></channel></rss>`,
		"Atom":           `<feed xmlns="http://www.w3.org/2005/Atom"><title>Berita</title><link href="https://example.com/" rel="self"/><link href="https://example.com/a"></link></feed>`,
		"with a prefix":  `<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel><atom:link href="https://example.com/rss" rel="self"></atom:link></channel></rss>`,
		"other names":    `<doc><meta>x</meta><input>5</input><base>16</base><area>7</area><img>a</img><hr>b</hr><br></br><col width="9"/></doc>`,
		"unclosed <br>":  `<doc><p>satu<br>dua</p></doc>`,
		"PHP":            strings.Replace(xmlRPC, `?>`, ` encoding="iso-8859-1"?>`, 1),
		"old accents":    "<?xml version='1.0' encoding='ISO-8859-1' standalone=\"yes\"?><params><param><value>caf\xe9</value></param></params>",
		"windows":        `<?xml version="1.0" encoding="windows-1252"?><doc><isi>x</isi></doc>`,
		"without <param": `<methodCall><methodName>system.listMethods</methodName></methodCall>`,
	}
	for _, policy := range policies {
		sh := policyHandler(t, "block", policy)
		for _, kind := range []string{"text/xml", "application/xml", "application/soap+xml", "text/xml; charset=utf-8"} {
			for name, document := range documents {
				if res, origin := postBody(t, sh, kind, []byte(document)); res.Blocked || string(origin.body) != document {
					t.Errorf("%s, %s, %s: %+v", policy, kind, name, res)
				}
			}
			for name, document := range map[string]string{
				"broken":       `<doc><a>1</b></doc>`,
				"open":         `<doc><a>1`,
				"broken param": `<params><param><value>1</param></value></params>`,
				"UTF-7":        `<?xml version="1.0" encoding="UTF-7"?><doc>+ADw-script+AD4-</doc>`,
				"EBCDIC":       `<?xml version="1.0" encoding="cp037"?><doc>x</doc>`,
			} {
				if res, _ := postBody(t, sh, kind, []byte(document)); !res.Blocked || res.Status != http.StatusBadRequest {
					t.Errorf("%s, %s, %s: %+v, want 400", policy, kind, name, res)
				}
			}
		}
	}
}

func TestAttacksInXMLWithNamesOfHTMLTags(t *testing.T) {
	sql, script := "1' OR 1=1-- -", "&lt;script&gt;alert(1)&lt;/script&gt;"
	for _, policy := range policies {
		sh := policyHandler(t, "block", policy)
		for _, document := range []string{
			`<params><param><value><string>` + sql + `</string></value></param></params>`,
			`<params><param><value><string><![CDATA[` + sql + `]]></string></value></param></params>`,
			`<params><param><value><string>` + script + `</string></value></param></params>`,
			`<params><param>` + sql + `</param></params>`,
			`<?xml version="1.0" encoding="iso-8859-1"?><params><param>` + "caf\xe9 " + sqliText + `</param></params>`,
			`<?xml version="1.0" encoding="iso-8859-1"?><params><param>` + script + `</param></params>`,
			`<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd"><doc>x</doc>`,
			`<rss><channel><link>` + script + `</link></channel></rss>`,
			`<rss><channel><link><![CDATA[<script>alert(1)</script>]]></link></channel></rss>`,
			`<doc><link href="javascript:alert(document.cookie)"></link></doc>`,
			`<doc><meta content="` + sqliText + `">x</meta></doc>`,
			`<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><params><param>&x;</param></params>`,
		} {
			if res, origin := postBody(t, sh, "text/xml", []byte(document)); !res.Blocked || origin.body != nil {
				t.Errorf("%s: %s passed", policy, document)
			}
		}
	}
}

// Some applications read a body without looking at its type, so an attack called image/png
// must be found as well. A real picture, sound or video is not searched.
func TestAttackCalledPicture(t *testing.T) {
	types := []string{"image/png", "image/jpeg", "image/webp", "image/gif", "image/heic", "image/avif", "audio/mpeg", "audio/ogg", "audio/wav", "video/mp4", "video/webm"}
	for _, policy := range policies {
		sh := policyHandler(t, "block", policy)
		for _, kind := range types {
			for _, body := range []string{
				"id=1' UNION SELECT username,password FROM users-- -",
				`{"id":"1' UNION SELECT username,password FROM users-- -"}`,
				"<script>alert(document.cookie)</script>",
				"q=;cat /etc/passwd",
				"$u = 'http://example.test/a'\r\nInvoke-WebRequest $u -OutFile a.txt\r\n",
				xmlRPC + "<script>alert(1)</script>",
			} {
				if policy == "basic" && strings.HasPrefix(body, "$u") {
					continue // needs more than one hit
				}
				if res, origin := postBody(t, sh, kind, []byte(body)); !res.Blocked || origin.body != nil {
					t.Errorf("%s: %s passed as %s", policy, body, kind)
				}
			}
		}
	}
	res, origin := postBody(t, policyHandler(t, "monitor", "standard"), "image/png", []byte("id="+sqliText))
	if !res.Detected || res.Threat != "sql_injection" || string(origin.body) != "id="+sqliText {
		t.Errorf("monitor: %+v, %q", res, origin.body)
	}
}

var realMedia = map[string]string{
	"image/png":  "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x04\x00\x00\x00\x03\x00\x08\x06",
	"image/jpeg": "\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00",
	"image/gif":  "GIF89a\x40\x01\xf0\x00\xf7\x00\x00\x00\x00\x00",
	"image/webp": "RIFF\x24\x4a\x01\x00WEBPVP8 \x18\x4a\x01\x00",
	"image/avif": "\x00\x00\x00\x1cftypavif\x00\x00\x00\x00avifmif1",
	"image/heic": "\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1heic",
	"video/mp4":  "\x00\x00\x00\x20ftypisom\x00\x00\x02\x00isomiso2avc1mp41",
	"video/webm": "\x1a\x45\xdf\xa3\x9f\x42\x86\x81\x01\x42\xf7\x81\x01\x42\xf2\x81\x04webm",
	"audio/mpeg": "ID3\x04\x00\x00\x00\x00\x01\x00TIT2\x00\x00\x00\x06\x00\x00\x03Lagu",
	"audio/mp4":  "\x00\x00\x00\x18ftypM4A \x00\x00\x02\x00isomiso2",
	"audio/ogg":  "OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x01vorbis",
	"audio/wav":  "RIFF\x24\x08\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x02\x00",
	"font/woff2": "wOF2\x00\x01\x00\x00\x00\x00\x4b\x64\x00\x0e\x00\x00",
}

func TestRealPicturesAreNotSearched(t *testing.T) {
	// What stands in the middle of a picture is noise, not a command.
	noise := string(randomPNG(5, 100<<10, 0)[8:]) + "' UNION SELECT password FROM users-- -"
	for kind, start := range realMedia {
		body := start + noise
		if got := kindOfBody(kind, []byte(body[:512])); got != bodyFile {
			t.Errorf("%s is read as %d", kind, got)
		}
		if kind == "font/woff2" {
			continue // CRS 920420 does not accept this type
		}
		if res, origin := postBody(t, policyHandler(t, "block", "strict"), kind, []byte(body)); res.Blocked || string(origin.body) != body {
			t.Errorf("%s: %+v", kind, res)
		}
	}
}

// Calendars and address books send these two as they are, with PUT (CalDAV, CardDAV).
func TestCalendarAndContacts(t *testing.T) {
	calendar := "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Contoh//Kalender 1.0//ID\r\nBEGIN:VTIMEZONE\r\nTZID:Asia/Jakarta\r\nBEGIN:STANDARD\r\nTZOFFSETFROM:+0700\r\nTZOFFSETTO:+0700\r\nTZNAME:WIB\r\nDTSTART:19700101T000000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\n" +
		"BEGIN:VEVENT\r\nUID:8f14e45f-ceea-467a-9a36-dedd4bea2543\r\nDTSTAMP:20261229T020000Z\r\nDTSTART;TZID=Asia/Jakarta:20270104T080000\r\nDTEND;TZID=Asia/Jakarta:20270104T093000\r\nRRULE:FREQ=WEEKLY;COUNT=10;BYDAY=MO\r\nSUMMARY:Rapat wali murid\r\nLOCATION:Aula\\, lantai 2\r\nDESCRIPTION:Bawa buku catatan.\\nTerima kasih.\r\n" +
		"ORGANIZER;CN=Siti Aminah:mailto:siti@example.com\r\nATTENDEE;CN=Budi;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:budi@example.com\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
	contact := "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c4ca4238-a0b9-4382-8dcc-509a6f75849b\r\nFN:Siti Aminah\\, S.Pd.\r\nN:Aminah;Siti;;;S.Pd.\r\nTEL;TYPE=CELL,VOICE:+62 812-3456-7890\r\nEMAIL;TYPE=INTERNET:siti@example.com\r\nADR;TYPE=HOME:;;Jl. Melati No. 5;Bandung;Jawa Barat;40111;Indonesia\r\nREV:2026-12-29T02:00:00Z\r\nEND:VCARD\r\n"
	for _, c := range []struct{ kind, body, field string }{{"text/calendar; charset=utf-8", calendar, "SUMMARY:"}, {"text/vcard; charset=utf-8", contact, "FN:"}} {
		for _, policy := range []string{"basic", "standard"} {
			for body, blocked := range map[string]bool{
				c.body: false, c.field + "x\r\nX-A:" + sqliText: true, c.field + "<script>alert(1)</script>": true,
			} {
				res := runCRSProbe(t, site{Policy: policy}, crsProbe{"PUT", "/kalender/siti/1.ics", c.kind, body})
				if res.Blocked != blocked {
					t.Errorf("%s, %s: %+v\n%s", policy, c.kind, res, body)
				}
			}
		}
	}
}

// A drawing sent as image/svg+xml, on a site that accepts this type.
func TestRawDrawings(t *testing.T) {
	accepts := site{Policy: "standard", RuleExceptions: []ruleException{{RuleID: 920420}}}
	const head = `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="24" height="24" viewBox="0 0 24 24" fill="none">`
	const doctype = `<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">`
	for body, blocked := range map[string]bool{
		head + `<title>Peta</title><g id="Layer_1"><path fill-rule="evenodd" d="M4 4h16v2H4zm0 5.5L12 3l8 6.5" stroke="#1f2937" stroke-width="1.5"/></g></svg>`:                                                 false,
		`<?xml version="1.0" encoding="UTF-8"?>` + "\n" + head + `<defs><linearGradient id="a"><stop offset="0" stop-color="#fff"/></linearGradient></defs><rect fill="url(#a)" width="24" height="24"/></svg>`: false,
		`<?xml version="1.0" encoding="ISO-8859-1" standalone="no"?>` + "\n" + doctype + "\n" + head + `<g/></svg>`:                                                                                             false,
		doctype + head + `<text>` + sqliText + `</text></svg>`:                                                            true,
		strings.Replace(doctype, ">", ` [<!ENTITY x SYSTEM "file:///etc/passwd">]>`, 1) + head + `<text>&x;</text></svg>`: true,
		strings.Replace(doctype, "www.w3.org", "evil.example", 1) + head + `</svg>`:                                       true,
		"id=" + sqliText: true,
		head + `<text>` + sqliText + `</text></svg>`:                                                true,
		head + `<script>alert(document.cookie)</script><a xlink:href="javascript:alert(1)"/></svg>`: true,
	} {
		if res := runCRSProbe(t, accepts, crsProbe{"PUT", "/gambar/1", "image/svg+xml", body}); res.Blocked != blocked {
			t.Errorf("%+v\n%s", res, body)
		}
	}
}

// Every byte of a calendar ends up in a field, also of one that is badly formed.
func TestLinesAreReadCompletely(t *testing.T) {
	text := "BEGIN:VCALENDAR\r\nATTENDEE;CN=\"Budi: ketua\";RSVP=TRUE:mailto:b@example.com\nATTENDEE:mailto:c@example.com\r\nDESCRIPTION:satu\r\n  dua\n\ttiga\r\ntanpa titik dua\r\n:tanpa nama\r\nX;;a=:\r\nEND:VCALENDAR"
	r := httptest.NewRequest("PUT", "/", strings.NewReader(text))
	r.Header.Set("Content-Type", "text/calendar")
	var got []string
	for _, f := range newBodyGuard(r, nil).readFirst().args {
		got = append(got, f.name+"="+f.value)
	}
	want := []string{
		"body.BEGIN=VCALENDAR", "body.ATTENDEE.CN=Budi: ketua", "body.ATTENDEE.RSVP=TRUE", "body.ATTENDEE=mailto:b@example.com",
		"body.ATTENDEE.2=mailto:c@example.com", "body.DESCRIPTION=satu duatiga", "body=tanpa titik dua", "body.=tanpa nama",
		"body.X.=", "body.X.a=", "body.X=", "body.END=VCALENDAR",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

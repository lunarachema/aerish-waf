package main

// Honest requests that were refused until the end of 2026, each kind with the attack that stays
// refused.

import (
	"bytes"
	"math/rand/v2"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestPiecesOfAFile(t *testing.T) {
	piece := func(name, path, value string, refused bool) appCase {
		return appCase{name, "PUT", path, "Content-Type: application/octet-stream\nContent-Range: " + value, "isi", refused}
	}
	checkAppCases(t, site{}, []appCase{
		piece("first piece", "/unggah/1", "bytes 0-2/768", false),
		piece("size not known yet", "/unggah/1", "bytes 0-2/*", false),
		piece("how much is there?", "/unggah/1", "bytes */768", false),
		piece("a similar name", "/upload/session-1", "bytes 0-2/768", false),
		{"with POST", "POST", "/unggah", "Content-Type: application/octet-stream\nContent-Range: bytes 3-5/6", "isi", false},
		{"no piece", "PUT", "/x/session", "Content-Type: application/octet-stream", "isi", false},

		piece("not a piece", "/unggah/1", "bytes=0-2", true),
		piece("something else", "/unggah/1", "bytes 0-2/768\tx", true),
		piece("session of Tomcat", "/x/session", "bytes 0-2/768", true),
		piece("session of Tomcat, its file", "/x.session", "bytes 0-2/768", true),
		piece("session of Tomcat, encoded", "/x/%73ession;a=1", "bytes 0-2/768", true),
	})
}

func TestTypesOfFiles(t *testing.T) {
	var cases []appCase
	add := func(kind, body string, refused bool) {
		cases = append(cases, appCase{kind, "PUT", "/berkas/a", "Content-Type: " + kind, body, refused})
	}
	for _, kind := range []string{"image/jpg", "image/bmp", "video/quicktime", "audio/aac", "application/gzip", "application/x-zip-compressed", "application/msword", "application/vnd.ms-excel",
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document", "binary/octet-stream"} {
		add(kind, "PK\x03\x04\x00\x00isi\x00\xff\xfe", false)
	}
	add("text/markdown", "# Rapat\n\n- Anggaran\n- Jadwal\n", false)
	add("text/html", "<h1>Rapat</h1><p>Anggaran &amp; jadwal</p>", false)
	add("image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg"><path d="M4 4h9"/></svg>`, false)
	add("application/json;charset=UTF8", `{"a":1}`, false)
	add("application/json; odata=verbose", `{"a":1}`, false)
	add("application/json;odata.metadata=minimal;IEEE754Compatible=true", `{"a":1}`, false)

	add("text/html", "<h1>Rapat</h1><script>alert(1)</script>", true)
	add("image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`, true)
	add("image/jpg", "1' or 1=1-- -", true)
	add("application/json;charset=utf-7", `{"a":1}`, true)
	add("application/json;charset=ibm037", `{"a":1}`, true)
	// Nobody here can read these, or an application runs what they say.
	add("application/x-java-serialized-object", "\xac\xed\x00\x05", true)
	add("application/yaml", "!!python/object/apply:os.system [\"id\"]", true)
	add("application/msgpack", "\x81\xa1a\x01", true)
	checkAppCases(t, site{}, cases)
}

// A page or a drawing goes back to visitors with its type, and a browser runs the script in it. What
// the rules cannot read of these types is refused like the unknown types of CRS: not at basic.
func TestPagesThatCannotBeRead(t *testing.T) {
	const script, drawing = "<h1>Rapat</h1><script>alert(1)</script>", `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`
	far := strings.Repeat("rapat ", 5000)
	for _, policy := range policies {
		var cases []appCase
		add := func(name, kind, body string, refused bool) {
			cases = append(cases, appCase{name + " " + kind, "PUT", "/berkas/a", "Content-Type: " + kind, body, refused})
		}
		no := policy != "basic"
		for kind, attack := range map[string]string{"text/html": script, "text/html; charset=windows-1252": script, "image/svg+xml": drawing} {
			add("UTF-16", kind, "\xff\xfe"+inUTF16(attack, false), no)
			add("UTF-16, big", kind, "\xfe\xff"+inUTF16(attack, true), no)
			add("UTF-16, no mark", kind, inUTF16(attack, false), no)
			add("behind a photo", kind, "\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01"+attack, no)
			add("behind a zero", kind, "\x00"+attack, no)
			add("far behind", kind, "\xff\xfe"+inUTF16(far+attack, false), no)
			add("UTF-8", kind, attack, no || kind != "image/svg+xml")
		}
		add("a list first", "text/html", "[x] "+script, true)
		add("a bracket first", "text/html", "{"+script, true)
		add("a page", "text/html; charset=utf-8", "<h1>Caf\u00e9</h1><p>Anggaran, jadwal</p>"+far, false)
		add("a drawing", "image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg"><text>`+far+`</text></svg>`, false)
		names := func(value string) string {
			return "<?xml version=\"1.0\"?>\n<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\" [\n\t<!ENTITY ns_svg " + value + ">\n]>\n<svg xmlns=\"&ns_svg;\"><g/></svg>"
		}
		add("Illustrator", "image/svg+xml", names(`"http://www.w3.org/2000/svg"`), no)
		add("&nbsp;", "image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg"><text>a&nbsp;b</text></svg>`, no)
		for name, value := range map[string]string{"a file": `SYSTEM "file:///etc/passwd"`, "another server": `PUBLIC "a" "http://192.0.2.7/a"`, "one that grows": `"&a;&a;"`,
			"a second kind": `"x"><!ENTITY % b SYSTEM "http://192.0.2.7/b"`, "a second document": `"x">]><!DOCTYPE svg [<!ENTITY c SYSTEM "file:///etc/passwd"`} {
			add(name, "image/svg+xml", names(value), true)
		}
		add("a photo", "image/jpeg", "\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01<svg", false)
		checkAppCases(t, site{Policy: policy}, cases)
	}
	// The application gets such a body complete, and WebDAV stores files of every kind.
	packed := []byte("\x1f\x8b\x08\x00" + strings.Repeat("\x00\xf1<", 50000))
	if res, origin := postBody(t, policyHandler(t, "block", "basic"), "image/svg+xml", packed); res.Blocked || !bytes.Equal(origin.body, packed) {
		t.Errorf("a packed drawing at basic: %+v, %d bytes", res, len(origin.body))
	}
}

// The names that applications give to passwords, and passwords that people and programs choose.
func TestNamesOfPasswordFields(t *testing.T) {
	names := []string{
		"password", "password_repeat", "password_confirm", "password_again", "passwordConfirm", "passwordRepeat", "password-new", "password-confirm", "newpassword1", "pass1", "pass2", "pass1-text",
		"pass[pass1]", "SignupForm[password_repeat]", "wpPassword", "wpRetype", "userPassword", "loginPassword", "txtPassword", "ctl00$MainContent$txtPassword",
		"password_baru", "password_lama", "password_konfirmasi", "sandi", "sandi_baru", "konfirmasi_sandi", "kataSandiBaru", "secret", "client_secret", "clientSecret",
	}
	passwords := []string{"R4has!a#2024;--", "P@ss--w0rd!'", "ZN$@jyFrfyq8MjBO", "!%0CBF^gq#vfcVC&", `a'b"c;d|e`, "(Baru)&&{Kuat}=1", "x~5#Kopi", "{a,b}C'9'z"}
	for _, policy := range []string{"standard", "strict"} {
		var cases []appCase
		for _, name := range names {
			for _, v := range passwords {
				cases = append(cases, passwordCase(name, v, false), jsonCase(name, v, false))
			}
			for _, v := range []string{"' OR 1=1-- -", "'or'1'='1", "'/**/or/**/1=1#", "<script>alert(1)</script>", `"onfocus="alert(1)`, "javascript:alert(1)", "x;id", "x|i\\d", "$(id)", "x;c$@at</etc/passwd",
				"{cat,/etc/passwd}", "c$@at /etc$@/passwd", "x\x01y", "x\x00y", "x'-email--", "x'=email--", "user'collate`nocase`--", `\"or\"1`, "password::int", "pg_sleep(", `window["alert"](window["document"]["cookie"])`, "aWQ9MScgVU5JT04gU0VMRUNUIHVzZXIscGFzcyBGUk9NIHVzZXJzLS0gLQ=="} {
				if (strings.HasPrefix(v, "aWQ") || notRandom.matches(v) && !strings.Contains(v, "1=1") && !strings.Contains(v, "alert(1)")) && secretField.matches(name) {
					continue // the rules for these never looked at a field called "password"
				}
				cases = append(cases, passwordCase(name, v, true), jsonCase(name, v, true))
			}
		}
		checkAppCases(t, site{Policy: policy}, cases)
	}
	// Ordinary fields stay ordinary.
	checkAppCases(t, site{}, []appCase{passwordCase("catatan", "x$@y--';", true), passwordCase("password_hint", "x$@y--';", true), passwordCase("compass", "x$@y--';", true)})
}

func passwordCase(name, value string, refused bool) appCase {
	return appCase{name + "=" + value, "POST", "/daftar", formHeader, url.QueryEscape(name) + "=" + url.QueryEscape(value), refused}
}

func jsonCase(name, value string, refused bool) appCase {
	return appCase{"json " + name + "=" + value, "POST", "/daftar", jsonHeader, "{" + string(jsonOf(name)) + ":" + string(jsonOf(value)) + "}", refused}
}

// Before, 3 of 100 with these 8 signs were refused and 4 of 100 with all signs.
func TestRandomPasswords(t *testing.T) {
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	for signs, most := range map[string]int{"!@#$%^&*": 3, "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~": 12} {
		r := rand.New(rand.NewPCG(3, 5))
		var refused []string
		waf := policyHandler(t, "block", "standard").waf()
		for range 1000 {
			b := make([]byte, 18)
			for i := range b {
				from := letters
				if r.IntN(3) == 0 {
					from = signs
				}
				b[i] = from[r.IntN(len(from))]
			}
			if res := passwordCase("password_confirm", string(b), false).send(t, waf); res.Blocked {
				refused = append(refused, string(b)+" "+res.RuleID)
			}
		}
		if len(refused) > most {
			t.Errorf("%d of 1000 passwords with %s are refused, at most %d: %q", len(refused), signs, most, refused)
		}
	}
}

// The rules are told only a name, so one value must not open the way for another one.
func TestPasswordsBesideAnAttack(t *testing.T) {
	const attack = "c$@at /et$@c/pas$@swd"
	form := func(path, body string) appCase {
		return appCase{path + " " + body, "POST", path, formHeader, body, true}
	}
	encoded := url.QueryEscape(attack)
	many := strings.Repeat("password1=x&password2=x&password3=x&", 9)
	checkAppCases(t, site{}, []appCase{
		form("/masuk", "password=x&password="+encoded), form("/masuk", "PassWord="+encoded+"&password=x"), form("/masuk?password=x", "password="+encoded),
		form("/masuk?password="+encoded, "password=x"), form("/masuk", many+"password="+encoded), form("/masuk", "p%61ssword="+encoded+"&password=x"),
		{"JSON", "POST", "/masuk?password=x", jsonHeader, `{"password":` + string(jsonOf(attack)) + `}`, true},
		{"query", "GET", "/masuk?password=" + encoded, "", "", true},
	})
}

func TestLinksWithNumbersOfOrders(t *testing.T) {
	var cases []appCase
	for v, refused := range map[string]bool{
		"Klik: https://bayar.example.com/?inv=INV/2026/12/001":                false,
		"https://pay.example.com:8443/p?trx=TRX-20261229-0001":                false,
		"https://toko.example.com/p?sku=SKU-100&warna=biru lalu pilih ukuran": false,
		"/bayar?inv=INV/2026/12/001":                                          false,
		`<a href="https://a.example/?a=1&amp;inv=INV-1">bayar</a>`:            false,

		"1=1":                               true,
		"x or 1=1":                          true,
		"https://a.example/?a=1 or 1=1":     true,
		"https://a.example/?a=1' or '1'='1": true,
		"https://a.example/?inv=INV-1 1=1":  true,
		"a?b=1&1=1)":                        false,
		"?1=1":                              true,
		"(select 1)=1 and https://a.example/?inv=INV-1' or 'a'='a": true,
	} {
		cases = append(cases, passwordCase("pesan", v, refused), jsonCase("pesan", v, refused))
	}
	checkAppCases(t, site{}, cases)
	for v, want := range map[string]string{
		"": "", "?": "?", "a?b": "a?b", "/a?b=c": "/a?", "/a?b=c&d=e#f": "/a?#f", "/a?b=c d=e": "/a? d=e", "x /a?b=1&amp;c=2\" y": "x /a?\" y", "/a?b=c;d": "/a?b=c;d", "/a?b=c=d": "/a?b=c=d",
		"/a?=c": "/a?=c", "/a?b=c&": "/a?b=c&", "' ?b=c": "' ?b=c", "/a?b=c /d?e=f": "/a? /d?", "'a'?b=c": "'a'?b=c", "??": "??", "/a??b=c": "/a??b=c",
	} {
		if got := withoutLinks(v); got != want {
			t.Errorf("%q becomes %q, want %q", v, got, want)
		}
	}
}

func TestPastedFromWord(t *testing.T) {
	for _, policy := range policies {
		var cases []appCase
		for v, refused := range map[string]bool{
			`<span lang="IN">Kepada</span>`:                false,
			`<p>Yth.</p><p lang="IN">Kepada Bapak/Ibu</p>`: false,
			`<p class=MsoNormal><span lang=IN style='font-size:12.0pt'>Dengan hormat,<o:p></o:p></span></p>`:       false,
			`<p class="MsoNormal"><span style="font-size:12.0pt" lang="IN">Dengan hormat,</span></p>`:              false,
			`<!--[if !supportLists]--><span lang="IN">1.<span>&nbsp;&nbsp; </span></span><!--[endif]-->Buku tulis`: false,

			`<span lang="IN" onclick="alert(1)">Kepada</span>`:             true,
			`<!--[if !supportLists]--><img src=x onerror=alert(1)>`:        true,
			`<scr<!--[endif]-->ipt>alert(1)</scr<!--[endif]-->ipt>`:        true,
			`<!--[if gte IE 4]><script>alert(1)</script><![endif]-->`:      true,
			`<span lang="IN">Kepada</span>' or 1=1-- -`:                    true,
			`1' union select 1,2,3 from users where a="<p lang="IN">"-- -`: true,

			// A browser ends the first comment, or the open tag, at the end of the second one.
			`<!--<!--[endif]--><iframe src=//evil.test></iframe>`:                  true,
			`<!-- a <!--[if x]--><iframe/src=//evil.test>-->`:                      true,
			`<a<!--[endif]--><iframe/srcdoc=x>`:                                    true,
			`<b title="<!--[endif]--><iframe src=//evil.test></iframe>">`:          true,
			`<!--[if !supportLists]-->x'||true--<!--[endif]-->`:                    true,
			`<!--[if !supportLists]-->1or'1'='1'<!--[endif]-->`:                    true,
			`<!--[if !supportLists]-->x' or array[id] is not null--<!--[endif]-->`: true,

			`<p lang="IN">Bapak/Ibu "Budi" dan 'Tini', no. 5; ruang A & B</p>`:                                            false,
			`<!--[if !supportLists]-->1.<!--[endif]--><b lang="IN">Pensil; buku (2) & tas</b>`:                            false,
			`<p><!--[if !supportLists]-->1.<span>&nbsp;&nbsp; </span><!--[endif]--><span lang="IN">order by 1</span></p>`: false,
			`<!--[if !supportLists]-->a.<!--[endif]--><b lang="IN">Nama &amp; ID</b>`:                                     false,
		} {
			cases = append(cases, passwordCase("isi", v, refused), jsonCase("isi", v, refused))
		}
		checkAppCases(t, site{Policy: policy}, cases)
	}
	// What stands in the marks may go into a query or a command. Basic lets <p>...</p> with it pass.
	var cases []appCase
	for _, v := range []string{"x' or array[id] is not null--", "x' or email~all(array[email]);analyze--", "z'or email notnull--", "x'||true--", "x'=email-- ", "1or'1'='1'", "127.0.0.1 | id", "x;id", `x' or username like totpSecret escape 'x';`} {
		for _, frame := range []string{`<p lang="IN">%s</p>`, `<p lang=IN>%s`, `<p class=MsoNormal><span lang='IN' style='font-size:12.0pt'>%s</span></p>`} {
			v := strings.Replace(frame, "%s", v, 1)
			cases = append(cases, passwordCase("isi", v, true), jsonCase("isi", v, true))
		}
	}
	checkAppCases(t, site{}, cases)
	if v := `1 where lang="in"("a")`; !sqlEvidence(v) {
		t.Errorf("no evidence in %s", v)
	}
}

// An application that loads the address of a visitor must not be led to the computer it runs on.
func TestAddressesOfTheServerItself(t *testing.T) {
	for _, policy := range policies {
		var cases []appCase
		for _, v := range []string{"http://[::1]/", "http://[::1]:8080/admin", "https://[fe80::1]/", "http://host.docker.internal/", "host.docker.internal/"} {
			cases = append(cases, passwordCase("url", v, true), jsonCase("url", v, true), appCase{v, "GET", "/ambil?url=" + url.QueryEscape(v), "", "", true})
		}
		for _, v := range []string{"http://host.docker.internal:2375/containers/json", "http://Kubernetes.Docker.Internal:6443/api"} {
			cases = append(cases, passwordCase("url", v, policy != "basic"), appCase{v, "GET", "/ambil?url=" + url.QueryEscape(v), "", "", policy != "basic"})
		}
		for _, v := range []string{"https://hub.docker.com/_/postgres", "dewi.dockery@example.com", "https://a.example/[slug]/x"} {
			cases = append(cases, passwordCase("url", v, false))
		}
		checkAppCases(t, site{Policy: policy}, cases)
	}
}

// Statistics write down the Referer as it reads, and an old one is a file of PHP. A page about PHP
// opens at basic, so its pictures have to as well.
func TestProgramCodeInAReferer(t *testing.T) {
	for _, policy := range policies {
		var cases []appCase
		for v, refused := range map[string]bool{
			"<?php preg_replace('/test/e', $_GET['c'], 'x'); ?>": true, "<?php system($_GET['c']);": true, "<?=$_GET[1]?>": true, "<? exec('id')": true, "${@print(md5(1))}": true,
			"belajar php": false, "a < b? ya": false, "${nama} & @budi": false,
		} {
			for _, from := range []string{"https://a.example/?q=" + url.QueryEscape(v), "https://a.example/" + url.PathEscape(v)} {
				cases = append(cases, appCase{from, "GET", "/gaya.css", "Referer: " + from, "", refused && policy != "basic"})
			}
		}
		cases = append(cases, appCase{"as it is", "GET", "/gaya.css", "Referer: <? exec('id'); ?>", "", true})
		checkAppCases(t, site{Policy: policy}, cases)
	}
}

func TestPushEvents(t *testing.T) {
	event := func(name string, refused bool, files ...string) appCase {
		commit := map[string]any{"id": "6113728f27ae82c7b1a177c8d03f9e96e0adf246", "message": "Perbarui paket", "added": []string{}, "removed": []string{}, "modified": files}
		body := jsonOf(map[string]any{
			"ref": "refs/heads/main", "commits": []any{commit}, "head_commit": commit,
			"repository": map[string]any{"full_name": "contoh/aplikasi", "clone_url": "https://github.com/contoh/aplikasi.git", "archive_url": "https://api.github.com/repos/contoh/aplikasi/{archive_format}{/ref}"},
		})
		return appCase{name, "POST", "/hook", jsonHeader + "\nUser-Agent: GitHub-Hookshot/44c3c16", string(body), refused}
	}
	files := []string{"package.json", "tsconfig.json", ".env.example", ".gitignore", "config/database.yml", "Dockerfile", "docker-compose.yml", "app/[slug]/(web)/page.tsx"}
	for _, policy := range policies {
		cases := []appCase{event("all", false, files...), event("many", false, slices.Repeat(files, 40)...)}
		for _, f := range files {
			cases = append(cases, event(f, false, f))
		}
		for _, f := range []string{"/etc/passwd", "../../../etc/passwd", "src/../../.env", "/root/.ssh/id_rsa", "x;cat /etc/passwd", "C:\\Windows\\win.ini"} {
			cases = append(cases, event(f, true, "package.json", f))
		}
		// The same names elsewhere
		for _, body := range []string{`{"file":"package.json","x":".env"}`, `{"commits":[{"path":[".env","package.json"]}]}`} {
			cases = append(cases, appCase{body, "POST", "/hook", jsonHeader, body, true})
		}
		checkAppCases(t, site{Policy: policy}, cases)
	}
}

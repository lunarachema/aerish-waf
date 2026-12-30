package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every virtual patch (aerish-vpatch.conf) has here the attack it is for, and honest requests that
// look like it.

type patchCase struct {
	name        string
	header      [2]string // name, value
	query       string
	contentType string
	body        string
}

func (c patchCase) run(t testing.TB, mode string) detectResult {
	method := "GET"
	if c.contentType != "" {
		method = "POST"
	}
	r := httptest.NewRequest(method, "http://"+crsTestHost+"/app?"+c.query, strings.NewReader(c.body))
	r.Header.Set("User-Agent", browserAgent)
	r.Header.Set("Accept", "*/*")
	if c.contentType != "" {
		r.Header.Set("Content-Type", c.contentType)
		r.Header.Set("Content-Length", itoa(len(c.body)))
	}
	if c.header[0] != "" {
		r.Header.Set(c.header[0], c.header[1])
	}
	return policyHandler(t, mode, "standard").inspect(&originThatReads{}, httptest.NewRecorder(), r, "patch")
}

var patchNumber = regexp.MustCompile(`\b100[6-9][0-9]\b`)

// patchOf returns the virtual patches that matched.
func patchOf(res detectResult) string {
	seen := ""
	for _, id := range patchNumber.FindAllString(res.RuleID+" "+res.MatchedVars, -1) {
		if !strings.Contains(seen, id) {
			seen = strings.TrimSpace(seen + " " + id)
		}
	}
	return seen
}

func emptyFile(name string) string {
	return partOf(`Content-Disposition: form-data; name="`+name+`"; filename=""`+"\r\nContent-Type: application/octet-stream", "")
}

func textField(name, value string) string {
	return partOf(`Content-Disposition: form-data; name="`+name+`"`, value)
}

const formEnd = "--b0undary--\r\n"

// brokenBase64 is what Java4Shell needs: blocks of 64 characters and a rest that ends too early.
func brokenBase64(blocks, rest int) string {
	return strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2", blocks) + []string{"", "=", "A=", "AB="}[rest]
}

func TestVirtualPatchesStopTheirAttack(t *testing.T) {
	deep := "f" + strings.Repeat("[a]", 12)
	sharp := strings.Repeat("\xdf", 21)
	jwt := func(header, payload, signature string) string { return header + "." + payload + "." + signature }
	for want, cases := range map[string][]patchCase{
		"10060": {
			{name: "Basic", header: [2]string{"Authorization", "Basic " + brokenBase64(1, 1)}},
			{name: "Basic, 2", header: [2]string{"Authorization", "Basic " + brokenBase64(3, 2)}},
			{name: "Basic, 3", header: [2]string{"Authorization", "Basic " + brokenBase64(40, 3)}},
			{name: "two paddings", header: [2]string{"Authorization", "Basic " + brokenBase64(1, 1) + "="}},
			{name: "Bearer, a part of a JWT", header: [2]string{"Authorization", "Bearer " + jwt("eyJhbGciOiJIUzI1NiJ9", brokenBase64(2, 1), "c2ln")}},
			{name: "url alphabet", header: [2]string{"Authorization", "Bearer " + strings.Repeat("a-_b", 16) + "="}},
			{name: "proxy", header: [2]string{"Proxy-Authorization", "Basic " + brokenBase64(1, 1)}},
			{name: "a field of the header", header: [2]string{"Authorization", "Custom a=b, token=" + brokenBase64(1, 1) + ", c=d"}},
		},
		"10065": {
			{name: "cookie", header: [2]string{"Cookie", "a=b; SESSION=" + brokenBase64(1, 1) + "; c=d"}},
			{name: "cookie in quotes", header: [2]string{"Cookie", `SESSION="` + brokenBase64(2, 2) + `"`}},
			{name: "long cookie", header: [2]string{"Cookie", "SESSION=" + brokenBase64(50, 3)}},
			{name: "JWT in a cookie, header", header: [2]string{"Cookie", "jwt=" + jwt(brokenBase64(1, 1), "eyJzdWIiOiIxIn0", "c2ln")}},
			{name: "JWT in a cookie, payload", header: [2]string{"Cookie", "jwt=" + jwt("eyJhbGciOiJIUzI1NiJ9", brokenBase64(1, 1), "c2ln")}},
			{name: "JWT in a cookie, signature", header: [2]string{"Cookie", "jwt=" + jwt("eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxIn0", brokenBase64(1, 3))}},
			{name: "OAuth state", query: "state=" + url.QueryEscape(brokenBase64(1, 1))},
			{name: "SAML", query: "SAMLRequest=" + url.QueryEscape(brokenBase64(4, 2))},
		},
		"10066": {
			{name: "form", contentType: formType, body: "data=" + url.QueryEscape(brokenBase64(1, 1))},
			{name: "JSON", contentType: jsonType, body: `{"payload":"` + brokenBase64(15, 3) + `"}`},
			{name: "multipart", contentType: multipartType, body: textField("data", strings.Repeat("a-_b", 32)+"=") + formEnd},
		},
		"10061": {
			{name: "file field without a file", contentType: multipartType, body: emptyFile(deep) + formEnd},
			{name: "many", contentType: multipartType, body: strings.Repeat(emptyFile(deep), 60) + formEnd},
			{name: "empty brackets", contentType: multipartType, body: emptyFile("f"+strings.Repeat("[]", 12)) + formEnd},
			{name: "with a file", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name="`+deep+`"; filename="a.txt"`, "x") + formEnd},
			{name: "filename first", contentType: multipartType, body: partOf(`content-disposition: form-data; filename=""; name="`+deep+`"`, "x") + formEnd},
			{name: "no quotes", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name=`+deep+`; filename=x`, "x") + formEnd},
			{name: "only filename*", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name="`+deep+`"; filename*=utf-8''x`, "x") + formEnd},
			{name: "after a megabyte", contentType: multipartType, body: textField("a", strings.Repeat("kursi rotan ", 100000)) + emptyFile(deep) + formEnd},
		},
		"10062": {
			{name: "multipart", contentType: multipartType, body: textField("f"+strings.Repeat("[a]", 24), "x") + formEnd},
			{name: "form", contentType: formType, body: "f" + strings.Repeat("[a]", 30) + "=x"},
			{name: "form, encoded", contentType: formType, body: "f" + strings.Repeat("%5Ba%5D", 60) + "=x"},
			{name: "single quotes", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name='f`+strings.Repeat("[a]", 24)+`'`, "x") + formEnd},
			{name: "two signs", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name=="f`+strings.Repeat("[]", 24)+`"`, "x") + formEnd},
			{name: "not form-data", contentType: multipartType, body: partOf(`Content-Disposition: x y; name="f`+strings.Repeat("[a]", 24)+`"`, "x") + formEnd},
		},
		"10068": {
			{name: "101 fields", contentType: multipartType, body: strings.Repeat(emptyFile("files[R1][a][a]"), 101) + formEnd},
			{name: "two levels", contentType: multipartType, body: strings.Repeat(emptyFile("f[a][b]"), 151) + formEnd},
			{name: "with files", contentType: multipartType, body: strings.Repeat(partOf(`Content-Disposition: form-data; name="f[1][2][3][4]"; filename="a.txt"`, "x"), 80) + formEnd},
			{name: "after two megabytes", contentType: multipartType, body: textField("a", strings.Repeat("kursi rotan ", 200000)) + strings.Repeat(emptyFile("f[a][b][c]"), 1000) + formEnd},
			{name: "single quotes", contentType: multipartType, body: strings.Repeat(partOf(`Content-Disposition: form-data; name='f[1][a][a]'; filename='a.png'`, "x"), 101) + formEnd},
			{name: "no quotes", contentType: multipartType, body: strings.Repeat(partOf(`Content-Disposition: form-data; name=f[1][a][a]; filename=a.png`, "x"), 101) + formEnd},
			{name: "two signs", contentType: multipartType, body: strings.Repeat(partOf(`Content-Disposition: form-data; name=="f[1][a][a]"; filename=""`, "x"), 101) + formEnd},
			{name: "name twice", contentType: multipartType, body: strings.Repeat(partOf(`Content-Disposition: form-data; name="a"; name="f[1][a][a]"; filename=""`, "x"), 101) + formEnd},
			{name: "not form-data", contentType: multipartType, body: strings.Repeat(partOf(`Content-Disposition: attachment; filename="a"; name="f[1][a][a]"`, "x"), 101) + formEnd},
			{name: "no type", contentType: multipartType, body: strings.Repeat(partOf(`Content-Disposition: name="f[1][a][a]"; filename=""`, "x"), 101) + formEnd},
		},
		"10069": {
			{name: "form", contentType: formType, body: strings.Repeat("A", 3<<20) + "=x"},
			{name: "without a value", contentType: formType, body: "a=b&f[" + strings.Repeat("kunci", 400<<10) + "]"},
			{name: "encoded", contentType: formType, body: "a=b&c=d&f%5B" + strings.Repeat("%41", 500<<10) + "%5D=x&e=f"},
			{name: "multipart", contentType: multipartType, body: textField(strings.Repeat("A", 2<<20), "x") + formEnd},
		},
		"10063": {
			{name: "text field", contentType: multipartType, body: textField("PHP_SESSION_UPLOAD_PROGRESS", "x") + emptyFile("f") + formEnd},
			{name: "lower case, blank", contentType: multipartType, body: textField(" php_session_upload_progress", "x") + formEnd},
			{name: "single quotes", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name='PHP_SESSION_UPLOAD_PROGRESS'`, "x") + formEnd},
			{name: "no quotes", contentType: multipartType, body: partOf(`Content-Disposition: form-data;name=PHP_SESSION_UPLOAD_PROGRESS`, "x") + formEnd},
			{name: "last of the form", contentType: multipartType, body: textField("sesi", "abc") + strings.Repeat(emptyFile("f[]"), 40) + textField("PHP_SESSION_UPLOAD_PROGRESS", "x") + formEnd},
			{name: "two signs", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name=="PHP_SESSION_UPLOAD_PROGRESS"`, "x") + formEnd},
			{name: "three signs, no quotes", contentType: multipartType, body: partOf(`Content-Disposition:x;name=== PHP_SESSION_UPLOAD_PROGRESS`, "x") + formEnd},
			{name: "name twice", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name="PHP_SESSION_UPLOAD_PROGRESS"; name="a"`, "x") + formEnd},
		},
		"10064": {
			{name: "multipart", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name="_method"`+"\r\nContent-Type: text/plain; charset=iso-8859-1", sharp) + formEnd},
			{name: "form", contentType: formType, body: "a=b&_method=" + strings.Repeat("%DF", 21)},
			{name: "other letters between", contentType: formType, body: "_method=" + strings.Repeat("ab%DF", 30)},
			{name: "backslash", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name="_meth\od"`, sharp) + formEnd},
			{name: "long", contentType: formType, body: "_method=" + strings.Repeat("%DF", 5000)},
			{name: "brackets", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name="[_method]"`, sharp) + formEnd},
			{name: "one bracket", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name="_method]"`, sharp) + formEnd},
		},
		"10067": {
			{name: "two names", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name="a"; name="_method"`, sharp) + formEnd},
			{name: "something behind the quotes", contentType: multipartType, body: textField("a", "b") + partOf(`Content-Disposition: form-data; name="_meth\od"x`, sharp) + formEnd},
			{name: "Content-ID", contentType: multipartType, body: partOf("Content-ID: _method\r\nContent-Type: text/plain; charset=iso-8859-1", sharp) + formEnd},
		},
	} {
		for _, c := range cases {
			name := want + ", " + c.name
			if res := c.run(t, "monitor"); !strings.Contains(patchOf(res), want) || !res.Detected || res.Blocked {
				t.Errorf("%s, monitor: %+v", name, res)
			}
			res := c.run(t, "block")
			onlyRecords := want == "10060" || want == "10065" || want == "10066"
			if !strings.Contains(patchOf(res), want) || !onlyRecords && (!res.Blocked || res.Status != http.StatusForbidden) {
				t.Errorf("%s, block: %+v", name, res)
			}
			if onlyRecords && (res.Blocked || res.Action != "detected" || res.Threat != "java") {
				t.Errorf("%s: a rule that only records: %+v", name, res)
			}
			if strings.Contains(res.MatchedVars, "QUJDREVG") {
				t.Errorf("%s: the event has the token: %s", name, res.MatchedVars)
			}
		}
	}
}

func TestVirtualPatchesLetHonestRequestsPass(t *testing.T) {
	// Text fields of content management systems with many levels.
	flexform := "data[tt_content][NEW63a1][pi_flexform][data][sDEF][lDEF][settings.items][el][5e1f][container][el][header][vDEF]"
	paragraphs := "field_isi[0][subform][field_kolom][0][subform][field_kartu][0][subform][field_tombol][0][subform][field_tautan][0][uri]"
	cases := []patchCase{
		{name: "TYPO3", contentType: multipartType, body: textField(flexform, "Judul") + textField(flexform+"[a]", "x") + formEnd},
		{name: "Drupal", contentType: multipartType, body: textField(paragraphs, "https://contoh.test/") + emptyFile("files[field_isi_0_subform_field_gambar_0][]") + formEnd},
		{name: "ACF", contentType: formType, body: "acf%5Bfield_1%5D%5Brow-0%5D%5Bfield_2%5D%5Brow-1%5D%5Bfield_3%5D%5Brow-2%5D%5Bfield_4%5D=x"},
		{name: "DataTables", contentType: formType, body: "columns[0][data]=nama&columns[0][search][value]=&order[0][column]=1"},
		{name: "WooCommerce", contentType: multipartType, body: strings.Repeat(emptyFile("variable_image[3][gallery][]"), 60) + formEnd},
		{name: "file name with brackets", contentType: multipartType, body: partOf(`Content-Disposition: form-data; name="foto[]"; filename="Foto [1] (2) [akhir].jpg"`+"\r\nContent-Type: image/jpeg", "\xff\xd8\xff\xe0") + formEnd},
		{name: "many file names with brackets", contentType: multipartType, body: strings.Repeat(partOf(`Content-Disposition: form-data; name="foto[]"; filename="Foto [1]; [2] 'x' [akhir].jpg"`+"\r\nContent-Type: image/jpeg", "\xff\xd8\xff\xe0"), 200) + formEnd},
		{name: "many text fields with levels", contentType: multipartType, body: strings.Repeat(textField("baris[1][harga][nilai]", "5"), 200) + emptyFile("f") + formEnd},
		{name: "text with brackets", contentType: multipartType, body: textField("isi", "f"+strings.Repeat("[a]", 40)+" filename=x") + formEnd},
		{name: "progress of APC", contentType: multipartType, body: textField("APC_UPLOAD_PROGRESS", "5f1") + emptyFile("f") + formEnd},
		{name: "progress of nginx", query: "X-Progress-ID=5f1a", contentType: multipartType, body: emptyFile("f") + formEnd},
		{name: "Dropzone", contentType: multipartType, body: textField("dzuuid", "1c2") + textField("dzchunkindex", "0") + textField("dztotalchunkcount", "3") + emptyFile("file") + formEnd},
		{name: "WordPress upload", contentType: multipartType, body: textField("name", "upload_progress.png") + textField("action", "upload-attachment") + textField("_wpnonce", "ab12cd34ef") + emptyFile("async-upload") + formEnd},
		{name: "a question about it", contentType: multipartType, body: textField("isi", "Apa itu name=PHP_SESSION_UPLOAD_PROGRESS?") + formEnd},
		{name: "the same as a query", query: "q=PHP_SESSION_UPLOAD_PROGRESS"},
		{name: "Rails", contentType: formType, body: "_method=delete&authenticity_token=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 64))))},
		{name: "Rails, multipart", contentType: multipartType, body: textField("_method", "patch") + textField("user[address_attributes][city]", "Köln") + formEnd},
		{name: "Laravel", contentType: formType, body: "_method=PUT&_token=" + strings.Repeat("aB3", 13) + "x"},
		{name: "German text in Latin-1", contentType: formType, body: "text=" + strings.Repeat("Stra%DFe+", 40) + "&_method=put"},
		{name: "German text in Latin-1, Rails", contentType: multipartType, body: textField("_method", "patch") + textField("isi", strings.Repeat("Stra\xdfe ", 40)) + formEnd},
		{name: "text in N'Ko, Rails", contentType: multipartType, body: textField("_method", "patch") + textField("isi", strings.Repeat("\u07d2\u07de\u07cf ", 40)) + formEnd},
		{name: "a part without a name", contentType: "multipart/related; boundary=b0undary", body: partOf("Content-Type: application/json", `{"name":"x_method.jpg"}`) + partOf("Content-Type: image/jpeg", "\xff\xd8\xff\xe0"+strings.Repeat("\xdf\x01", 40)) + formEnd},
		{name: "German text in UTF-8", contentType: formType, body: "_method=" + strings.Repeat("%C3%9F", 40)},
		{name: "SAML", query: "SAMLRequest=" + url.QueryEscape(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("s", 700)))) + "&RelayState=x"},
	}
	long := strings.Repeat("Meja jati ukir dari Jepara. ", 80000)
	photo := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01"), 200000))
	for name, body := range map[string]string{
		"JSON": `{"isi":"` + long + `"}`, "JSON with a photo": `{"foto":"` + photo + `"}`, "CSV": "id;nama;harga\n" + long, "XML": "<data>" + long + "</data>",
		"text": long, "encoded JSON": url.QueryEscape(`{"isi":"` + long + `"}`), "a photo": photo, "a long value": "foto=" + photo, "a long value of an API": "a=1&isi=" + strings.Repeat("A", 3<<20),
	} {
		cases = append(cases, patchCase{name: "with the type of a form, " + name, contentType: formType, body: body})
	}
	cases = append(cases,
		patchCase{name: "500 pictures", contentType: multipartType, body: strings.Repeat(partOf(`Content-Disposition: form-data; name="foto[]"; filename="a.txt"`, "x"), 500) + formEnd},
		patchCase{name: "many text fields with levels", contentType: multipartType, body: strings.Repeat(textField("filename[1][a][b]", "x"), 400) + formEnd},
		patchCase{name: "rows with a file", contentType: multipartType, body: strings.Repeat(textField("siswa[12][nama]", "Dewi")+emptyFile("siswa[12][foto]"), 150) + formEnd})
	random := rand.New(rand.NewSource(7))
	secret := func(n int) []byte {
		b := make([]byte, n)
		_, _ = random.Read(b)
		return b
	}
	var std, web, raw []string
	for n := 1; n <= 400; n += 1 + n/60 {
		std = append(std, base64.StdEncoding.EncodeToString(secret(n)))
		web = append(web, base64.URLEncoding.EncodeToString(secret(n)))
		raw = append(raw, base64.RawURLEncoding.EncodeToString(secret(n)))
	}
	jwtHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"2026-12"}`))
	add := func(name, header, value string) {
		cases = append(cases, patchCase{name: name, header: [2]string{header, value}})
	}
	for i := range std {
		n := len(std[i])
		add(fmt.Sprintf("Basic, %d", n), "Authorization", "Basic "+std[i])
		add(fmt.Sprintf("Bearer, %d", n), "Authorization", "Bearer "+web[i])
		add(fmt.Sprintf("JWT, %d", n), "Authorization", "Bearer "+jwtHeader+"."+raw[i]+"."+raw[(i+40)%len(raw)])
		add(fmt.Sprintf("Django, Flask, %d", n), "Cookie", "sessionid="+raw[i]+"; session=.eJ"+raw[i]+".aZ3xYw."+raw[2])
		add(fmt.Sprintf("Laravel, ASP.NET, %d", n), "Cookie", "laravel_session="+url.QueryEscape(std[i])+"; .AspNetCore.Session="+std[i])
		add(fmt.Sprintf("Rails, Express, %d", n), "Cookie", "_app_session="+url.QueryEscape(std[i])+"--"+url.QueryEscape(std[3])+"; connect.sid=s%3A"+raw[i]+"."+std[5])
		add(fmt.Sprintf("JWT in a cookie, %d", n), "Cookie", "jwt="+jwtHeader+"."+raw[i]+"."+raw[(i+40)%len(raw)]+"; padded="+web[i])
		cases = append(cases,
			patchCase{name: fmt.Sprintf("query, %d", n), query: "state=" + url.QueryEscape(std[i]) + "&code=" + raw[i] + "&token=" + url.QueryEscape(web[i])},
			patchCase{name: fmt.Sprintf("JSON, %d", n), contentType: jsonType, body: `{"data":"` + std[i] + `","payload":"` + web[i] + `"}`})
	}
	// Honest Base64 that is longer than a piece of a value ends in a piece that starts anywhere.
	for n := range 70 {
		long := base64.StdEncoding.EncodeToString(secret(48<<10 + 200 + 16*n))
		cases = append(cases,
			patchCase{name: fmt.Sprintf("long JSON, %d", len(long)), contentType: jsonType, body: `{"data":"` + long + `"}`},
			patchCase{name: fmt.Sprintf("long form, %d", len(long)), contentType: formType, body: "data=" + url.QueryEscape(long)})
	}
	for _, c := range cases {
		if res := c.run(t, "monitor"); patchOf(res) != "" {
			t.Errorf("%s: %s", c.name, res.MatchedVars)
		}
	}
}

// The file says it: each rule names its hole, and none writes a token into the log.
func TestVirtualPatchesAreDescribed(t *testing.T) {
	content, err := os.ReadFile(filepath.Join(os.Getenv("AERISH_RULES_DIR"), patchFileName))
	if err != nil {
		t.Fatal(err)
	}
	set, err := readPatches(string(content))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(set.ids) != "[10060 10061 10062 10063 10064 10065 10066 10067 10068 10069]" {
		t.Errorf("rules %v", set.ids)
	}
	for _, rule := range strings.Split(string(content), "\nSecRule ")[1:] {
		id := ruleNumber.FindStringSubmatch(rule)
		var holes []string
		for _, tag := range regexp.MustCompile(`tag:'cve:(CVE-20\d\d-\d{4,})'`).FindAllStringSubmatch(rule, -1) {
			holes = append(holes, tag[1])
		}
		if id == nil || holes == nil || !regexp.MustCompile(`msg:'[^']*\(`+strings.Join(holes, ", ")+`\)'`).MatchString(rule) {
			t.Errorf("a rule without its number or CVE: %.80s", rule)
			continue
		}
		if strings.Contains(rule, "logdata") {
			t.Errorf("rule %s writes what it found into the log", id[1])
		}
	}
}

// An exception for a patch works like one for any other rule, also for a single field.
func TestExceptionForAVirtualPatch(t *testing.T) {
	progress := func(field string) []byte { return []byte(textField(field, "x") + formEnd) }
	for name, c := range map[string]struct {
		ex   ruleException
		want int
	}{
		"whole rule":    {ruleException{RuleID: 10063}, 200},
		"this page":     {ruleException{RuleID: 10063, Scoped: true, Path: "/simpan"}, 200},
		"another page":  {ruleException{RuleID: 10063, Scoped: true, Path: "/lain"}, 403},
		"this field":    {ruleException{RuleID: 10063, Scoped: true, Param: "MULTIPART_PART_HEADERS:PHP_SESSION_UPLOAD_PROGRESS"}, 200},
		"another field": {ruleException{RuleID: 10063, Scoped: true, Param: "MULTIPART_PART_HEADERS:a"}, 403},
		"another rule":  {ruleException{RuleID: 10061}, 403},
	} {
		s := site{RuleExceptions: []ruleException{c.ex}}
		sh := &siteHandler{exceptions: compileExceptions(s, func(field, message string) { t.Errorf("%s: %s: %s", name, field, message) })}
		sh.rules.Store(&liveRules{waf: policyHandler(t, "block", "standard").waf()})
		if res, _ := postBody(t, sh, multipartType, progress("PHP_SESSION_UPLOAD_PROGRESS")); res.Status != c.want {
			t.Errorf("%s: %+v", name, res)
		}
	}
	// The switches of a site's protection count for them as well.
	off := false
	waf, err := buildSiteWAF(site{Domain: crsTestHost, Mode: "block", Protection: protectionCfg{Injection: &off}}, "standard", "")
	if err != nil {
		t.Fatal(err)
	}
	sh := &siteHandler{}
	sh.rules.Store(&liveRules{waf: waf})
	if res, _ := postBody(t, sh, multipartType, progress("PHP_SESSION_UPLOAD_PROGRESS")); res.Blocked {
		t.Errorf("protection.injection is off: %+v", res)
	}
}

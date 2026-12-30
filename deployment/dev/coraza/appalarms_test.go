package main

// What the requests of real applications (testdata/apps) made us change, each with the attack
// that the rule is for: it stays refused.

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

type appCase struct {
	name, method, path string
	headers            string // Name: value, one per line
	body               string
	refused            bool
}

func (c appCase) send(t *testing.T, waf coraza.WAF) detectResult {
	t.Helper()
	r := httptest.NewRequest(c.method, "https://"+crsTestHost+c.path, strings.NewReader(c.body))
	r.Header.Set("User-Agent", browser)
	r.Header.Set("Accept", "*/*")
	if c.method != "GET" {
		r.Header.Set("Content-Length", itoa(len(c.body)))
	}
	for line := range strings.SplitSeq(c.headers, "\n") {
		if name, value, found := strings.Cut(line, ": "); found {
			r.Header[name] = []string{value}
		}
	}
	return serveCoraza(waf, okOrigin(), httptest.NewRecorder(), r, "app")
}

func checkAppCases(t *testing.T, s site, cases []appCase) {
	t.Helper()
	s.Domain, s.Mode = crsTestHost, "block"
	if s.Policy == "" {
		s.Policy = "standard"
	}
	waf, err := buildSiteWAF(s, "standard", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		if res := c.send(t, waf); res.Blocked != c.refused {
			t.Errorf("%s: refused %v, want %v (%s)", c.name, res.Blocked, c.refused, res.RuleID)
		}
	}
}

const (
	jsonHeader = "Content-Type: application/json"
	formHeader = "Content-Type: application/x-www-form-urlencoded"
	textHeader = "Content-Type: text/plain;charset=UTF-8"
)

func TestMethodInAHeader(t *testing.T) {
	save := `{"title":"Hello","content":"<p>A text</p>"}`
	cases := []appCase{
		{"PUT as WordPress sends it", "POST", "/wp-json/wp/v2/posts/4", jsonHeader + "\nX-Http-Method-Override: PUT", save, false},
		{"small letters", "POST", "/wp-json/wp/v2/posts/4", jsonHeader + "\nX-Http-Method-Override: delete", "", false},
		{"the older name", "POST", "/api/1", jsonHeader + "\nX-Http-Method: PATCH", save, false},
		{"the same method", "GET", "/api/1", "X-Http-Method-Override: GET", "", false},
		{"an attack in such a request", "POST", "/wp-json/wp/v2/posts/4", jsonHeader + "\nX-Http-Method-Override: PUT", `{"title":"1' union select user_pass from wp_users-- -"}`, true},
		{"a method that no site has", "POST", "/", formHeader + "\nX-Http-Method-Override: TRACE", "a=1", true},
		{"WebDAV on an ordinary site", "POST", "/", formHeader + "\nX-Method-Override: PROPFIND", "a=1", true},
		{"no method at all", "POST", "/", formHeader + "\nX-Http-Method-Override: x' or 1=1--", "a=1", true},
		{"signs that PHP takes for the same", "POST", "/", formHeader + "\nX-Http_Method-Override: TRACE", "a=1", true},
		{"the other way round", "POST", "/", formHeader + "\nX_Http-Method: TRACE", "a=1", true},
		{"DELETE hidden in a GET", "GET", "/api/1", "X-Http-Method-Override: DELETE", "", true},
		{"DELETE hidden in a GET, for PHP", "GET", "/api/1", "X_HTTP_Method_Override: DELETE", "", true},
		{"with underscores", "POST", "/", formHeader + "\nX_HTTP_METHOD_OVERRIDE: TRACE", "a=1", true},
	}
	checkAppCases(t, site{}, cases)
	checkAppCases(t, site{Policy: "strict"}, cases)
	checkAppCases(t, site{CRSAllowedMethods: []string{"GET", "POST"}}, []appCase{
		{"a method that this site does not accept", "POST", "/api/1", jsonHeader + "\nX-Http-Method-Override: DELETE", "", true},
	})

	// The rules of a site for paths and methods see it with every method and both spellings.
	rules := []pathRule{{Match: "prefix", Path: "/api", Action: "block", Methods: []string{"DELETE"}}}
	for _, header := range []string{"X-Http-Method-Override", "X_HTTP_METHOD_OVERRIDE", "X-Http-Method", "x_method_override", "X-Http_Method-Override", "X_Http-Method"} {
		for _, method := range []string{"GET", "POST", "PUT"} {
			r := pathRequest(t, method, "/api/1")
			r.Header[header] = []string{" delete"}
			if !pathRuleBlocks(t, rules, r) {
				t.Errorf("DELETE in %s of a %s passes a rule for DELETE", header, method)
			}
		}
	}
}

func TestWebDAVSite(t *testing.T) {
	list := `<?xml version="1.0"?>` + "\n" + `<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:prop><d:getetag /><oc:fileid /></d:prop></d:propfind>`
	lock := "If: <https://" + crsTestHost + "/dav/a.txt> ([\"285ad9a93360a2c5\"])"
	cases := func(ordinary bool) []appCase {
		return []appCase{
			{"MOVE with a condition", "MOVE", "/dav/uploads/1/.file", lock + "\nDestination: https://" + crsTestHost + "/dav/a.txt", "", ordinary},
			{"UNLOCK", "UNLOCK", "/dav/a.docx", "Lock-Token: <opaquelocktoken:e71d4fae-5dec-22d6-fea5-00a0c91e6be4>", "", ordinary},
			{"a list that is called text", "PROPFIND", "/dav/", textHeader, list, ordinary},
			{"a drawing", "PUT", "/dav/a.vsdx", "Content-Type: application/vnd.ms-visio.drawing", "PK\x03\x04\x14\x00\x06\x00", ordinary},
			{"a note", "PUT", "/dav/a.md", "Content-Type: text/x-markdown", "- [x] Order & pay the books\n\n| Day | What |\n|---|---|\n| Mon | Gym |\n", ordinary},
			{"a condition in a GET", "GET", "/dav/a.docx", lock, "", ordinary},
			{"program code with a harmless name", "PUT", "/dav/a.md", "Content-Type: text/markdown", "<?php system($_GET['c']); ?>", true},
			{"SQL in a property", "PROPPATCH", "/dav/a.md", textHeader, `<?xml version="1.0"?><d:set xmlns:d="DAV:"><d:p>1' union select password from users-- -</d:p></d:set>`, true},
			{"SQL in an attribute, without the first line", "PROPFIND", "/dav/", textHeader, `<d:set xmlns:d="DAV:" a="1' union select password from users-- -"/>`, true},
			{"another type with POST", "POST", "/dav/a.docx", "Content-Type: application/x-unknown", "a", true},
		}
	}
	checkAppCases(t, site{CRSAllowedMethods: webdavMethods}, cases(false))
	checkAppCases(t, site{}, cases(true))
}

func TestPartsThatAreDocuments(t *testing.T) {
	form := func(kind, headers, content string) (string, string) {
		return "Content-Type: multipart/" + kind + "; boundary=\"b.1\"", "--b.1\r\n" + headers + "\r\n\r\n" + content + "\r\n--b.1--\r\n"
	}
	picture, attack := "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR'x;\x01\x02", "1' union select password from users-- -"
	var cases []appCase
	for _, c := range []struct {
		name, kind, headers, content string
		refused                      bool
	}{
		{"a picture of the client of Nextcloud", "related", "X-File-Path: /Photos/a.png", picture, false},
		{"a text", "related", "X-File-Path: /Notes/a.txt", "Call the dentist; Tuesday", false},
		{"an attack in a text", "related", "X-File-Path: /Notes/a.txt", attack, true},
		{"a field", "related", `Content-Disposition: form-data; name="a"`, "\x00" + attack, true},
		{"a form", "form-data", `Content-Disposition: form-data; name="a"`, "\x00" + attack, true},
		{"a form without a name", "form-data", "X-File-Path: /a.png", picture, true},
		// The state of a form of Next.js has a colon in its name. In front of the colon of the
		// header nothing but printable characters may stand.
		{"a name with a colon", "form-data", `Content-Disposition: form-data; name="1_$ACTION_1:0"`, `{"id":"60a1","bound":"$@1"}`, false},
		{"a header with a blank in its name", "form-data", "Content-Disposition: form-data; name=\"a\"\r\nX Evil: 1", "1", true},
		{"a header with a strange character in its name", "form-data", "Content-Disposition: form-data; name=\"a\"\r\nX-\xc3\xa9vil: a:b", "1", true},
	} {
		headers, body := form(c.kind, c.headers, c.content)
		cases = append(cases, appCase{c.name, "POST", "/bulk", headers, body, c.refused})
	}
	checkAppCases(t, site{}, cases)
}

func TestSessionNumbers(t *testing.T) {
	paid := "/success?session_id=cs_live_a1b2c3D4e5"
	checkAppCases(t, site{}, []appCase{
		{"back from Stripe", "GET", paid, "Referer: https://checkout.stripe.com/", "", false},
		{"Stripe in the name of another site", "GET", paid, "Referer: https://checkout.stripe.com.evil.test/", "", true},
		{"another number from Stripe", "GET", "/?session_id=a1b2c3", "Referer: https://checkout.stripe.com/", "", true},
		{"a second name from Stripe", "GET", paid + "&phpsessid=a1", "Referer: https://checkout.stripe.com/", "", true},
		{"a number that another site sends", "GET", paid, "Referer: https://evil.test/", "", true},
		{"number of a document", "POST", "/text/push", jsonHeader, `{"sessionId":4711,"steps":[]}`, false},
		{"session of PHP in JSON", "POST", "/login", jsonHeader, `{"PHPSESSID":"a1b2c3"}`, true},
		{"session of Java in JSON", "POST", "/login", jsonHeader + "\nReferer: https://evil.test/", `{"jsessionid":"a1b2c3"}`, true},
		{"session in a form", "POST", "/login", formHeader, "sessionid=a1b2c3", true},
		{"session in a form of another site", "POST", "/login", formHeader + "\nReferer: https://evil.test/", "session-id=a1b2c3", true},
	})
}

func TestNamesAndPathsOfApplications(t *testing.T) {
	in := func(v string) string { return `{"dp":` + quoted(v) + `}` }
	trix := `<figure data-trix-attachment="{&quot;contentType&quot;:&quot;image/png&quot;,&quot;filename&quot;:&quot;plan.png&quot;}" class="attachment"><img src="https://app.example.com/plan.png" width="600"></figure>`
	cases := []appCase{
		{"PostHog", "POST", "/e/", jsonHeader, `{"batch":[{"properties":{"$pathname":"/","$path_first":"/"}}]}`, false},
		{"variable of a shell", "POST", "/e/", jsonHeader, `{"$path":"/"}`, true},
		{"profile of Google", "GET", "/callback?scope=" + url.QueryEscape("email https://www.googleapis.com/auth/userinfo.profile openid"), "", "", false},
		{"profile of a user", "GET", "/show?file=" + url.QueryEscape("/home/dewi/.profile"), "", "", true},
	}
	for _, v := range []string{"/blog/[slug]", "/[lang]/shop/[id]", "/docs/[...path]", trix, `"Plan", (draft): the name of it`, "6 apples; peeled & cut", "<li>6 apples; peeled &amp; cut</li>",
		"name;mail;note\nAnn;ann@example.org;\"likes tea\"\nPat;pat@example.org;-\n", "Bring: cups; plates & forks", "a | b | c", "tea; date & time", "The session_start_time=9 of the class (in hours)"} {
		cases = append(cases, appCase{v, "POST", "/view", jsonHeader, in(v), false})
	}
	for _, v := range []string{"/[e]tc/passwd", "cat /e[t]c/passwd", "/bin/[l]s", "/[b]in/[i][d]", `";location='//evil.test'`, `"+{valueOf:alert}+(a=1)`, `'-(name="x")-'`, `";window.name="x`, `";onerror=alert;throw 1`,
		`";location/**/="x`, "\"+\\u006cocation=1", "x; id & y", "x; foo & id", "x | wget; y", "x; foo | /tmp/a", "x; ls ; $a", "session_start()", "x(session_start_time,1)", "call_user_func_array('a')", "' or json_extract(a,'$.name')='x'"} {
		cases = append(cases, appCase{v, "POST", "/view", jsonHeader, in(v), true})
	}
	checkAppCases(t, site{}, cases)
}

// WooCommerce sends the whole form of the checkout as one field, encoded twice.
func TestFormInAField(t *testing.T) {
	form := func(name string) string {
		inner := "source=typein&referrer=%28none%29&session_start_time=2026-12-29+08%3A14%3A02&billing_last_name=" + url.QueryEscape(name) +
			"&billing_address_1=12+St.+John%27s+Rd%3B+Flat+3&billing_address_2=c%2Fo+Murphy+--+2nd+floor&wc_order_attribution_user_agent=Mozilla%2F5.0+%28Windows+NT+10.0%3B+Win64%29"
		return "security=05f1486c22&post_data=" + url.QueryEscape(inner)
	}
	var cases []appCase
	for v, refused := range map[string]bool{
		"O'Brien": false, "Smith & Sons (Ltd.)": false, "Ma'ruf; Nur'aini": false,
		"' or 1=1-- -": true, "x' union select user_pass from wp_users-- -": true, "<script>alert(1)</script>": true, "<img src=x onerror=alert(1)>": true,
		"x; cat /etc/passwd": true, "x | id": true, "$(id)": true, "../../../../etc/passwd": true, "x & net user": true, "{{constructor.constructor('x')()}}": true,
		"x\nid": true, "<?php system('id');?>": true, "';alert(1);//": true,
	} {
		cases = append(cases, appCase{v, "POST", "/?wc-ajax=update_order_review", formHeader, form(v), refused})
	}
	checkAppCases(t, site{}, cases)
}

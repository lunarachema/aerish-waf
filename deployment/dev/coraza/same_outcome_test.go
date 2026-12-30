package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/collection"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// ruleOutcome runs the rules once and says how often each attack rule matched, and what the
// security log would say.
func ruleOutcome(in *inspection) string {
	tx := in.newTransaction()
	defer endTransaction(tx)
	if in.readHeaders(tx) == nil {
		in.readBody(tx)
	}
	var out strings.Builder
	for _, m := range attackMatches(tx.MatchedRules()) {
		fmt.Fprintf(&out, "%d*%d ", m.Rule().ID(), len(m.MatchedDatas()))
	}
	fmt.Fprintf(&out, "%+v", detectedResult(tx))
	return out.String()
}

// Values with the same name must not be taken for one another, and the same request must
// always give the same line in the security log.
func TestSameRequestSameOutcome(t *testing.T) {
	waf, err := buildSiteWAF(site{Domain: "a.test", Mode: "monitor"}, "basic", "DetectionOnly")
	if err != nil {
		t.Fatal(err)
	}
	const sql, script = "1' UNION SELECT password FROM users-- -", "<script>alert(1)</script>"
	get := func(target string, header http.Header) *http.Request {
		r := httptest.NewRequest("GET", target, nil)
		for name, values := range header {
			r.Header[name] = values
		}
		return r
	}
	post := func(contentType, body string) *http.Request {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		return r
	}
	textPart := func(name, value string) string {
		return "--batas\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n"
	}
	const form, multi = "application/x-www-form-urlencoded", "multipart/form-data; boundary=batas"
	var fields strings.Builder // more than are checked one by one
	for i := range 3000 {
		fmt.Fprintf(&fields, "\"siswa%d\":\"Budi Santoso %d\",", i, i)
	}
	twice := "kota=Bandung&id=1&id=" + url.QueryEscape(sql) + "&nama=Budi&umur=20"
	for _, c := range []struct {
		title, rule string // rule = one that must match exactly once per place
		request     func() *http.Request
	}{
		{"headers of a part", "922120", func() *http.Request {
			return post(multi, string(uploadForm(upload{"foto.jpg", "image/jpeg", "Content-Transfer-Encoding: base64\r\n", []byte("aGFsbw==")})))
		}},
		{"part without a name", "922120", func() *http.Request {
			return post(multi, textPart("kota", "Bandung")+"--batas\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\naGFsbw==\r\n--batas--\r\n")
		}},
		{"query", "942100", func() *http.Request { return get("/?"+twice, nil) }},
		{"query without names", "942100", func() *http.Request { return get("/?kota=Bandung&=1&="+url.QueryEscape(sql)+"&nama=Budi", nil) }},
		{"form", "942100", func() *http.Request { return post(form, twice) }},
		{"form, upper and lower case", "942100", func() *http.Request { return post(form, strings.Replace(twice, "&id=1", "&ID=1", 1)) }},
		{"cookies", "941100", func() *http.Request {
			return get("/", http.Header{"Cookie": {"kota=Bandung; id=1; id=" + script + "; nama=Budi; umur=20"}})
		}},
		// Coraza checks a repeated header once more with all its values joined.
		{"headers", "941110*2", func() *http.Request {
			return get("/", http.Header{"Accept": {"text/html"}, "Referer": {"https://a.test/", "https://a.test/" + script}})
		}},
		{"long value", "941100", func() *http.Request {
			return post(multi, textPart("kota", "Bandung")+textPart("isi", strings.Repeat("kalimat biasa saja ", 4000)+script)+textPart("nama", "Budi")+"--batas--\r\n")
		}},
		{"many fields", "932160", func() *http.Request {
			return post("application/json", "{"+fields.String()+"\"catatan\":\"; cat /etc/passwd\"}")
		}},
		{"several places", "", func() *http.Request {
			return get("/?a="+url.QueryEscape(sql)+"&b="+url.QueryEscape(sql)+"&c="+url.QueryEscape(sql), nil)
		}},
	} {
		first := ""
		for i := range 60 {
			r := c.request()
			r.Header.Set("User-Agent", "Mozilla/5.0")
			got := ruleOutcome(&inspection{waf: waf, r: r})
			if i == 0 {
				first = got
			}
			if got != first {
				t.Errorf("%s: the same request gave\n%s\nand\n%s", c.title, first, got)
				break
			}
		}
		want := c.rule
		if !strings.Contains(want, "*") {
			want += "*1"
		}
		if c.rule != "" && !strings.Contains(" "+first, " "+want+" ") {
			t.Errorf("%s: rule %s did not match as often as it should: %s", c.title, want, first)
		}
	}
}

// A form must be read like a query.
func TestFormIsReadLikeCorazaReadsIt(t *testing.T) {
	waf, err := buildSiteWAF(site{Domain: "a.test", Mode: "monitor"}, "basic", "DetectionOnly")
	if err != nil {
		t.Fatal(err)
	}
	list := func(c collection.Map, names ...string) string {
		var out []string
		for _, name := range names {
			for _, v := range c.FindString(name) {
				out = append(out, fmt.Sprintf("%q=%q", v.Key(), v.Value()))
			}
		}
		return fmt.Sprintf("%d %s", len(c.FindAll()), strings.Join(out, " "))
	}
	for _, text := range []string{
		"nama=Budi+Santoso&kota=Bandung", "nama=Budi&nama=Siti&NAMA=Aulia", "a=1&&b=2&", "nama", "nama=", "nama=a=b", "&", "nama=%4",
		"nama=%zz%41%2b+%2B&k%6Fta=%26%3D", "nama=%u0041", "nama=%", "%6eama=1&nama=2", "nama=\xff%ff%00", "kota=%C3%A9&nama=1;kota=2", "na+ma=1&nama=%+1",
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(text))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		in := &inspection{waf: waf, r: r}
		tx := in.newTransaction()
		tx.ProcessURI("/?"+text, "POST", "HTTP/1.1")
		for name, values := range r.Header {
			tx.AddRequestHeader(name, values[0])
		}
		tx.ProcessRequestHeaders()
		in.checkFields(tx, &fieldBatch{form: []byte(text), known: newFieldBatch().known})
		vars := tx.(plugintypes.TransactionState).Variables()
		names := []string{"nama", "kota", "na ma", "na_ma", "a", "b", "%"}
		if query, form := list(vars.ArgsGet(), names...), list(vars.ArgsPost(), names...); query != form {
			t.Errorf("%q: the query has %s, the form %s", text, query, form)
		}
		if body, size := vars.RequestBody().Get(), vars.RequestBodyLength().Get(); body != text || size != fmt.Sprint(len(text)) {
			t.Errorf("%q: REQUEST_BODY %q, length %s", text, body, size)
		}
		endTransaction(tx)
	}
}

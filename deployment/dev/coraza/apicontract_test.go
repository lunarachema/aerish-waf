package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// schoolAPI is what the Console makes of testdata/openapi_sekolah.yaml. Its test compares the
// two, so this one also tests that both sides mean the same.
func schoolAPI(t *testing.T, check string, onlyListed bool) string {
	t.Helper()
	text, err := os.ReadFile("testdata/openapi_sekolah.json")
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`{"check":%q,"only_listed":%v,`, check, onlyListed) + strings.TrimPrefix(strings.TrimSpace(string(text)), "{")
}

func schoolRules(t *testing.T, text string) *apiRules {
	t.Helper()
	var cfg apiSecurityCfg
	if err := json.Unmarshal([]byte(`{"openapi":`+text+`}`), &cfg); err != nil {
		t.Fatal(err)
	}
	return compileAPISecurity(cfg, func(field, message string) { t.Errorf("%s: %s", field, message) })
}

func TestAPIDescription(t *testing.T) {
	loose, strict := schoolRules(t, schoolAPI(t, "block", false)), schoolRules(t, schoolAPI(t, "block", true))
	jsonType := []string{"Content-Type", "application/json; charset=utf-8"}
	post := func(body string) *http.Request { return request("POST", "/v1/siswa", body, jsonType...) }
	pay := func(body string) *http.Request { return request("POST", "/v1/bayar", body, jsonType...) }
	get := func(query string) *http.Request { return request("GET", "/v1/siswa?kelas=VII+A"+query, "") }
	const start = `{"nama":"Aulia Putri Lestari","nis":"10234"`
	chunked := func(r *http.Request) *http.Request { r.ContentLength = -1; return r }
	for _, c := range []struct {
		r            *http.Request
		want, strict string // "" = fits; strict "=" is the same as want
	}{
		// ---- Parameters
		{get(""), "", "="},
		{get("&halaman=2&aktif=true"), "", "="},
		{request("GET", "/v1/siswa", ""), "query kelas is missing", "="},
		{get("&halaman=dua"), "query halaman has the wrong type, expected integer", "="},
		{get("&halaman=0"), "query halaman is smaller than 1", "="},
		{get("&halaman="), "query halaman has the wrong type, expected integer", "="},
		{get("&halaman=2&halaman=x"), "query halaman has the wrong type, expected integer", "="},
		{get("&aktif=ya"), "query aktif has the wrong type, expected boolean", "="},
		{request("GET", "/v1/siswa?kelas=7", ""), "", "="},
		{request("GET", "/v1/siswa?kelas=VII%20A%20unggulan", ""), "query kelas is longer than 10 characters", "="},
		{get("&mapel=IPA&mapel=7"), "", "="},
		{get("&mapel=IPA&mapel=IPS&mapel=PKN"), "query mapel has more than 2 entries", "="},
		{get("&id=1,2,3"), "", "="},
		{get("&id=1,dua"), "query id [1] has the wrong type, expected integer", "="},
		{get("&saring[status]=aktif&saring%5Bangkatan%5D=2026"), "", "="},
		{get("&saring[status]=hapus"), "query saring status is not one of the listed values", "="},
		{get(`&urut={"kolom":"nama"}`), "", "="},
		{get(`&urut={"arah":1}`), "query urut kolom is missing", "="},
		{get(`&urut=nama`), "query urut is not valid JSON", "="},
		{get("&dari=2026-07-01&sampai=2026-12-31"), "", "="},
		{get("&dari=1-7-2026"), "query dari is not a valid date", "="},
		{get("&utm_source=brosur"), "", "query utm_source is not in the description"},
		{get("&is+missing%0A=1"), "", "query is_missing_ is not in the description"},
		{request("GET", "/v1/siswa?kelas=IX", "", "X-Tahun-Ajaran", "2026"), "", "="},
		{request("GET", "/v1/siswa?kelas=IX", "", "X-Tahun-Ajaran", "1999"), "header X-Tahun-Ajaran does not fit the pattern", "="},
		{request("HEAD", "/v1/siswa?kelas=IX&halaman=x", ""), "query halaman has the wrong type, expected integer", "="},
		{request("GET", "/v1/siswa/12", ""), "", "="},
		{request("GET", "/v1/siswa/dua", ""), "path id has the wrong type, expected integer", "="},
		{request("GET", "/v1/siswa/0", ""), "path id is smaller than 1", "="},
		{request("GET", "/v1/siswa/baru", ""), "", "="},
		{request("GET", "/v1/siswa/12", "", "X-Original-URL", "/v1/siswa/x"), "path id has the wrong type, expected integer", "="},
		{request("GET", "/tentang?x=1", ""), "", "="}, // for "enabled"
		{request("OPTIONS", "/v1/siswa", "", "Origin", "https://b.test", "Access-Control-Request-Method", "GET"), "", "="},

		// ---- Bodies
		{post(start + `}`), "", "="},
		{chunked(post(start + `}`)), "", "="},
		{post("\xef\xbb\xbf" + start + `}`), "", "="},
		{post(start + `,"nilai":87,"tinggi":150.5,"lahir":"2013-05-17","wali":{"nama":"Budi Santoso","email":"budi@example.com"},"mapel":["IPA","IPS"],"bebas":{"apa":1}}`), "", "="},
		{post(start + `,"wali":null,"nilai":1e2}`), "", "="},
		{post(`{"nama":"Aulia Putri Lestari"}`), "body nis is missing", "="},
		{post(`{"nis":"10234","nama":"A"}`), "body nama is shorter than 2 characters", "="},
		{post(`{"nama":"Budi Santoso","nis":10234}`), "body nis has the wrong type, expected string", "="},
		{post(start + `,"nilai":101}`), "body nilai is larger than 100", "="},
		{post(start + `,"nilai":87.5}`), "body nilai has the wrong type, expected integer", "="},
		{post(start + `,"nilai":80,"nilai":800}`), "body nilai is larger than 100", "="},
		{post(start + `,"tinggi":0}`), "body tinggi is not larger than 0", "="},
		{post(start + `,"tinggi":150.3}`), "body tinggi is not a multiple of 0.5", "="},
		{post(start + `,"lahir":"17-05-2013"}`), "body lahir is not a valid date", "="},
		{post(start + `,"wali":{"email":"budi"}}`), "body wali.email is not a valid email", "="},
		{post(start + `,"mapel":[]}`), "body mapel has fewer than 1 entries", "="},
		{post(start + `,"mapel":["IPA","\u0049PA"]}`), "body mapel[1] is in the list twice", "="},
		{post(start + `,"mapel":["Sihir"]}`), "body mapel[0] is not one of the listed values", "="},
		{post(start + `,"saudara":[{"nama":"Rizky Ramadhan","nis":"10235"},{"nama":"Siti"}]}`), "body saudara[1].nis is missing", "="},
		{post(start + `,"peran":"admin"}`), "", "body peran is not in the description"},
		{post(start + `,"wali":{"peran":"admin"}}`), "", "body wali.peran is not in the description"},
		{post(`[` + start + `}]`), "body has the wrong type, expected object", "="},
		{post(start), "body is not valid JSON", "="},
		{post(start + `} {}`), "body is not valid JSON", "="},
		{post(strings.Repeat("[", 400) + strings.Repeat("]", 400)), "body has the wrong type, expected object", "="},
		{post(""), "body is missing", "="},
		{chunked(post("")), "body is missing", "="},
		{request("POST", "/v1/siswa", "nama=Budi", "Content-Type", "application/x-www-form-urlencoded"), "body has a type that is not in the description: application/x-www-form-urlencoded", "="},
		{request("POST", "/v1/siswa", start+`}`), "body has no type", "="},
		{request("POST", "/v1/siswa", start+`}`, "Content-Type", "application/json", "Content-Type", "multipart/form-data"), "body has contradicting types", "="},
		{request("POST", "/v1/siswa", start+`}`, "Content-Type", "application/json", "Content-Encoding", "gzip"), "body is compressed and cannot be checked", "="},
		{request("POST", "/v1/siswa", "--x\r\n", "Content-Type", "multipart/form-data; boundary=x"), "", "="},
		{pay(`{"jenis":"tunai","uang":150000}`), "", "="},
		{pay(`{"jenis":"transfer","bank":"BSI","catatan":"SPP"}`), "", "="},
		{pay(`{"jenis":"tunai","uang":"banyak"}`), "body fits none of the listed forms", "="},
		{pay(`{"jenis":"kartu"}`), "body fits none of the listed forms", "="},
		{pay(`{"jenis":"tunai","uang":1,"catatan":"SPP","diskon":100}`), "", "body diskon is not in the description"},
		{request("POST", "/v1/keluar", ""), "", "="},
		{request("POST", "/v1/keluar", "{}", jsonType...), "", "body is not in the description"},
	} {
		for _, rules := range []*apiRules{loose, strict} {
			want, how := c.want, "loose"
			if rules == strict {
				if how = "strict"; c.strict != "=" {
					want = c.strict
				}
			}
			r := c.r.Clone(c.r.Context())
			sent, _ := io.ReadAll(c.r.Body)
			c.r.Body, r.Body = io.NopCloser(strings.NewReader(string(sent))), io.NopCloser(strings.NewReader(string(sent)))
			no, _ := rules.compare(r, false)
			got := ""
			if no != nil {
				got = strings.TrimPrefix(no.reason, "against the API description: ")
			}
			if got != want {
				t.Errorf("%s %s %s (%s):\n got %q\nwant %q", c.r.Method, c.r.URL, sent, how, got, want)
			}
			if left, _ := io.ReadAll(r.Body); string(left) != string(sent) {
				t.Errorf("%s %s: the origin gets %q instead of %q", c.r.Method, c.r.URL, left, sent)
			}
		}
	}
}

// Nobody can use the check to keep the processor busy, and no large body goes unchecked.
func TestAPIDescriptionLimits(t *testing.T) {
	form := func(field string) string {
		return `{"type":"object","required":["isi","` + field + `"],"properties":{"isi":{"$ref":"Isi"}}}`
	}
	rules := schoolRules(t, `{"check":"block","schemas":{"Isi":{"anyOf":[`+form("a")+`,`+form("b")+`,`+form("isi")+`,{"type":"integer"}]}},
		"rules":[{"method":"POST","pathRegex":"^/isi$","body":{"types":{"application/json":{"$ref":"Isi"}}}}]}`)
	for _, c := range []struct{ name, body, want string }{
		{"a few levels", strings.Repeat(`{"isi":`, 5) + "1" + strings.Repeat("}", 5), ""},
		{"many levels", strings.Repeat(`{"isi":`, 60) + "1" + strings.Repeat("}", 60), "body takes too long to check"},
		{"too large", `{"isi":` + strings.Repeat(" ", jsonCheckMax) + `1}`, "body is larger than 4 MB and cannot be checked"},
		{"just not", `{"isi":` + strings.Repeat(" ", jsonCheckMax-9) + `1}`, ""},
	} {
		began := time.Now()
		no, _ := rules.compare(request("POST", "/isi", c.body, "Content-Type", "application/json"), false)
		if got := fmt.Sprint(no); c.want == "" && no != nil || c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%s: %s", c.name, got)
		}
		if took := time.Since(began); took > 5*time.Second { // 0.2 s on an idle machine
			t.Errorf("%s took %v", c.name, took)
		}
	}
}

// A document whose schemas refer to each other in many layers must not hold up the start.
func TestAPIDescriptionLayers(t *testing.T) {
	schemas := map[string]json.RawMessage{"S40": json.RawMessage(`{"properties":{"nama":{"type":"string"}}}`)}
	for i := range 40 {
		schemas[fmt.Sprint("S", i)] = json.RawMessage(strings.ReplaceAll(`{"allOf":[{"$ref":"N"},{"$ref":"N"},{"$ref":"N"}],"properties":{"isi":{"$ref":"N"}}}`, "N", fmt.Sprint("S", i+1)))
	}
	top := json.RawMessage(`{"$ref":"S0"}`)
	cfg := apiSecurityCfg{OpenAPI: apiOpenAPICfg{Check: "block", OnlyListed: true, Schemas: schemas, Rules: []apiOpenAPIRule{{Method: "POST", PathRegex: "^/a$",
		Params: []apiParamCfg{{In: "query", Name: "q", Schema: top}}, Body: &apiBodyCfg{Types: map[string]json.RawMessage{"application/json": top}}}}}}
	done := make(chan string, 1)
	go func() {
		rules := compileAPISecurity(cfg, func(field, message string) { t.Errorf("%s: %s", field, message) })
		no, _ := rules.compare(request("POST", "/a", `{"nama":1}`, "Content-Type", "application/json"), false)
		done <- fmt.Sprint(no)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("still reading the description after 20 seconds")
	}
}

func TestFixedStart(t *testing.T) {
	for expression, want := range map[string]string{
		`^\/v1\/siswa\/([^/]+)/?(\?.*)?$`: "/v1/siswa/", `^\/v1\/siswa/?(\?.*)?$`: "/v1/siswa", `^/a\-b\.json$`: "/a-b.json", `^/ab*`: "/a", `^/ab{2}`: "/a", `^/a?`: "/",
		`/a`: "", `^/a|/b`: "", `^/(a|b)`: "", `^(?i)/a`: "", `^/a\d`: "/a", `^/kelas é`: "/kelas ", `^`: "", `^*`: "", `^/\x41`: "/", `^/\pL`: "/",
	} {
		if got := fixedStart(expression); got != want {
			t.Errorf("%s: %q, want %q", expression, got, want)
		}
	}
}

// What the engine cannot use is reported and never makes a request fail.
func TestAPIDescriptionReports(t *testing.T) {
	var told []string
	compile := func(text string) *apiRules {
		told = nil
		var cfg apiSecurityCfg
		if err := json.Unmarshal([]byte(`{"openapi":`+text+`}`), &cfg); err != nil {
			t.Fatal(err)
		}
		return compileAPISecurity(cfg, func(_, message string) { told = append(told, message) })
	}
	page := func(schema string) string {
		return `{"check":"block","schemas":{"A":{"anyOf":[{"$ref":"B"},{"type":"integer"}]},"B":{"$ref":"A"}},"rules":[{"method":"POST","pathRegex":"^/a$","body":{"types":{"application/json":` + schema + `}}}]}`
	}
	for schema, want := range map[string]string{
		`{"pattern":"(?=x)"}`:       "This pattern cannot be used here",
		`{"format":"hostname"}`:     "The format hostname is not checked",
		`{"unevaluatedItems":true}`: "unevaluatedItems is not checked",
		`{"type":"text"}`:           "The type text is not known",
		`{"$ref":"Hilang"}`:         "The schema Hilang is missing",
		`{"$ref":"A"}`:              "refers to itself",
		`[1]`:                       "cannot be read",
	} {
		rules := compile(page(schema))
		if !strings.Contains(strings.Join(told, "\n"), want) {
			t.Errorf("%s: %q", schema, told)
		}
		if no, _ := rules.compare(request("POST", "/a", `"Halo"`, "Content-Type", "application/json"), false); no != nil {
			t.Errorf("%s: %s", schema, no.reason)
		}
	}
	if rules := compile(`{"check":"block","rules":[{"method":"GET","pathRegex":"^/a$"}]}`); rules != nil || len(told) != 1 || told[0] != oldDescription {
		t.Errorf("a description from before: %v %q", rules, told)
	}
	if rules := compile(`{"check":"off","schemas":{},"rules":[{"method":"GET","pathRegex":"^/a$"}]}`); rules != nil || told != nil {
		t.Errorf("switched off: %v %q", rules, told)
	}
}

// "monitor" records what does not fit, and the origin gets the request unchanged.
func TestAPIDescriptionModes(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	got := make(chan string, 1)
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- string(body)
	})
	of := func(domain, check string) site {
		s := site{Domain: domain, Mode: "block", Policy: "standard", Origins: []origin{o}}
		if err := json.Unmarshal([]byte(schoolAPI(t, check, false)), &s.ApiSecurity.OpenAPI); err != nil {
			t.Fatal(err)
		}
		return s
	}
	lab := startOriginLab(t, of("pantau.test", "monitor"), of("tolak.test", "block"))
	send := func(host, body string) string {
		return lab.raw(3*time.Second, "POST /v1/siswa HTTP/1.1\r\nHost: "+host+"\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: "+itoa(len(body))+"\r\n\r\n"+body)
	}
	good, bad := `{"nama":"Rizky Ramadhan","nis":"10234"}`, `{"nama":"Rizky Ramadhan"}`
	for _, c := range []struct {
		host, body, status string
		arrives            bool
	}{{"pantau.test", good, "200", true}, {"pantau.test", bad, "200", true}, {"tolak.test", good, "200", true}, {"tolak.test", bad, "403", false}} {
		if a := send(c.host, c.body); !strings.HasPrefix(a, "HTTP/1.1 "+c.status) {
			t.Errorf("%s %s: %.80q", c.host, c.body, a)
		}
		select {
		case body := <-got:
			if !c.arrives || body != c.body {
				t.Errorf("%s: the origin got %q", c.host, body)
			}
		default:
			if c.arrives {
				t.Errorf("%s %s did not arrive", c.host, c.body)
			}
		}
	}
	rows := waitAuditRows(t, logs+"/blocked-"+time.Now().UTC().Format(logDayLayout)+".jsonl", 1)
	if len(rows) == 0 || rows[len(rows)-1].Threat != "api_security" || !strings.Contains(rows[len(rows)-1].Detail, "body nis is missing") {
		t.Errorf("events: %+v", rows)
	}
}

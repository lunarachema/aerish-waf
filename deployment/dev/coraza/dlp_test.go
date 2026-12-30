package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

var allDetectors = dlpDetectors{CreditCard: true, NIK: true, Email: true, PhoneID: true}

func dlpFor(mode string, d dlpDetectors) *dlpRules {
	return compileDLP(dlpCfg{Enabled: true, Mode: mode, Detectors: d}, "On", ignoreReport)
}

func kinds(hits []dlpHit) string {
	var out []string
	for _, h := range hits {
		out = append(out, h.kind)
	}
	return strings.Join(out, " ")
}

// What looks like personal data in ordinary answers but is none.
var honestAnswers = []string{
	`{"order":"2026122312345678","invoice":"INV/20261223/0000000123"}`,
	`{"created":1766480000123,"micros":1766480000123456,"nanos":1766480000123456789}`,
	`{"id":"4111111111111112","ref":"5500000000000000"}`,
	`{"id":"1234567890123456","serial":"9999999999999999","zero":"0000000000000000"}`,
	`{"uuid":"41111111-1111-4111-8111-111111111111","b":"a1b2c3d4-0812-4567-8901-081234567890"}`,
	`{"price":15000000,"total":"Rp 1.500.000.000","account":"1370012345678"}`,
	`{"lat":-6.4111111111111111,"ratio":0.4111111111111111}`,
	`{"barcode":"8991002101234","ean":"4006381333931","imei":"356938035643809"}`,
	`{"hash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}`,
	`{"tel":"021-5551234","fax":"(0274) 512345","cs":"1500123","short":"081234"}`,
	`{"nisn":"0051234567","nip":"198501152010011003","npwp":"01.234.567.8-901.000"}`,
	`{"kode":"08012345678","x":"0800123456789"}`,
	`<img src="/img/logo@2x.png" srcset="logo@3x.webp 3x"><a href="https://t.me/@kelas">`,
	`import x from "https://cdn.test/npm/vue@3.4.21/dist/vue.global.js"; npm i @types/node@20.1.0`,
	`Sentry.init({dsn:"https://0123456789abcdef0123456789abcdef@o12345.ingest.sentry.io/4504"})`,
	`git clone git@github.com:contoh/app.git; from noreply@sekolah.sch.id`,
	`@media (max-width:600px){.a{width:10px}} @import url(x.css)`,
	`{"date":"2026-12-23 10:11:12","range":"2026-01-01 2026-12-31","ip":"192.168.100.200"}`,
	`{"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N"}`,
	`{"va":"8808081234567890","resi":"JP0812345678901","kendaraan":"B 1234 ABC"}`,
	`{"nik_palsu":"3173051234567890","prov":"9973051206900001"}`,
	`var a=[4111,1111,1111,1111],b=3.14159265358979323846;`,
}

func TestDLPLeavesOrdinaryAnswersAlone(t *testing.T) {
	c := dlpFor("block", allDetectors)
	for _, text := range honestAnswers {
		for _, h := range c.find([]byte(text)) {
			t.Errorf("%s %q in %s", h.kind, text[h.start:h.end], text)
		}
	}
}

func TestDLPFindsPersonalData(t *testing.T) {
	c := dlpFor("block", allDetectors)
	for text, want := range map[string]string{
		`{"nik":"3173051206900001"}`:                               "nik",
		`{"nik":3173054501900001}`:                                 "nik",
		`NIK: 3201 1205 0688 0003.`:                                "nik",
		`NIK 320112-050688-0003`:                                   "nik",
		`<td>3578106512950002</td>`:                                "nik",
		`{"html":"\u003ctd\u003e3578106512950002\u003c/td\u003e"}`: "nik",
		`{"t":"Nama:\nNIK\n3578106512950002"}`:                     "nik",
		`4111 1111 1111 1111`:                                      "credit_card",
		`card=4111-1111-1111-1111;`:                                "credit_card",
		`"5500005555555559"`:                                       "credit_card",
		`3782 822463 10005`:                                        "credit_card",
		`6011111111111117`:                                         "credit_card",
		`HP 081234567890`:                                          "phone_id",
		`+6281234567890`:                                           "phone_id",
		`https://wa.me/6285712345678?text=hai`:                     "phone_id",
		`0812-3456-7890`:                                           "phone_id",
		`+62 812 3456 7890, 0857.1234.5678`:                        "phone_id phone_id",
		`budi.santoso@sekolah.sch.id`:                              "email",
		`"a\nbudi@gmail.com"`:                                      "email",
		`Siti <siti_a+kelas@mail.co.id>; b@x.io.`:                  "email email",
		"Budi,3173051206900001,081234567890,budi@gmail.com\n":      "nik phone_id email",
		`3173051206900001 081234567890`:                            "nik phone_id",
	} {
		if got := kinds(c.find([]byte(text))); got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
}

func TestDLPMask(t *testing.T) {
	d := allDetectors
	d.Custom = []dlpCustomDetector{{Name: "NIS", Pattern: `"nis":"?\d{5}`}, {Name: "code", Pattern: `\bID-\d+`}}
	c := dlpFor("redact", d)
	for _, x := range []struct{ in, want string }{
		{`{"nik":"3173051206900001"}`, `{"nik":"317305********01"}`},
		{`{"nik":3173051206900001}`, `{"nik":3173050000000001}`},
		{`{"a":[3173051206900001, 6281234567890 ]}`, `{"a":[3173050000000001, 6280000007890 ]}`},
		{`{"c":4111111111111111}`, `{"c":1000000000001111}`},
		{`4111 1111 1111 1111`, `**** **** **** 1111`},
		{`+62 812-3456-7890`, `+62 812-3456-7890`}, // two kinds of separator: not recognised
		{`0812-3456-7890`, `081*-****-7890`},
		{`budi@gmail.com a@x.io`, `b***@gmail.com *@x.io`},
		{`"\nbudi@gmail.com"`, `"\nb***@gmail.com"`},
		{`"\u003ebudi@gmail.com"`, `"\u003eb***@gmail.com"`},
		{`ref ID-123 ok`, `ref **-*** ok`},
	} {
		text := []byte(x.in)
		for _, h := range c.find(text) {
			h.mask(text, false)
		}
		if string(text) != x.want || len(text) != len(x.in) {
			t.Errorf("%s: %s, want %s", x.in, text, x.want)
		}
		if strings.HasPrefix(x.in, "{") && !json.Valid(text) {
			t.Errorf("no JSON any more: %s", text)
		}
	}
}

func TestDLPSettings(t *testing.T) {
	var problems []string
	report := func(field, _ string) { problems = append(problems, field) }
	d := dlpDetectors{Custom: []dlpCustomDetector{{Name: "bad", Pattern: "("}, {Name: "all", Pattern: ".*"}, {Name: "long", Pattern: strings.Repeat("a", 2000)}, {Name: "ok", Pattern: "X", CI: true}}}
	c := compileDLP(dlpCfg{Enabled: true, Mode: "MASK", Detectors: d}, "On", report)
	if c == nil || c.mode != "redact" || c.limit != 1<<20 || len(c.custom) != 1 || len(problems) != 3 {
		t.Fatalf("%+v %v", c, problems)
	}
	block := dlpCfg{Enabled: true, Mode: "block", MaxKB: 1 << 30, Detectors: allDetectors}
	if c := compileDLP(block, "DetectionOnly", ignoreReport); c.mode != "monitor" || c.limit != dlpMostKB<<10 {
		t.Errorf("site that only watches: %+v", c)
	}
	if c := compileDLP(block, "Off", ignoreReport); c != nil {
		t.Error("site without protection")
	}
	if c := compileDLP(dlpCfg{Detectors: allDetectors}, "On", ignoreReport); c != nil {
		t.Error("switched off")
	}
	if c := compileDLP(dlpCfg{Enabled: true}, "On", ignoreReport); c != nil {
		t.Error("nothing to look for")
	}
}

const leak = `{"nik":"3173051206900001","card":"4111 1111 1111 1111","mail":["budi@gmail.com","siti@gmail.com"]}`

func packed(encoding, text string) []byte {
	var buf bytes.Buffer
	var z io.WriteCloser = gzip.NewWriter(&buf)
	if encoding == "deflate" {
		z = zlib.NewWriter(&buf)
	}
	_, _ = io.WriteString(z, text)
	_ = z.Close()
	return buf.Bytes()
}

func leakSites(o origin) []site {
	var sites []site
	for _, mode := range []string{"block", "monitor", "redact"} {
		sites = append(sites, site{Domain: mode + ".test", Mode: "block", Policy: "basic", Origins: []origin{o},
			Dlp: dlpCfg{Enabled: true, Mode: mode, MaxKB: 64, Detectors: allDetectors}})
	}
	return sites
}

// ask returns the answer unpacked, as a browser would show it.
func ask(lab *originLab, host, path string, headers ...string) (int, string, http.Header) {
	status, body, h := lab.do("GET", host, path, nil, append([]string{"User-Agent", "Mozilla/5.0", "Accept", "application/json", "Accept-Encoding", "gzip"}, headers...)...)
	if h.Get("Content-Encoding") == "gzip" {
		body = string(unpackAll("gzip", []byte(body), 1<<30))
	}
	return status, body, h
}

// godetect1, dash1, consui1, conssites3: all three modes, packed or not, with an event.
func TestDLPModes(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "application/json")
		h.Set("Set-Cookie", "session=1")
		h.Set("ETag", `"v1"`)
		switch r.URL.Path {
		case "/gzip", "/deflate":
			h.Set("Content-Encoding", r.URL.Path[1:])
			_, _ = w.Write(packed(r.URL.Path[1:], leak))
		case "/chunked":
			for _, b := range []byte(leak) {
				_, _ = w.Write([]byte{b})
				_ = http.NewResponseController(w).Flush()
			}
		case "/404":
			w.WriteHeader(404)
			_, _ = io.WriteString(w, leak)
		case "/clean":
			h.Set("Content-Length", "11")
			_, _ = io.WriteString(w, `{"ok":true}`)
		default:
			_, _ = io.WriteString(w, leak)
		}
	})
	lab := startOriginLab(t, leakSites(o)...)
	const masked = `{"nik":"317305********01","card":"**** **** **** 1111","mail":["b***@gmail.com","s***@gmail.com"]}`
	for _, path := range []string{"/plain", "/gzip", "/deflate", "/chunked", "/404"} {
		want := 200
		if path == "/404" {
			want = 404
		}
		status, body, h := ask(lab, "block.test", path)
		if status != 403 || strings.Contains(body, "31730512") || !strings.Contains(body, `"blocked"`) || h.Get("Set-Cookie") != "" || h.Get("Etag") != "" {
			t.Errorf("block %s: %d %v %s", path, status, h, body)
		}
		if path != "/deflate" { // the visitor did not ask for deflate, and monitor changes nothing
			if status, body, _ := ask(lab, "monitor.test", path); status != want || body != leak {
				t.Errorf("monitor %s: %d %s", path, status, body)
			}
		}
		if status, body, h := ask(lab, "redact.test", path); status != want || body != masked || h.Get("Set-Cookie") == "" {
			t.Errorf("redact %s: %d %s", path, status, body)
		}
	}
	for _, s := range []string{"block.test", "monitor.test", "redact.test"} {
		if status, body, h := ask(lab, s, "/clean"); status != 200 || body != `{"ok":true}` || h.Get("Content-Length") != "11" || h.Get("Etag") != `"v1"` {
			t.Errorf("%s, nothing to find: %d %q %v", s, status, body, h)
		}
	}
	day := time.Now().UTC().Format(logDayLayout) + ".jsonl"
	blocked, detected := waitAuditRows(t, logs+"/blocked-"+day, 5), waitAuditRows(t, logs+"/detected-"+day, 9)
	if len(blocked) != 5 || len(detected) != 9 {
		t.Fatalf("%d blocked and %d detected events, want 5 and 9", len(blocked), len(detected))
	}
	for _, row := range append(blocked, detected...) {
		if row.Threat != "data_leak" || row.MatchedVars != "dlp:nik x1; dlp:credit_card x1; dlp:email x2" {
			t.Errorf("event %+v", row)
		}
	}
	if blocked[0].StatusCode != 403 {
		t.Errorf("status in the event: %d", blocked[0].StatusCode)
	}
}

// Asking for pieces of a text does not get around the check; files still can be resumed.
func TestDLPRanges(t *testing.T) {
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		content := leak
		w.Header().Set("Content-Type", "text/plain")
		if r.URL.Path == "/video" {
			w.Header().Set("Content-Type", "video/mp4")
		}
		http.ServeContent(w, r, "", time.Time{}, strings.NewReader(content))
	})
	lab := startOriginLab(t, leakSites(o)...)
	if s, body, _ := ask(lab, "block.test", "/", "Range", "bytes=0-13"); s != 403 {
		t.Errorf("block: %d %s", s, body)
	}
	if s, body, h := ask(lab, "redact.test", "/", "Range", "bytes=0-13"); s != 200 || !strings.Contains(body, "317305********01") || h.Get("Content-Range") != "" {
		t.Errorf("redact: %d %s %v", s, body, h)
	}
	if s, body, _ := ask(lab, "block.test", "/video", "Range", "bytes=0-13"); s != 206 || body != leak[:14] {
		t.Errorf("a file: %d %s", s, body)
	}
}

// gopath18: event streams arrive event by event in every mode.
func TestDLPEventStream(t *testing.T) {
	// One for each site: the stream of the site before may not have ended yet.
	next := map[string]chan bool{"monitor.test": make(chan bool), "redact.test": make(chan bool), "block.test": make(chan bool)}
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for _, data := range []string{"satu", "081234567890", "tiga"} {
			fmt.Fprintf(w, "data: %s\n\n", data)
			_ = http.NewResponseController(w).Flush()
			select {
			case <-next[r.URL.Path[1:]]:
			case <-r.Context().Done():
				return
			case <-time.After(patience):
				return
			}
		}
	})
	lab := startOriginLab(t, leakSites(o)...)
	for host, want := range map[string][]string{
		"monitor.test": {"satu", "081234567890", "tiga"}, "redact.test": {"satu", "081*****7890", "tiga"}, "block.test": {"satu"},
	} {
		req, _ := http.NewRequest("GET", "http://"+lab.http+"/"+host, nil)
		req.Host = host
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("User-Agent", "Mozilla/5.0")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(res.Body)
		for _, data := range want {
			line, err := br.ReadString('\n')
			if err != nil || line != "data: "+data+"\n" {
				t.Errorf("%s: %q %v, want %s", host, line, err, data)
				break
			}
			_, _ = br.ReadString('\n')
			next[host] <- true
		}
		if rest, _ := io.ReadAll(br); len(rest) != 0 {
			t.Errorf("%s: more came: %q", host, rest)
		}
		_ = res.Body.Close()
	}
}

// Personal data in an answer with an error, and what a rule that only watches would have
// refused, say more than CRS 950100 does about the status of the answer.
func TestErrorPageLeavesTheNameToOthers(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	const start = "data: satu\n\n"
	read := make(chan bool, 4) // the visitor has the start, so the status can no longer change
	o := []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, start)
		_ = http.NewResponseController(w).Flush()
		select {
		case <-read:
		case <-time.After(3 * time.Second):
		}
		_, _ = io.WriteString(w, "data: "+leak+"\n\n")
	})}
	dlp := func(mode string) dlpCfg { return dlpCfg{Enabled: true, Mode: mode, MaxKB: 64, Detectors: allDetectors} }
	lab := startOriginLab(t,
		site{Domain: "monitor.test", Mode: "block", Policy: "standard", Origins: o, Dlp: dlp("monitor")},
		site{Domain: "block.test", Mode: "block", Policy: "standard", Origins: o, Dlp: dlp("block")},
		site{Domain: "rate.test", Mode: "block", Policy: "standard", Origins: o, RateRules: []rateRule{{ID: "r1", Enabled: true, Path: "/", Requests: 1, Period: 60, Action: "monitor"}}})
	for _, host := range []string{"monitor.test", "rate.test", "rate.test", "block.test"} {
		req, _ := http.NewRequest("GET", "http://"+lab.http+"/", nil)
		req.Host = host
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set("Accept", "*/*")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		first := make([]byte, len(start))
		_, err = io.ReadFull(res.Body, first)
		read <- true
		if rest, _ := io.ReadAll(res.Body); err != nil || res.StatusCode != http.StatusInternalServerError || strings.Contains(string(rest), "31730512") == (host == "block.test") {
			t.Errorf("%s: %d %v %q", host, res.StatusCode, err, rest)
		}
		_ = res.Body.Close()
	}
	day := time.Now().UTC().Format(logDayLayout) + ".jsonl"
	got := map[string]bool{}
	for _, row := range append(waitAuditRows(t, logs+"/detected-"+day, 3), waitAuditRows(t, logs+"/blocked-"+day, 1)...) {
		got[strings.Join([]string{row.Host, row.Action, row.Threat, row.RuleID, row.MatchedVars}, " ")] = true
	}
	const found = "950100 RESPONSE_STATUS; dlp:nik x1; dlp:credit_card x1; dlp:email x2"
	for _, want := range []string{
		"monitor.test detected data_leak  " + found, "block.test blocked data_leak  " + found,
		"rate.test detected disclosure 950100 950100 RESPONSE_STATUS", "rate.test detected rate_limit rate:r1 950100 RESPONSE_STATUS",
	} {
		if !got[want] {
			t.Errorf("no event %q in %v", want, got)
		}
	}
}

// Long answers: block looks at the beginning, redact at everything, with little memory.
func TestDLPLongAnswers(t *testing.T) {
	filler := strings.Repeat("baris biasa tanpa data; ", 8000) // 192 KB, the limit is 64 KB
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/csv")
		if r.URL.Path == "/early" {
			_, _ = io.WriteString(w, "3173051206900001,")
		}
		_, _ = io.WriteString(w, filler+"3578106512950002,"+filler)
	})
	lab := startOriginLab(t, leakSites(o)...)
	if s, _, _ := ask(lab, "block.test", "/early"); s != 403 {
		t.Errorf("found in the first part: %d", s)
	}
	if s, body, _ := ask(lab, "block.test", "/late"); s != 200 || body != filler+"3578106512950002,"+filler {
		t.Errorf("behind the limit: %d, %d bytes", s, len(body))
	}
	if s, body, _ := ask(lab, "redact.test", "/late"); s != 200 || body != filler+"357810********02,"+filler {
		t.Errorf("redact: %d, %d bytes", s, len(body))
	}
}

// An answer that comes slowly is not held back for ever.
func TestDLPSlowAnswer(t *testing.T) {
	old := answerHold
	answerHold = 200 * time.Millisecond
	defer func() { answerHold = old }()
	h := inspectAnswers(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		for _, piece := range []string{"halo ", "", "nomor 0812", "34567890 ya"} {
			if _, err := io.WriteString(w, piece); err != nil {
				panic(http.ErrAbortHandler)
			}
			_ = http.NewResponseController(w).Flush()
			time.Sleep(150 * time.Millisecond)
		}
	}), dlpFor("block", allDetectors))
	srv := httptest.NewServer(h)
	defer srv.Close()
	res, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if string(body) != "halo nomor " || err == nil {
		t.Errorf("%q %v", body, err)
	}
}

// Whatever the pieces an answer comes in, the result is the same.
func TestDLPPiecesDoNotMatter(t *testing.T) {
	d := allDetectors
	d.Custom = []dlpCustomDetector{{Name: "x", Pattern: `KODE-[a-z ]{40}Z`}}
	c := dlpFor("redact", d)
	text := strings.Repeat(leak+" 0812 3456 7890 kata KODE-"+strings.Repeat("ab ", 13)+"aZ +6281234567890 ", 30)
	run := func(size int) string {
		rec := httptest.NewRecorder()
		inspectAnswers(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			for i := 0; i < len(text); i += size {
				_, _ = io.WriteString(w, text[i:min(len(text), i+size)])
			}
		}), c).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
		return rec.Body.String()
	}
	want := run(len(text))
	if len(want) != len(text) || strings.Contains(want, "KODE") || strings.Contains(want, "3456") {
		t.Fatalf("masked: %.400s", want)
	}
	for _, size := range []int{4097, 5000, 8191} {
		if got := run(size); got != want {
			t.Errorf("in pieces of %d the result differs", size)
		}
	}
	c.custom = nil
	want = run(len(text))
	for _, size := range []int{1, 3, 7, 16, 100, 1000} {
		if got := run(size); got != want {
			t.Errorf("in pieces of %d the result differs", size)
		}
	}
}

// What is no answer with a text body stays exactly as it is.
func TestDLPLeavesOthersAlone(t *testing.T) {
	c := dlpFor("block", allDetectors)
	for name, h := range map[string]http.HandlerFunc{
		"picture": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "image/png")
			_, _ = io.WriteString(w, "3173051206900001")
		},
		"brotli": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Encoding", "br")
			_, _ = io.WriteString(w, "3173051206900001")
		},
		"not modified": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(304) },
		"no content":   func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) },
		"redirect": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "/x")
			w.WriteHeader(302)
		},
		"empty gzip": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(200)
		},
		"nothing": func(http.ResponseWriter, *http.Request) {},
	} {
		plain, looked := httptest.NewRecorder(), httptest.NewRecorder()
		h(plain, nil)
		inspectAnswers(h, c).ServeHTTP(looked, httptest.NewRequest("GET", "/", nil))
		if plain.Code != looked.Code || plain.Body.String() != looked.Body.String() {
			t.Errorf("%s: %d %q", name, looked.Code, looked.Body)
		}
	}
}

func BenchmarkDLP(b *testing.B) {
	row := `{"id":1766480000123,"nama":"Budi Santoso","alamat":"Jl. Merdeka No. 10, Bandung","nilai":87.5,"tanggal":"2026-12-23"},`
	for _, size := range []int{5 << 10, 1 << 20} {
		body := []byte("[" + strings.Repeat(row, size/len(row)) + "{}]")
		origin := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			for p := body; len(p) > 0; {
				n := min(len(p), 32<<10)
				_, _ = w.Write(p[:n])
				p = p[n:]
			}
		})
		for _, mode := range []string{"off", "monitor", "block", "redact"} {
			var h http.Handler = origin
			if mode != "off" {
				h = inspectAnswers(origin, dlpFor(mode, allDetectors))
			}
			b.Run(fmt.Sprintf("%dKB/%s", size>>10, mode), func(b *testing.B) {
				b.SetBytes(int64(len(body)))
				b.ReportAllocs()
				for range b.N {
					h.ServeHTTP(&nullWriter{h: http.Header{}}, httptest.NewRequest("GET", "/", nil))
				}
			})
		}
	}
}

type nullWriter struct{ h http.Header }

func (d *nullWriter) Header() http.Header         { return d.h }
func (d *nullWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *nullWriter) WriteHeader(int)             {}

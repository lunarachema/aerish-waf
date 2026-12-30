package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// ruleSite reads rules as they stand in sites.json.
func ruleSite(t testing.TB, rules string) site {
	t.Helper()
	var s site
	if err := json.Unmarshal([]byte(`{"domain":"a.test","custom_rules":`+rules+`}`), &s); err != nil {
		t.Fatalf("%s: %v", rules, err)
	}
	return s
}

// someCountries knows Australia for 1.0.0.0/8 and Indonesia for 36.0.0.0/8.
func someCountries() *countryData {
	c := &countryData{}
	c.table.Store(&countryTable{ranges: []countryRange{{1 << 24, 2<<24 - 1, "AU"}, {36 << 24, 37<<24 - 1, "ID"}}})
	return c
}

// judge returns what the rules decide: "", "block", "challenge" or "log", and the text.
func judge(rules *customRules, r *http.Request, ip string, countries *countryData) (string, string) {
	q := &reqInfo{countries: countries}
	r = r.WithContext(contextWithReq(r.Context(), q))
	switch no := rules.check(r, net.ParseIP(ip)); {
	case no != nil:
		return "block", no.reason
	case q.challenge:
		return "challenge", ""
	case q.observed != nil:
		return "log", q.observed.reason
	}
	return "", ""
}

func TestCustomRuleConditions(t *testing.T) {
	get := func(target string, headers ...string) *http.Request { return request("GET", target, "", headers...) }
	host := func(name string) *http.Request { r := get("/"); r.Host = name; return r }
	for _, c := range []struct {
		name, when string
		ip         string
		r          *http.Request
		want       bool
	}{
		{"path prefix", `{"field":"path","op":"prefix","value":"/admin"}`, "", get("/admin/x"), true},
		{"path prefix, the folder", `{"field":"path","op":"prefix","value":"/admin"}`, "", get("/admin"), true},
		{"path prefix, upper case", `{"field":"path","op":"prefix","value":"/Admin"}`, "", get("/ADMIN/x"), true},
		{"path prefix, another word", `{"field":"path","op":"prefix","value":"/admin"}`, "", get("/administrator"), false},
		{"path prefix, a blank is part of the name", `{"field":"path","op":"prefix","value":"/%20"}`, "", get("/index.html"), false},
		{"path prefix, part of a word", `{"field":"path","op":"prefix","value":"/wp-"}`, "", get("/wp-login.php"), true},
		{"path prefix, dots", `{"field":"path","op":"prefix","value":"/admin"}`, "", get("/x/../admin"), true},
		{"path prefix, encoded twice", `{"field":"path","op":"prefix","value":"/admin"}`, "", get("/%2561dmin"), true},
		{"path prefix, semicolon", `{"field":"path","op":"prefix","value":"/admin"}`, "", get("/;x/admin"), true},
		{"path prefix, rewritten", `{"field":"path","op":"prefix","value":"/admin"}`, "", get("/", "X-Original-URL", "/admin"), true},
		{"path does not see the query", `{"field":"path","op":"contains","value":"admin"}`, "", get("/?admin"), false},
		{"path contains", `{"field":"path","op":"contains","value":".PHP"}`, "", get("/a/x.php"), true},
		{"path equals", `{"field":"path","op":"equals","value":"login"}`, "", get("/login?a=1"), true},
		{"path equals, encoded in the rule", `{"field":"path","op":"equals","value":"/a%20b"}`, "", get("/a%20b"), true},
		{"path in", `{"field":"path","op":"in","value":"/login, /masuk"}`, "", get("/Masuk"), true},
		{"path in, no", `{"field":"path","op":"in","value":"/login, /masuk"}`, "", get("/masuk/x"), false},
		{"path regex", `{"field":"path","op":"regex","value":"^/v[0-9]+/x$"}`, "", get("/v12/x?a"), true},
		{"path regex keeps the case", `{"field":"path","op":"regex","value":"^/Admin$"}`, "", get("/Admin"), true},
		{"path regex, other case", `{"field":"path","op":"regex","value":"^/Admin$"}`, "", get("/admin"), false},
		{"path regex_i", `{"field":"path","op":"regex_i","value":"^/Admin$"}`, "", get("/admin"), true},

		{"host", `{"field":"host","op":"equals","value":"Shop.A.test"}`, "", host("shop.a.test:8443"), true},
		{"host, dot at the end", `{"field":"host","op":"equals","value":"shop.a.test"}`, "", host("shop.a.test."), true},
		{"host in", `{"field":"host","op":"in","value":["a.test","b.test"]}`, "", host("b.test"), true},
		{"host prefix", `{"field":"host","op":"prefix","value":"staging."}`, "", host("STAGING.a.test"), true},
		{"other host", `{"field":"host","op":"equals","value":"a.test"}`, "", host("b.test"), false},

		{"country in", `{"field":"country","op":"in","value":"id, sg"}`, "36.1.2.3", get("/"), true},
		{"country equals", `{"field":"country","op":"equals","value":"au"}`, "1.2.3.4", get("/"), true},
		{"other country", `{"field":"country","op":"in","value":["ID","SG"]}`, "1.2.3.4", get("/"), false},
		{"unknown country", `{"field":"country","op":"equals","value":""}`, "203.0.113.5", get("/"), true},
		{"unknown country in a list", `{"field":"country","op":"in","value":["ID",""]}`, "203.0.113.5", get("/"), true},
		{"known country", `{"field":"country","op":"equals","value":""}`, "1.2.3.4", get("/"), false},
		{"private address", `{"field":"country","op":"equals","value":""}`, "10.0.0.1", get("/"), true},

		{"network", `{"field":"ip","op":"in","value":"203.0.113.0/24,2001:db8::/32"}`, "203.0.113.5", get("/"), true},
		{"network, IPv6", `{"field":"ip","op":"in","value":["203.0.113.0/24","2001:db8::/32"]}`, "2001:db8::5", get("/"), true},
		{"other network", `{"field":"ip","op":"in","value":["203.0.113.0/24"]}`, "198.51.100.1", get("/"), false},
		{"address written differently", `{"field":"ip","op":"equals","value":"2001:DB8:0::5"}`, "2001:db8::5", get("/"), true},
		{"start of an address", `{"field":"ip","op":"prefix","value":"203.0."}`, "203.0.113.5", get("/"), true},

		{"method", `{"field":"method","op":"in","value":"put,delete"}`, "", request("DELETE", "/", ""), true},
		{"method of the override", `{"field":"method","op":"equals","value":"delete"}`, "", request("POST", "/", "", "X-HTTP-Method-Override", "delete"), true},
		{"arg prefix", `{"field":"arg","name":"id","op":"prefix","value":"ab"}`, "", get("/?id=%61bc"), true},
		{"arg, second value", `{"field":"arg","name":"id","op":"in","value":"x,y"}`, "", get("/?id=1&id=y"), true},
		{"arg keeps the case", `{"field":"arg","name":"id","op":"contains","value":"AB"}`, "", get("/?id=xabx"), false},
		{"header contains", `{"field":"header","name":"user-agent","op":"contains","value":"curl"}`, "", get("/", "User-Agent", "my curl/8"), true},
		{"header is missing", `{"field":"header","name":"X-Token","op":"equals","value":""}`, "", get("/"), true},
		{"cookie prefix", `{"field":"cookie","name":"s","op":"prefix","value":"abc"}`, "", get("/", "Cookie", "s=abcdef"), true},
		{"uri contains", `{"field":"uri","op":"contains","value":"id=1"}`, "", get("/a?id=%31"), true},
		{"uri prefix", `{"field":"uri","op":"prefix","value":"/old?x"}`, "", get("/a/../old?x=1"), true},
		{"commas in a JSON list", `{"field":"header","name":"X-A","op":"in","value":["a,b"]}`, "", get("/", "X-A", "a,b"), true},
		{"a JSON list as text", `{"field":"header","name":"X-A","op":"in","value":"[\"a,b\",\"c\"]"}`, "", get("/", "X-A", "a,b"), true},
	} {
		ip := c.ip
		if ip == "" {
			ip = "203.0.113.5"
		}
		for form, rule := range map[string]string{"when": `{"when":[` + c.when + `]}`, "single": c.when} {
			if form == "single" && (strings.Contains(c.name, "of the override") || strings.Contains(c.name, "written differently")) {
				continue // the old form compares these as they are written
			}
			problems := ""
			rules := compileCustomRules(ruleSite(t, "["+rule+"]").CustomRules, func(field, message string) { problems += field + ": " + message })
			if got, _ := judge(rules, c.r, ip, someCountries()); (got == "block") != c.want || problems != "" {
				t.Errorf("%s (%s): %q, want %v, %s", c.name, form, got, c.want, problems)
			}
		}
	}
}

// All conditions must hold, and those about one thing for one and the same value.
func TestCustomRuleAllMustMatch(t *testing.T) {
	const admin, login = `{"field":"path","op":"prefix","value":"/admin"}`, `{"field":"path","op":"contains","value":"login"}`
	arg := func(op, value string) string {
		return `{"field":"arg","name":"r","op":"` + op + `","value":"` + value + `"}`
	}
	for _, c := range []struct {
		name string
		when []string
		r    *http.Request
		want bool
	}{
		{"both", []string{admin, `{"field":"method","op":"equals","value":"POST"}`}, request("POST", "/admin", ""), true},
		{"only one", []string{admin, `{"field":"method","op":"equals","value":"POST"}`}, request("GET", "/admin", ""), false},
		{"the same path", []string{admin, login}, request("GET", "/x/%2e%2e/admin/login", ""), true},
		{"two ways to read the path", []string{admin, login}, request("GET", "/login", "", "X-Original-Url", "/admin"), false},
		{"path and address, one reading", []string{admin, `{"field":"uri","op":"contains","value":"/admin?id=1"}`}, request("GET", "/x/../admin?id=%31", ""), true},
		{"path as it is read, address as it was sent", []string{admin, `{"field":"uri","op":"contains","value":"%2e%2e"}`}, request("GET", "/x/%2e%2e/admin", ""), true},
		{"path and address of different readings", []string{admin, `{"field":"uri","op":"prefix","value":"/b"}`}, request("GET", "/a", "", "X-Original-Url", "/admin", "X-Rewrite-Url", "/b"), false},
		{"one value", []string{arg("prefix", "ad"), arg("contains", "min")}, request("GET", "/?r=admin", ""), true},
		{"two values", []string{arg("prefix", "ad"), arg("contains", "min")}, request("GET", "/?r=ad&r=min", ""), false},
		{"one header under two spellings", []string{`{"field":"header","name":"x-a","op":"equals","value":"1"}`, `{"field":"header","name":"X-A","op":"contains","value":"2"}`}, request("GET", "/", "", "X-A", "1", "X-A", "2"), false},
		{"two lines of a header that the application gets as one", []string{`{"field":"header","name":"User-Agent","op":"contains","value":"bot"}`, `{"field":"header","name":"User-Agent","op":"contains","value":"curl"}`}, request("GET", "/", "", "User-Agent", "my bot", "User-Agent", "curl/8"), true},
		{"different names", []string{arg("equals", "1"), `{"field":"arg","name":"s","op":"equals","value":"2"}`}, request("GET", "/?r=1&s=2", ""), true},
		{"eight", slices.Repeat([]string{admin}, 8), request("GET", "/admin", ""), true},
	} {
		s := ruleSite(t, `[{"when":[`+strings.Join(c.when, ",")+`]}]`)
		if got, _ := judge(compilePolicy(s).custom, c.r, "203.0.113.5", nil); (got == "block") != c.want {
			t.Errorf("%s: %q, want %v", c.name, got, c.want)
		}
	}
}

// A rule never matches more because a part of it does not work: it does nothing, and the
// warning names the part.
func TestBrokenCustomRulesDoNothing(t *testing.T) {
	const works = `{"field":"uri","op":"regex","value":"."}`
	for _, c := range []struct{ rule, field string }{
		{`{"when":[` + works + `,{"field":"uri","op":"like","value":"x"}]}`, "when[1].op"},
		{`{"when":[` + works + `,{"field":"body","op":"equals","value":"x"}]}`, "when[1].field"},
		{`{"when":[` + works + `,{"feild":"ip","op":"equals","value":"x"}]}`, "when[1].feild"},
		{`{"when":[` + works + `,{"field":"path","op":"prefix","value":"/x","not":true}]}`, "when[1].not"},
		{`{"when":[` + works + `,{"field":"arg","op":"equals","value":"x"}]}`, "when[1].name"},
		{`{"when":[` + works + `,{"field":"header","name":"X-Token","op":"equals"}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"header","name":"X-Token","op":"equals","value":null}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"header","name":"X-Token","op":"equals","value":5}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"header","name":"X-Token","op":"equals","value":["a"]}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"uri","op":"contains","value":""}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"uri","op":"regex","value":""}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"uri","op":"regex","value":"(?=x)"}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"ip","op":"in","value":"203.0.113.0/24,nonsense"}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"ip","op":"in","value":[]}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"ip","op":"in","value":" , "}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"ip","op":"equals","value":"203.0.113.0/24"}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"country","op":"in","value":"ID,Singapore"}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"host","op":"equals","value":"https://a.test/"}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"host","op":"in","value":["*.a.test"]}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"path","op":"prefix","value":"/x?y"}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"arg","name":"a","op":"in","value":"[1,2"}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"host","op":"prefix","value":" "}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"host","op":"contains","value":"\t"}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"country","op":"prefix","value":" "}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"country","op":"contains","value":" "}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"method","op":"contains","value":" "}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"ip","op":"prefix","value":" "}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"path","op":"prefix","value":" "}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"path","op":"equals","value":""}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":"path","op":"in","value":["/x",""]}]}`, "when[1].value"},
		{`{"when":[` + works + `,{"field":5,"op":"equals","value":"x"}]}`, "when[1].field"},
		{`{"when":[` + works + `,"path /x"]}`, "when[1]"},
		{`{"when":` + works + `}`, "when"},
		{`{"when":[` + works + `],"action":true}`, "action"},
		{`{"when":[` + works + `],"enabled":"yes"}`, "enabled"},
		{`"path /x"`, ""},
		{`{"field":"method","op":"equals","value":"delete"}`, "value"}, // it never fitted anything
		{`{"field":"ip","op":"equals","value":"203.0.113.0/24"}`, "value"},
		{`{"field":"ip","op":"equals","value":"2001:DB8::5"}`, "value"},
		{`{"field":"arg","name":"id[]","op":"equals","value":"1"}`, "name"},
		{`{"when":[]}`, "when"},
		{`{"field":"uri","op":"regex","value":".","when":[` + works + `]}`, "when"},
		{`{"when":[` + strings.Repeat(works+",", 8) + works + `]}`, "when"},
		{`{"field":"uri","op":"regex","value":".","action":"allow"}`, "action"},
		{`{"when":[` + works + `],"action":"blok"}`, "action"},
		{`{"field":"uri","op":"contains"}`, "value"},
		{`{"field":"country","op":"equals"}`, "value"},
		{`{"field":"uri","op":"equals","value":["/"]}`, "value"},
		{`{"field":"uri","op":"equals","value":5}`, "value"},
	} {
		s := ruleSite(t, "["+c.rule+"]")
		var fields []string
		for _, w := range entryWarnings(siteEntry{site: s, raw: json.RawMessage(`{"custom_rules":[` + c.rule + `]}`)}) {
			if fields = append(fields, w.Field); !strings.HasSuffix(w.Message, "This rule does nothing.") {
				t.Errorf("%s: %q", c.rule, w.Message)
			}
		}
		if len(fields) != 1 || fields[0] != strings.TrimSuffix("custom_rules[0]."+c.field, ".") {
			t.Errorf("%s\nreported %v, want %s", c.rule, fields, c.field)
		}
		p := compilePolicy(s)
		if p.custom != nil {
			t.Errorf("%s is in use", c.rule)
		}
	}
}

func TestCustomRulesOrder(t *testing.T) {
	const all = `"field":"uri","op":"regex","value":"."`
	for _, c := range []struct{ name, rules, want, text string }{
		{"log, then block", `[{` + all + `,"action":"log"},{` + all + `,"description":"second"}]`, "block", "uri regex . (second)"},
		{"block, then log", `[{` + all + `},{` + all + `,"action":"log"}]`, "block", "uri regex ."},
		{"challenge, then block", `[{` + all + `,"action":"challenge"},{` + all + `}]`, "challenge", ""},
		{"two that log", `[{` + all + `,"action":" LOG "},{"when":[{` + all + `}],"action":"log","description":"b"}]`, "log", "uri regex .; uri regex . (b)"},
		{"switched off", `[{` + all + `,"enabled":false},{` + all + `,"enabled":true,"action":"log"}]`, "log", "uri regex ."},
		{"all off", `[{` + all + `,"enabled":false}]`, "", ""},
	} {
		if got, text := judge(compilePolicy(ruleSite(t, c.rules)).custom, request("GET", "/x", ""), "203.0.113.5", nil); got != c.want || text != c.text {
			t.Errorf("%s: %q %q", c.name, got, text)
		}
	}
	for path, want := range map[string]string{acmeChallengePrefix + "token": "", acmeChallengePrefix + "../../admin": "block", acmeChallengePrefix + "%2e%2e/%2e%2e/admin": "block"} {
		if got, _ := judge(compilePolicy(ruleSite(t, `[{`+all+`}]`)).custom, request("GET", path, ""), "203.0.113.5", nil); got != want {
			t.Errorf("%s: %q", path, got)
		}
	}
}

// Without country data nobody has a country. Then "unknown" must not mean everybody.
func TestCountryRulesWithoutData(t *testing.T) {
	s := ruleSite(t, `[{"when":[{"field":"country","op":"equals","value":""}]}]`)
	for _, c := range []*countryData{nil, {}} {
		if got, _ := judge(compilePolicy(s).custom, request("GET", "/", ""), "1.2.3.4", c); got != "" {
			t.Errorf("a rule about the country: %q", got)
		}
	}
	if w := contextWarnings(s, warningContext{}); len(w) != 1 || w[0].Field != "custom_rules[0]" {
		t.Errorf("warnings: %+v", w)
	}
	if w := contextWarnings(s, warningContext{geoLoaded: true}); len(w) != 0 {
		t.Errorf("warnings with data: %+v", w)
	}
}

// Thousands of rewrite headers make thousands of addresses, each with the whole query.
func TestCustomRulesReadABoundedNumberOfPaths(t *testing.T) {
	headers := []string{}
	for i := range 2000 {
		headers = append(headers, "X-Original-Url", fmt.Sprintf("/a%d", i))
	}
	r := request("GET", "/?"+strings.Repeat("%41", 10000), "", headers...)
	if n := len(pathReadings(r)); n > 20 {
		t.Errorf("%d ways to read one path", n)
	}
	rules := compilePolicy(ruleSite(t, `[{"when":[{"field":"path","op":"prefix","value":"/a1999"}]}]`)).custom
	if got, _ := judge(rules, r, "203.0.113.5", nil); got != "block" {
		t.Errorf("the last header does not count: %q", got)
	}
	if n := testing.AllocsPerRun(5, func() {
		judge(compilePolicy(ruleSite(t, `[{"field":"uri","op":"contains","value":"zz"}]`)).custom, r, "203.0.113.5", nil)
	}); n > 500 {
		t.Errorf("%.0f allocations", n)
	}
}

// ---- With a running engine -------------------------------------------------------------

func ruleLab(t *testing.T, more, rules string) (lab *originLab, logs string) {
	t.Helper()
	logs = t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	t.Setenv("HTTP_TRUSTED_PROXIES", "127.0.0.1")
	o := testOrigin(t, answer("the site"))
	lab = startOriginLab(t)
	lab.writeSites(`[{"domain":"a.test","mode":"off","origins":[{"scheme":"http","addr":"` + o.Addr + `"}],` + more + `"custom_rules":` + rules + `}]`)
	lab.e.load(true)
	if s := lab.e.status().Config; s.Sites != 1 || s.WarningsTotal != 0 {
		t.Fatalf("%+v", s)
	}
	return lab, logs
}

func TestCustomRuleThatLogs(t *testing.T) {
	lab, logs := ruleLab(t, `"rate_limit":{"enabled":true,"rate":100,"burst":100},`, `[{"when":[{"field":"path","op":"prefix","value":"/admin"}],"action":"log","description":"who opens it"}]`)
	for path, want := range map[string]int{"/admin?token=geheim": 200, "/": 200} {
		if s := lab.get("a.test", path); s != want {
			t.Errorf("%s: %d", path, s)
		}
	}
	rows := readAuditRows(t, filepath.Join(logs, "detected-"+time.Now().UTC().Format(logDayLayout)+".jsonl"))
	if len(rows) != 1 || rows[0].Threat != "custom_rule" || rows[0].Action != "detected" || !strings.Contains(rows[0].Detail, "who opens it") || strings.Contains(rows[0].Detail, "geheim") {
		t.Errorf("events: %+v", rows)
	}
}

// A rule that logs neither hides what the trial of another protection found nor gets lost beside it.
func TestCustomRuleThatLogsBesideOthers(t *testing.T) {
	for name, c := range map[string]struct{ more, threats string }{
		"limit": {`"rate_rules":[{"id":"r1","path":"/page","requests":1,"period":3600,"action":"monitor","enabled":true}],`, "[custom_rule rate_limit]"},
		"DLP":   {`"mode":"block","dlp":{"enabled":true,"mode":"monitor","detectors":{"custom":[{"name":"site","pattern":"the site"}]}},`, "[data_leak data_leak]"},
	} {
		lab, logs := ruleLab(t, c.more, `[{"when":[{"field":"path","op":"prefix","value":"/page"}],"action":"log","description":"who opens it"}]`)
		lab.get("a.test", "/page")
		lab.get("a.test", "/page")
		var threats []string
		for _, row := range readAuditRows(t, filepath.Join(logs, "detected-"+time.Now().UTC().Format(logDayLayout)+".jsonl")) {
			threats = append(threats, row.Threat)
			if row.Action != "detected" || !strings.Contains(row.Detail, "who opens it") {
				t.Errorf("%s: the rule is not in the event: %+v", name, row)
			}
		}
		if fmt.Sprint(threats) != c.threats {
			t.Errorf("%s: events %v, want %s", name, threats, c.threats)
		}
	}
}

// The check of the browser for some pages of a site that does not have it switched on.
func TestCustomRuleAsksForTheBrowserCheck(t *testing.T) {
	const rules = `[{"when":[{"field":"path","op":"prefix","value":"/login"}],"action":"challenge"},{"field":"uri","op":"regex","value":"^/login/closed"},{"field":"uri","op":"regex","value":"^/closed"}]`
	lab, _ := ruleLab(t, `"access_rules":{"trusted_ips":["198.51.100.7"]},"bypass_rules":[{"path":"/login/hook"}],`, rules)
	lab.e.check.robots = newRobotCheck(fakeDNS{names: map[string][]string{"66.249.1.1": {"crawl.googlebot.com."}}, hosts: map[string][]string{"crawl.googlebot.com": {"66.249.1.1"}}})
	open := func(path string, headers ...string) string {
		_, body, _ := lab.do("GET", "a.test", path, nil, append(headers, asBrowser...)...)
		return body
	}
	if body := open("/"); body != "the site" {
		t.Errorf("another page: %.80s", body)
	}
	status, page, h := lab.do("GET", "a.test", "/x/../login?a=1", nil, asBrowser...)
	if status != 200 || h.Get("X-Aerish-Challenge") != "1" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v %.200s", status, h, page)
	}
	cfg := pageSettings(t, page)
	s, cookie := lab.sendSolution("a.test", cfg.Ticket, solve(cfg.Ticket, cfg.Puzzles, cfg.Bits))
	if s != 200 || !strings.HasPrefix(cookie, clearanceCookie+"=") {
		t.Fatalf("the solution: %d %q", s, cookie)
	}
	if body := open("/login", "Cookie", cookie); body != "the site" {
		t.Errorf("after the check: %.80s", body)
	}
	if body := open("/login/hook"); !strings.Contains(body, "Memeriksa browser") {
		t.Errorf("a page with a bypass rule: %.80s", body)
	}
	if body := open("/login", "X-Forwarded-For", "198.51.100.7"); body != "the site" {
		t.Errorf("a trusted address: %.80s", body)
	}
	if s := lab.get("a.test", "/closed", append([]string{"Cookie", cookie}, asBrowser...)...); s != 403 {
		t.Errorf("a rule that blocks: %d", s)
	}
	if _, body, _ := lab.do("GET", "a.test", "/login", nil, "X-Forwarded-For", "66.249.1.1", "User-Agent", "Googlebot/2.1", "Accept", "text/html"); body != "the site" {
		t.Errorf("a search engine: %.80s", body)
	}
	if s, body, _ := lab.do("POST", "a.test", "/login", strings.NewReader("{}"), "Accept", "application/json", "Content-Type", "application/json"); s != 403 || !strings.Contains(body, `"browser_check_required"`) {
		t.Errorf("a program: %d %s", s, body)
	}
}

// Such a check is recorded like every browser check. Without a rule that needs them, the paths of the
// check are the application's.
func TestCustomRuleBrowserCheckEvents(t *testing.T) {
	f := newFakeClickHouse(t, func(int) int { return 0 })
	lab, _ := ruleLab(t, "", `[{"when":[{"field":"path","op":"equals","value":"/login"}],"action":"challenge"}]`)
	lab.get("a.test", "/login", asBrowser...)
	f.settle(lab.e, 1)
	if rows := f.stored("waf_events"); len(rows) != 1 || rows[0]["action"] != "challenged" {
		t.Errorf("events: %v", rows)
	}
	for rules, want := range map[string]string{`[]`: "the site", `[{"field":"uri","op":"equals","value":"/x","action":"challenge","enabled":false}]`: "the site"} {
		lab, _ := ruleLab(t, "", rules)
		if _, body, _ := lab.do("GET", "a.test", "/__aerish/challenge", nil, asBrowser...); body != want {
			t.Errorf("%s: %.80s", rules, body)
		}
	}
}

func BenchmarkCustomRules(b *testing.B) {
	rule := `{"when":[{"field":"path","op":"prefix","value":"/x"},{"field":"uri","op":"regex_i","value":"abc[0-9]+"},{"field":"country","op":"in","value":["ID","SG"]}]}`
	custom := compilePolicy(ruleSite(b, "["+strings.Repeat(rule+",", 99)+rule+"]")).custom
	countries := someCountries()
	r := request("GET", "/x/y?a=1&b=2", "", "Cookie", "a=1")
	b.ReportAllocs()
	for b.Loop() {
		judge(custom, r, "1.2.3.4", countries)
	}
}

func FuzzCustomRules(f *testing.F) {
	f.Add([]byte(`{"when":[{"field":"path","op":"in","value":["/a","/b"]}],"action":"log"}`), "/a?b=1", "s=1")
	f.Add([]byte(`{"field":"cookie","name":"s","op":"prefix","value":"1"}`), "/%2561/../b;x?s=1;t=2", "s=\"1\"; s")
	f.Add([]byte(`{"when":[{"field":"country","op":"equals","value":""},{"field":"host","op":"contains","value":"a"}]}`), "/", "")
	countries := someCountries()
	f.Fuzz(func(t *testing.T, rule []byte, target, cookie string) {
		var s site
		if json.Unmarshal(append(append([]byte(`{"custom_rules":[`), rule...), `]}`...), &s) != nil {
			return
		}
		problems := 0
		rules := compileCustomRules(s.CustomRules, func(string, string) { problems++ })
		if rules != nil && len(rules.rules)+problems < len(s.CustomRules) && len(s.CustomRules) == 1 && s.CustomRules[0].Enabled == nil {
			t.Fatal("a rule is neither used nor reported")
		}
		r, err := http.NewRequest("GET", "http://a.test/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if u, err := r.URL.Parse(target); err == nil {
			r.URL = u
		}
		r.Header["Cookie"] = []string{cookie}
		judge(rules, r, "1.2.3.4", countries)
	})
}

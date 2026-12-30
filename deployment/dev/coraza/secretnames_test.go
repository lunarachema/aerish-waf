package main

import (
	"fmt"
	"math/rand"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// secretExamples has one name for each line of the exclusions and each word of secretFields.
var secretExamples = map[string]string{
	`/next-auth\.session-token/`: "__Secure-next-auth.session-token.0", `/next-auth\.csrf-token/`: "__Host-next-auth.csrf-token",
	`/authjs\.session-token/`: "authjs.session-token", `/authjs\.csrf-token/`: "__Host-authjs.csrf-token",
	`/^remember_web_/`: "remember_web_59ba36addc2b2f94", `/_session$/`: "_sekolah_session", `/^connect\.sid$/`: "connect.sid",
	`/^session$/`: "session", `/^sess$/`: "sess", `/^SESSION$/`: "SESSION", `/ASP\.NET_SessionId/`: "ASP.NET_SessionId",
	`/^\.AspNetCore\./`: ".AspNetCore.Cookies", `/^csrf([._-]?token)?$/`: "csrf-token",
	`/(?i)^jwt$/`: "jwt", `/(?i)^access[._-]?token$/`: "access_token", `/(?i)^id[._-]?token$/`: "id.token",
	`/(?i)^refresh[._-]?token$/`: "refreshToken", `/(?i)^auth[._-]?token$/`: "auth-token",
	`/(?i)^(?:__Secure-)?(?:__Host-)?next-auth\.session-token(?:\.[0-9]+)?$/`: "__Secure-next-auth.session-token.1",
	`/(?i)^(?:__Secure-)?(?:__Host-)?next-auth\.csrf-token(?:\.[0-9]+)?$/`:    "__Host-next-auth.csrf-token",
	`/(?i)^(?:__Secure-)?(?:__Host-)?authjs\.session-token(?:\.[0-9]+)?$/`:    "__Secure-authjs.session-token",
	`/(?i)^(?:__Secure-)?(?:__Host-)?authjs\.csrf-token(?:\.[0-9]+)?$/`:       "authjs.csrf-token",
}

// exclusionsText is the file that nginx and this engine share.
func exclusionsText(t *testing.T) string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("..", "..", "local", "waf", "aerish-auth-exclusions.conf"))
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// secretsInRules is a WAF as it was before: Coraza attaches the names to the rules and
// compares every value with them.
func secretsInRules(t *testing.T, s site) coraza.WAF {
	t.Helper()
	targets := []string{
		`SecRuleUpdateTargetByTag attack-sqli "!ARGS:` + secretFieldKey + `"`,
		`SecRuleUpdateTargetByTag attack-xss "!ARGS:` + secretFieldKey + `"`,
	}
	for _, line := range strings.Split(exclusionsText(t), "\n") {
		if strings.HasPrefix(line, "SecRuleUpdateTargetByTag") {
			targets = append(targets, line)
		}
	}
	directives := siteWAFDirectives(s, "standard", "")
	at := strings.Index(directives, "SecRule ARGS:"+randomFieldKey)
	if at < 0 || len(targets) < 100 {
		t.Fatal("the rules for secret fields are not where they were")
	}
	files, err := tunedCRS()
	if err != nil {
		t.Fatal(err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(files).WithDirectives(directives[:at] + strings.Join(targets, "\n") + "\n" + directives[at:]))
	if err != nil {
		t.Fatal(err)
	}
	return waf
}

// everyMatch lists each rule that matched with the place where it did, and the result.
func everyMatch(waf coraza.WAF, r *http.Request) string {
	in := &inspection{waf: waf, r: r}
	tx := in.newTransaction()
	defer endTransaction(tx)
	if in.readHeaders(tx) == nil {
		if in.r.Body == nil || in.r.Body == http.NoBody {
			in.checkFields(tx, newFieldBatch())
		} else if err := in.readBody(tx); err != nil {
			return err.Error()
		}
	}
	var out []string
	for _, m := range attackMatches(tx.MatchedRules()) {
		for _, d := range m.MatchedDatas() {
			out = append(out, fmt.Sprintf("%d %s:%s", m.Rule().ID(), d.Variable().Name(), d.Key()))
		}
	}
	sort.Strings(out)
	return strings.Join(out, "\n") + fmt.Sprintf("\n%+v", detectedResult(tx))
}

type namedValue struct{ name, value string }

// secretPlaces puts names and values where a request can have them.
var secretPlaces = map[string]func(all []namedValue) *http.Request{
	"query": func(all []namedValue) *http.Request {
		return httptest.NewRequest("GET", "/masuk?"+encodeForm(all), nil)
	},
	"form": func(all []namedValue) *http.Request {
		r := httptest.NewRequest("POST", "/masuk", strings.NewReader(encodeForm(all)))
		r.Header.Set("Content-Type", formType)
		return r
	},
	"JSON": func(all []namedValue) *http.Request {
		var pairs []string
		for _, v := range all {
			pairs = append(pairs, string(jsonOf(v.name))+":"+string(jsonOf(v.value)))
		}
		r := httptest.NewRequest("POST", "/masuk", strings.NewReader("{"+strings.Join(pairs, ",")+`,"akun":{`+strings.Join(pairs, ",")+"}}"))
		r.Header.Set("Content-Type", jsonType)
		return r
	},
	"multipart": func(all []namedValue) *http.Request {
		var body strings.Builder
		w := multipart.NewWriter(&body)
		for _, v := range all {
			_ = w.WriteField(v.name, v.value)
		}
		_ = w.Close()
		r := httptest.NewRequest("POST", "/masuk", strings.NewReader(body.String()))
		r.Header.Set("Content-Type", w.FormDataContentType())
		return r
	},
	"cookie": func(all []namedValue) *http.Request {
		var pairs []string
		for _, v := range all {
			pairs = append(pairs, v.name+"="+strings.ReplaceAll(v.value, ";", "%3B"))
		}
		r := httptest.NewRequest("GET", "/masuk", nil)
		r.Header.Set("Cookie", strings.Join(pairs, "; "))
		return r
	},
	"header": func(all []namedValue) *http.Request {
		r := httptest.NewRequest("GET", "/masuk", nil)
		for _, v := range all {
			r.Header.Add(regexp.MustCompile(`[^\w-]`).ReplaceAllString(v.name, "-"), v.value)
		}
		r.Header.Add("Authorization", all[0].value)
		return r
	},
}

// spareNothingRandom leaves only what depends on the name alone.
func (w *siteWAF) spareNothingRandom() { w.guesses, w.words = nil, nil }

func encodeForm(all []namedValue) string {
	var pairs []string
	for _, v := range all {
		pairs = append(pairs, url.QueryEscape(v.name)+"="+url.QueryEscape(v.value))
	}
	return strings.Join(pairs, "&")
}

// The names must have the same effect as when they were attached to the rules, wherever they
// stand, for every rule and every place that is written into the security log.
func TestSecretNamesHaveTheSameEffect(t *testing.T) {
	var names []string
	for _, m := range regexp.MustCompile(`(?m)^SecRuleUpdateTargetByTag\s+"\S+"\s+"!([A-Z_]+):(\S+)"`).FindAllStringSubmatch(exclusionsText(t), -1) {
		name := m[2]
		if strings.HasPrefix(name, "/") {
			if name = secretExamples[name]; name == "" || !regexp.MustCompile("(?i)"+strings.Trim(m[2], "/")).MatchString(name) {
				t.Errorf("secretExamples needs a name for %s", m[2])
			}
		}
		names = append(names, name)
	}
	if len(names) < 100 {
		t.Fatalf("only %d lines understood", len(names))
	}
	for _, word := range secretFields {
		names = append(names, strings.NewReplacer("_?", "", "[12]", "1").Replace(word), strings.NewReplacer("_?", "_", "[12]", "2").Replace(word))
	}
	slices.Sort(names)
	names = slices.Compact(names)
	var others []string
	for _, name := range names { // names that hardly differ, as somebody would try them
		others = append(others, name+"x", name+"-old", "x"+name, "user["+name+"]", "user."+name, "user_"+name, strings.ToUpper(name), name+" ", strings.Replace(name, "s", "\u017f", 1), strings.Replace(name, "k", "\u212a", 1), name+"\xff")
	}
	others = append(others, "id", "q", "", "komentar", "csrf_tokenizer", "session_count", "my_access_level", "token", "aerish.joined", "next-auth.callback-url")
	values := []string{
		"8f14e45fceea167a5a36dedd4bea2543", "Rahasia+Banget'12;<b>", "a'b\"c;d|e", "1' or 2", sqliText, "' OR 1=1-- -", "<script>alert(1)</script>", "javascript:alert(1)",
		"; cat /etc/passwd", "../../.env", "eyJhbGciOiJkaXIifQ..x.envA.fopen", "phpinfo()", "--;#/*", "4f1d2c9b|id", "${jndi:ldap://a.example/x}",
	}
	rng := rand.New(rand.NewSource(7))
	pick := func(n int, from []string) []namedValue {
		var out []namedValue
		for range n {
			out = append(out, namedValue{from[rng.Intn(len(from))], values[rng.Intn(len(values))]})
		}
		return out
	}
	for _, policy := range policies {
		s := site{Domain: "a.test", Mode: "monitor", Policy: policy}
		before := secretsInRules(t, s)
		after, err := buildSiteWAF(s, "standard", "")
		if err != nil {
			t.Fatal(err)
		}
		after.(*siteWAF).spareNothingRandom() // TestRandomPasswords
		differences, spared := 0, 0
		for place, build := range secretPlaces {
			var requests [][]namedValue
			for i, name := range names { // each name with an attack at least once
				if policy != "strict" && i%4 != 0 {
					continue
				}
				requests = append(requests, append([]namedValue{{name, values[4+i%5]}, {"catatan", values[i%len(values)]}}, pick(2, others)...))
			}
			for range 25 {
				requests = append(requests, pick(1+rng.Intn(5), names), pick(1+rng.Intn(8), others))
			}
			for range 5 { // more secrets than are given to the rules one by one
				requests = append(requests, append(pick(30, names), pick(10, others)...))
			}
			for _, all := range requests {
				r := func() *http.Request {
					r := build(all)
					r.Header.Set("User-Agent", browser)
					return r
				}
				want, got := everyMatch(before, r()), everyMatch(after, r())
				if want != got {
					if differences++; differences < 4 {
						t.Errorf("%s, %s, %q\nbefore:\n%s\nafter:\n%s", policy, place, all, want, got)
					}
				}
				plain := after.(*siteWAF).WAF // without the names at all
				if everyMatch(plain, r()) != got {
					spared++
				}
			}
		}
		if spared < 100 {
			t.Errorf("%s: only %d requests with an effect: the test proves little", policy, spared)
		}
	}
}

// A rule that looks at these variables in a chained part too would lose more than before.
func TestSecretNamesReachNoChainedRule(t *testing.T) {
	waf, err := buildSiteWAF(site{Domain: "a.test", Mode: "block", Policy: "strict"}, "strict", "")
	if err != nil {
		t.Fatal(err)
	}
	w := waf.(*siteWAF)
	if len(w.groups) != 4 {
		t.Errorf("%d groups of names, want one for arguments, two for cookies and one for the header: %+v", len(w.groups), w.groups)
	}
	for i, g := range w.groups {
		if len(w.rules[i]) < 20 {
			t.Errorf("%v: only %d rules", g.tags, len(w.rules[i]))
		}
	}
	if strings.Contains(aerishExclusions, "SecRuleUpdateTargetByTag") {
		for _, line := range strings.Split(aerishExclusions, "\n") {
			if strings.HasPrefix(line, "SecRuleUpdateTargetByTag") {
				t.Errorf("left to Coraza: %s", line)
			}
		}
	}
	files, _ := tunedCRS()
	all := map[int]bool{}
	for _, rules := range w.rules {
		for _, id := range rules {
			all[id] = true
		}
	}
	chained := 0
	for _, text := range append(crsTexts(t, files), siteWAFDirectives(site{Policy: "strict"}, "strict", "")) {
		for _, chain := range chainedRules(text) {
			id := ruleNumber.FindStringSubmatch(chain[0])
			if id == nil {
				continue
			}
			if n, _ := strconv.Atoi(id[1]); !all[n] {
				continue
			}
			for _, link := range chain[1:] {
				chained++
				if targets := strings.Fields(link)[1]; regexp.MustCompile(`\b(?:ARGS|REQUEST_COOKIES|REQUEST_HEADERS)\b`).MatchString(targets) {
					t.Errorf("rule %s looks at %s in a chained part", id[1], targets)
				}
			}
		}
	}
	if chained < 10 {
		t.Errorf("only %d chained rules found", chained)
	}
}

// Only the names of the request are taken out, and none for every name.
func TestEmptyNameSparesNothing(t *testing.T) {
	waf, err := buildSiteWAF(site{Domain: "a.test", Mode: "block", Policy: "basic"}, "basic", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/?=x&q=" + url.QueryEscape(sqliText), "/?password=x&=" + url.QueryEscape(sqliText), "/?password=&q=" + url.QueryEscape(sqliText)} {
		r := httptest.NewRequest("GET", target, nil)
		r.Header.Set("Cookie", "=x; session=y")
		if res := serveCoraza(waf, okOrigin(), httptest.NewRecorder(), r, "empty"); !res.Blocked {
			t.Errorf("%s passed", target)
		}
	}
}

// Coraza reads a small form itself. The names have to be read in the same way beforehand.
func TestFormNamesAreReadLikeCorazaReadsThem(t *testing.T) {
	waf := policyHandler(t, "monitor", "basic").waf()
	for _, form := range []string{
		"password=1&a=2", "pass%77ord=1", "user%5Bpassword%5D=1&&x", "=1&=&&a", "pass+word=1", "p%zz=1&%=2&%4=3", "a%00b=1&\xff=2&%ff=3", "a=b=c&d", "p%u0061ss=1", "a;b=1;password=2", "%2B+%20=1",
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(form))
		r.Header.Set("Content-Type", formType)
		in := &inspection{waf: waf, r: r}
		tx := in.newTransaction()
		in.readHeaders(tx)
		if err := in.readBody(tx); err != nil {
			t.Fatal(err)
		}
		var want []string
		for _, m := range tx.(plugintypes.TransactionState).Variables().ArgsPost().FindAll() {
			want = append(want, m.Key()+"="+m.Value())
		}
		var got []string
		for _, f := range formFields(&fieldBatch{form: []byte(form)}) {
			got = append(got, f.name+"="+f.value)
		}
		slices.Sort(want)
		slices.Sort(got)
		for _, name := range slices.Compact(want) {
			if !slices.Contains(got, name) {
				t.Errorf("%q: Coraza reads %q, formFields %q", form, name, got)
			}
		}
		endTransaction(tx)
	}
}

func TestUnknownLinesOfExclusionsStay(t *testing.T) {
	for _, line := range []string{
		`SecRuleUpdateTargetByTag "attack-sqli" "!ARGS:a|!ARGS:b"`, `SecRuleUpdateTargetByTag "attack-sqli" "!ARGS_NAMES:a"`,
		`SecRuleUpdateTargetByTag "attack-sqli" "!ARGS:/a/b/"`, `SecRuleUpdateTargetByTag "attack-sqli" "!ARGS:/(a/"`, `SecRuleUpdateTargetByTag "attack-sqli" "!ARGS:/\xe9/"`,
		`SecRuleUpdateTargetById 942100 "!ARGS:a"`, `# SecRuleUpdateTargetByTag "attack-sqli" "!ARGS:a"`,
	} {
		if rest, _ := takeSecretNames(line); rest != line {
			t.Errorf("%s became %q", line, rest)
		}
	}
	rest, groups := takeSecretNames("  SecRuleUpdateTargetByTag attack-rce \"!REQUEST_COOKIES:Sesi.A\"\nSecAction x\n")
	if strings.TrimSpace(rest) != "SecAction x" || len(groups) != 2 || groups[1].variable != variables.RequestCookies ||
		!groups[1].has("sesi.a") || !groups[1].has("SESI.A") || groups[1].has("sesixa") || groups[1].has("sesi.ab") {
		t.Errorf("%q, %+v", rest, groups)
	}
}

// The exclusions may name any header, not only Authorization.
func TestExclusionsForOtherHeaders(t *testing.T) {
	aerishSecretNames()
	before := aerishSecrets
	defer func() { aerishSecrets = before }()
	rest, groups := takeSecretNames(exclusionsText(t) + `
SecRuleUpdateTargetByTag "attack-sqli" "!REQUEST_HEADERS:Referer"
SecRuleUpdateTargetByTag "attack-xss"  "!REQUEST_HEADERS:Referer"
`)
	if strings.Contains(rest, "HEADERS:Referer\"\nSecRuleUpdateTargetByTag") {
		t.Fatal("the line was not taken")
	}
	send := func(name, value string) string {
		waf, err := buildSiteWAF(site{Domain: "a.test", Mode: "block", Policy: "basic"}, "basic", "")
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("User-Agent", browser)
		r.Header.Set(name, value)
		return serveCoraza(waf, okOrigin(), httptest.NewRecorder(), r, "headers").RuleID
	}
	const script = "http://a.example/?q=<script>alert(1)</script>"
	if send("Referer", script) == "" {
		t.Error("without the exclusion the script is found")
	}
	aerishSecrets = groups
	if id := send("Referer", script); id != "" {
		t.Errorf("the exclusion does not count, rule %s", id)
	}
	if send("User-Agent", script) == "" {
		t.Error("the exclusion counts for another header too")
	}
}

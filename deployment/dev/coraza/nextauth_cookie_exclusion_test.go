package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// NextAuth v4 stores the session as a JWE in __Secure-next-auth.session-token:
// base64url(header) + ".." + base64url(iv) + "." + base64url(ciphertext) + "." +
// base64url(tag). Large sessions are split into .0/.1 cookies. Every "." starts a
// fresh random run, and CRS 930120 (@pmFromFile lfi-os-files.data, case-insensitive
// substring) lists dot-files such as ".env", ".nsr", ".bash_", ".docker",
// ".profile". A token whose random bytes spell one of them right after a dot
// scores a critical LFI hit on EVERY request, which at the policy standard (PL2,
// threshold 5) blocks one user from every page, /signin and /api/auth/session included.
const nextAuthJWEHeader = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0"

func b64url(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func randHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func randomNextAuthJWE(t *testing.T, ciphertextBytes int) string {
	return nextAuthJWEHeader + ".." + b64url(t, 12) + "." + b64url(t, ciphertextBytes) + "." + b64url(t, 16)
}

// A JWE whose ciphertext contains a 5-letter PHP function name (CRS 933150).
func phpWordNextAuthJWE(t *testing.T) string {
	return nextAuthJWEHeader + ".." + b64url(t, 12) + "." + b64url(t, 300) + "mkDir" + b64url(t, 300) + "." + b64url(t, 16)
}

// A JWE whose ciphertext segment starts with "env": the dot before it makes ".env".
func craftedNextAuthJWE(t *testing.T) string {
	return nextAuthJWEHeader + ".." + b64url(t, 12) + ".envA" + b64url(t, 600) + "." + b64url(t, 16)
}

type cookieHit struct {
	rules []string // rule ids of every attack match
	vars  []string // VARIABLE:key of every attack match
	block bool
	top   string
}

func probeCookies(t *testing.T, s site, path, cookie string) cookieHit {
	t.Helper()
	if s.Domain == "" {
		s.Domain = crsTestHost
	}
	if s.Mode == "" {
		s.Mode = "block"
	}
	waf := cachedTestWAF(t, s)
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("203.0.113.226", 52100, "10.0.0.2", 443)
	tx.ProcessURI(path, http.MethodGet, "HTTP/1.1")
	tx.AddRequestHeader("Host", crsTestHost)
	tx.AddRequestHeader("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36")
	tx.AddRequestHeader("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	tx.AddRequestHeader("Accept-Language", "id-ID,id;q=0.9,en;q=0.8")
	tx.AddRequestHeader("Cookie", cookie)
	r, err := http.NewRequest(http.MethodGet, path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Cookie", cookie)
	(&inspection{waf: waf, r: r}).spareSecrets(tx) // as the engine does before the first rule
	var h cookieHit
	if it := tx.ProcessRequestHeaders(); it != nil {
		h.block = true
	}
	if !h.block {
		if it, _ := tx.ProcessRequestBody(); it != nil {
			h.block = true
		}
	}
	for _, mr := range tx.MatchedRules() {
		if _, attack := threatOf(mr.Rule()); !attack || (mr.Message() == "" && mr.Data() == "") {
			continue
		}
		h.rules = append(h.rules, strconv.Itoa(mr.Rule().ID()))
		for _, md := range mr.MatchedDatas() {
			h.vars = append(h.vars, md.Variable().Name()+":"+md.Key())
		}
	}
	if h.block {
		h.top = summarize(tx.MatchedRules()).ruleID
	}
	return h
}

var testWAFCache = map[string]coraza.WAF{}

func cachedTestWAF(t *testing.T, s site) coraza.WAF {
	t.Helper()
	key := siteWAFDirectives(s, "standard", "")
	if w, ok := testWAFCache[key]; ok {
		return w
	}
	w, err := compileSiteWAF(key)
	if err != nil {
		t.Fatalf("build WAF: %v", err)
	}
	testWAFCache[key] = w
	return w
}

func nextAuthCookieHeader(session string) string {
	return "__Host-next-auth.csrf-token=" + strings.Repeat("a1", 32) + "%7C" + strings.Repeat("f0", 32) +
		"; __Secure-next-auth.callback-url=https%3A%2F%2F" + crsTestHost + "%2Fadmin%2Fonline-course" +
		"; __Secure-next-auth.session-token=" + session
}

// Proves the root cause: a ".env" run right after a JWE dot is matched by 930120 in
// REQUEST_COOKIES:__Secure-next-auth.session-token and blocks a PL2 site; with the
// exclusion the same cookie passes on every policy.
func TestNextAuthSessionCookieDotFileNotLFI(t *testing.T) {
	tok := craftedNextAuthJWE(t)
	for _, policy := range []string{"basic", "standard", "strict"} {
		h := probeCookies(t, site{Policy: policy}, "/api/auth/session", nextAuthCookieHeader(tok))
		if h.block || len(h.rules) > 0 {
			t.Errorf("%s: crafted session cookie matched %v on %v (blocked=%v)", policy, h.rules, h.vars, h.block)
		}
		h = probeCookies(t, site{Policy: policy}, "/admin", nextAuthCookieHeader(phpWordNextAuthJWE(t)))
		if h.block || len(h.rules) > 0 {
			t.Errorf("%s: session cookie with PHP word matched %v on %v", policy, h.rules, h.vars)
		}
		// chunked cookie names (.0/.1) are covered too
		h = probeCookies(t, site{Policy: policy}, "/admin/online-course",
			"__Secure-next-auth.session-token.0="+tok+"; __Secure-next-auth.session-token.1=nsr"+b64url(t, 40))
		if h.block || len(h.rules) > 0 {
			t.Errorf("%s: chunked session cookie matched %v on %v", policy, h.rules, h.vars)
		}
	}
}

// The exclusion is limited to the NextAuth/Auth.js session + CSRF token cookies.
// Every other cookie, the callback-url cookie, args and the path keep LFI inspection.
func TestNextAuthCookieExclusionStaysNarrow(t *testing.T) {
	type tc struct{ name, path, cookie, want string }
	cases := []tc{
		{"other cookie with .env", "/admin", "theme=x/.env", "930120"},
		{"look-alike cookie name", "/admin", "next-auth.session-token-backup=/etc/passwd", "930120"},
		{"callback-url cookie", "/admin", "__Secure-next-auth.callback-url=%2F..%2F..%2Fetc%2Fpasswd", ""},
		{"arg traversal", "/admin?file=../../etc/passwd", nextAuthCookieHeader(randomNextAuthJWE(t, 900)), ""},
		{"arg dot file", "/admin?f=.env", nextAuthCookieHeader(randomNextAuthJWE(t, 900)), "930120"},
		{"other cookie with php function", "/admin", "catatan=shell_exec(", "933150"},
		{"arg php function", "/admin?q=mkdir('x')", nextAuthCookieHeader(randomNextAuthJWE(t, 900)), "933160"},
		{"other cookie with shell", "/admin", "pilihan=x;cat /etc/passwd", ""},
	}
	for _, c := range cases {
		h := probeCookies(t, site{Policy: "standard"}, c.path, c.cookie)
		if !h.block {
			t.Errorf("%s: passed, want blocked (rules %v vars %v)", c.name, h.rules, h.vars)
			continue
		}
		if c.want != "" && !containsStr(h.rules, c.want) {
			t.Errorf("%s: matched %v, want %s", c.name, h.rules, c.want)
		}
	}
}

func containsStr(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// Monte-Carlo check over random NextAuth tokens (sizes like real sessions:
// ~1.5-5 KB ciphertext, chunked above 3,9 KB). Run with WAF_COOKIE_FP_N=20000 to
// measure; the default run is a quick regression that must find zero matches.
func TestRandomNextAuthTokensNoCRSMatch(t *testing.T) {
	n := 300
	if v, _ := strconv.Atoi(os.Getenv("WAF_COOKIE_FP_N")); v > 0 {
		n = v
	}
	policy := os.Getenv("WAF_COOKIE_FP_POLICY")
	if policy == "" {
		policy = "standard"
	}
	byRule := map[string]int{}
	blocked := 0
	for i := 0; i < n; i++ {
		ct := 1100 + i%3000
		var cookie string
		tok := randomNextAuthJWE(t, ct)
		if len(tok) > 3900 {
			cookie = "__Secure-next-auth.session-token.0=" + tok[:3900] + "; __Secure-next-auth.session-token.1=" + tok[3900:]
		} else {
			cookie = "__Secure-next-auth.session-token=" + tok
		}
		// NextAuth v4 csrf cookie = hex(token) + "|" + hex(sha256), URL-encoded.
		cookie = "__Host-next-auth.csrf-token=" + randHex(t, 32) + "%7C" + randHex(t, 32) + "; " + cookie
		h := probeCookies(t, site{Policy: policy}, "/api/auth/session", cookie)
		for _, r := range h.rules {
			byRule[r]++
		}
		if h.block {
			blocked++
			t.Logf("blocked: top=%s rules=%v vars=%v", h.top, h.rules, h.vars)
		}
	}
	keys := make([]string, 0, len(byRule))
	for k := range byRule {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Logf("rule %s matched %d / %d tokens", k, byRule[k], n)
	}
	t.Logf("policy=%s blocked %d / %d", policy, blocked, n)
	if os.Getenv("WAF_COOKIE_FP_EXPECT_HITS") == "" && (blocked > 0 || len(byRule) > 0) {
		t.Errorf("random NextAuth tokens still match CRS rules: %v (blocked %d)", byRule, blocked)
	}
}

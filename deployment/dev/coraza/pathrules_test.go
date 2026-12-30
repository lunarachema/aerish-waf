package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func pathRequest(t *testing.T, method, target string) *http.Request {
	t.Helper()
	return httptest.NewRequest(method, "http://site.test"+target, nil)
}

func pathRuleBlocks(t *testing.T, rules []pathRule, r *http.Request) bool {
	t.Helper()
	blocked, _, _ := compilePathRules(rules).check(r, net.ParseIP("203.0.113.9"))
	return blocked
}

func TestPathRulesSeeEverySpellingOfThePath(t *testing.T) {
	rules := []pathRule{{Match: "prefix", Path: "/admin", Action: "block"}}
	for _, target := range []string{
		"/admin", "/admin/", "/admin/users", "/admin.php", "/ADMIN", "/Admin/users", "//admin", "/./admin", "/x/../admin",
		"/;/admin", "/;a=b/admin", "/admin;x=1", "/admin;x=1/users", "/%2fadmin", "/%2561dmin", "/%252561dmin", "/%61dmin",
		"/x/%2e%2e/admin", "/x/..;/admin", "/x/..%2fadmin", "/x%5c..%5cadmin", "/%5cadmin", "/admin%00.jpg",
		"/admin%20", "/admin.", "/admin%2fusers",
		"/index.php/admin", "/index.php/admin/users", "/x/../INDEX.PHP/Admin", // PHP: the start file of the application is named
	} {
		if !pathRuleBlocks(t, rules, pathRequest(t, "GET", target)) {
			t.Errorf("%s passed the rule on /admin", target)
		}
	}
	for _, target := range []string{"/", "/administrator-guide", "/admins", "/public/admin-help", "/help/admin", "/adm%69nistrator", "/index.php/admins", "/myindex.php/admin", "/index.phpx/admin"} {
		if pathRuleBlocks(t, rules, pathRequest(t, "GET", target)) {
			t.Errorf("%s was blocked by the rule on /admin", target)
		}
	}
}

func TestPathRuleExactAndExpression(t *testing.T) {
	exact := []pathRule{{Match: "exact", Path: "/.env", Action: "block"}}
	for target, want := range map[string]bool{"/.env": true, "/.ENV": true, "//.env": true, "/.env/x": false, "/.envrc": false} {
		if got := pathRuleBlocks(t, exact, pathRequest(t, "GET", target)); got != want {
			t.Errorf("exact /.env on %s: blocked=%v, want %v", target, got, want)
		}
	}
	expr := []pathRule{{Match: "regex", Path: `/backup/.*\.sql$`, Action: "block"}}
	for target, want := range map[string]bool{"/backup/a.sql": true, "/x/..;/backup/a.sql": true, "/backup/a.SQL": false, "/x/backup/a.sql": false} {
		if got := pathRuleBlocks(t, expr, pathRequest(t, "GET", target)); got != want {
			t.Errorf("expression on %s: blocked=%v, want %v", target, got, want)
		}
	}
	// A prefix that cannot be a whole segment keeps meaning "starts with".
	if !pathRuleBlocks(t, []pathRule{{Match: "prefix", Path: "/wp-", Action: "block"}}, pathRequest(t, "GET", "/wp-login.php")) {
		t.Error("prefix /wp- no longer covers /wp-login.php")
	}
}

// A harmless spelling must not select an earlier, permissive rule.
func TestPathRuleCannotBeSkippedThroughAnEarlierRule(t *testing.T) {
	rules := []pathRule{
		{Match: "prefix", Path: "/admin/public", Action: "allow_only_ips", IPs: []string{"0.0.0.0/0"}},
		{Match: "prefix", Path: "/admin", Action: "block"},
	}
	if pathRuleBlocks(t, rules, pathRequest(t, "GET", "/admin/public/logo.png")) {
		t.Error("the first matching rule must decide for a plain path")
	}
	if !pathRuleBlocks(t, rules, pathRequest(t, "GET", "/admin/public/..;/secret")) {
		t.Error("/admin/public/..;/secret reached /admin/secret")
	}
}

func TestPathRuleMethodOverrideAndRewriteHeaders(t *testing.T) {
	rules := []pathRule{{Match: "prefix", Path: "/api/users", Action: "block", Methods: []string{"DELETE"}}}
	r := pathRequest(t, "POST", "/api/users/1")
	if pathRuleBlocks(t, rules, r) {
		t.Error("POST was blocked by a DELETE rule")
	}
	r.Header.Set("X-HTTP-Method-Override", "delete")
	if !pathRuleBlocks(t, rules, r) {
		t.Error("a DELETE hidden in X-HTTP-Method-Override passed")
	}
	r = pathRequest(t, "GET", "/")
	r.Header.Set("X-Original-URL", "/admin/users?x=1")
	if !pathRuleBlocks(t, []pathRule{{Match: "prefix", Path: "/admin", Action: "block"}}, r) {
		t.Error("X-Original-URL reached /admin")
	}
}

// An allow list without one usable address lets nobody in; it used to vanish.
func TestAllowOnlyIPsWithoutUsableAddressStaysClosed(t *testing.T) {
	rules := []pathRule{{Match: "prefix", Path: "/admin", Action: "allow_only_ips", IPs: []string{"10.0.0"}}}
	if !pathRuleBlocks(t, rules, pathRequest(t, "GET", "/admin")) {
		t.Error("/admin is open although its allow list has no usable address")
	}
}

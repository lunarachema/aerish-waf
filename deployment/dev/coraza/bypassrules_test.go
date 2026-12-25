package main

import (
	"net"
	"testing"
	"time"
)

func TestBypassNeverCoversMoreThanWritten(t *testing.T) {
	ip := net.ParseIP("203.0.113.9")
	slash := compileBypass([]bypassRule{{Match: "prefix", Path: "/webhook/"}})
	segment := compileBypass([]bypassRule{{Match: "prefix", Path: "/webhook"}})
	exact := compileBypass([]bypassRule{{Match: "exact", Path: "/hook"}})
	expr := compileBypass([]bypassRule{{Match: "regex", Path: `/hook/a|/hook/b`}})
	for _, c := range []struct {
		name, target string
		rules        *compiledBypass
		want         bool
	}{
		{"slash", "/webhook/x", slash, true},
		{"slash", "/webhook//x", slash, true},
		{"slash", "/webhook/a%20b.json", slash, true},
		{"slash", "/webhook/..;/login", slash, false},
		{"slash", "/webhook/..%5clogin", slash, false},
		{"slash", "/webhook/..%2flogin", slash, false},
		{"slash", "/webhook/%2e%2e/login", slash, false},
		{"slash", "/webhook/%252e%252e/login", slash, false},
		{"slash", "/webhook/a%2fb", slash, false},
		{"slash", "/webhook/;x", slash, false},
		{"slash", "/webhook/.%20/x", slash, false},
		{"slash", "/webhook/../login", slash, false},
		{"slash", "/WEBHOOK/x", slash, false},
		{"slash", "/webhook", slash, false},
		{"segment", "/webhook", segment, true},
		{"segment", "/webhook/x", segment, true},
		{"segment", "/webhook-admin", segment, false},
		{"segment", "/webhook.php", segment, false},
		{"exact", "/hook", exact, true},
		{"exact", "/hook/", exact, false},
		{"expression", "/hook/b", expr, true},
		{"expression", "/login/hook/b", expr, false},
	} {
		if got := c.rules.shouldBypass(pathRequest(t, "POST", c.target), ip); got != c.want {
			t.Errorf("%s: bypass(%s) = %v, want %v", c.name, c.target, got, c.want)
		}
	}
	r := pathRequest(t, "POST", "/webhook/x")
	r.Header.Set("X-Rewrite-URL", "/login")
	if slash.shouldBypass(r, ip) {
		t.Error("X-Rewrite-URL used the bypass for another page")
	}
}

func TestBypassSourceAndExpiry(t *testing.T) {
	in, out := net.ParseIP("192.0.2.7"), net.ParseIP("203.0.113.9")
	r := pathRequest(t, "POST", "/hook")
	scoped := compileBypass([]bypassRule{{Path: "/hook", SourceIPs: []string{"192.0.2.0/24"}}})
	if !scoped.shouldBypass(r, in) || scoped.shouldBypass(r, out) || scoped.shouldBypass(r, nil) {
		t.Error("source_ips is not enforced")
	}
	// A source list with only unusable entries must not mean "everybody".
	if compileBypass([]bypassRule{{Path: "/hook", SourceIPs: []string{"192.0.2"}}}).shouldBypass(r, out) {
		t.Error("an unusable source_ips opened the bypass for everybody")
	}
	for value, want := range map[string]bool{
		"": true, time.Now().Add(time.Hour).Format(time.RFC3339): true,
		time.Now().Add(-time.Hour).Format(time.RFC3339): false, "tomorrow": false,
	} {
		if got := compileBypass([]bypassRule{{Path: "/hook", ExpiresAt: value}}).shouldBypass(r, in); got != want {
			t.Errorf("expires_at %q: bypass=%v, want %v", value, got, want)
		}
	}
}

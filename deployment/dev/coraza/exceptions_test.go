package main

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// exceptionLab serves a site with exceptions as they stand in a site file.
func exceptionLab(t *testing.T, o origin, exceptions string) *originLab {
	t.Helper()
	lab := startOriginLab(t, site{Domain: "ex.test", Origins: []origin{o}})
	at, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	lab.writeSites(`[{"domain":"ex.test","mode":"block","policy":"basic","origins":[` + string(at) + `],"rule_exceptions":` + exceptions + `}]`)
	lab.e.load(false)
	return lab
}

// At policy basic only rule 10145 refuses this payload.
const templateAttack = "%7B%7B7*7%7D%7D"

// consui3, conssites17: a passed end date; consui16: the scope counts.
func TestRuleExceptions(t *testing.T) {
	o := testOrigin(t, answer("ok"))
	now := time.Now().UTC()
	hour := func(h int) string { return now.Add(time.Duration(h) * time.Hour).Format(time.RFC3339) }
	yesterday, today := now.AddDate(0, 0, -1).Format(time.DateOnly), now.Format(time.DateOnly)
	for name, c := range map[string]struct {
		exceptions, method, target string
		passes                     bool
	}{
		"none":                 {`[]`, "GET", "/a?q=" + templateAttack, false},
		"number":               {`[10145]`, "GET", "/a?q=" + templateAttack, true},
		"old, path is a note":  {`[{"rule_id":10145,"path":"/b"}]`, "GET", "/a?q=" + templateAttack, true},
		"old, expired":         {`[{"rule_id":10145,"expires_at":"` + hour(-1) + `"}]`, "GET", "/a?q=" + templateAttack, false},
		"old, not yet expired": {`[{"rule_id":10145,"expires_at":"` + hour(1) + `"}]`, "GET", "/a?q=" + templateAttack, true},
		"last day":             {`[{"rule_id":10145,"expires_at":"` + today + `"}]`, "GET", "/a?q=" + templateAttack, true},
		"day passed":           {`[{"rule_id":10145,"expires_at":"` + yesterday + `"}]`, "GET", "/a?q=" + templateAttack, false},
		"unreadable date":      {`[{"rule_id":10145,"expires_at":"besok"}]`, "GET", "/a?q=" + templateAttack, false},
		"disabled":             {`[{"rule_id":10145,"enabled":false}]`, "GET", "/a?q=" + templateAttack, false},
		"another rule":         {`[942100]`, "GET", "/a?q=" + templateAttack, false},

		"scoped, everything":    {`[{"rule_id":10145,"scoped":true}]`, "GET", "/a?q=" + templateAttack, true},
		"scoped, expired":       {`[{"rule_id":10145,"scoped":true,"expires_at":"` + hour(-1) + `"}]`, "GET", "/a?q=" + templateAttack, false},
		"path":                  {`[{"rule_id":10145,"scoped":true,"path":"/a"}]`, "GET", "/a?q=" + templateAttack, true},
		"other path":            {`[{"rule_id":10145,"scoped":true,"path":"/a"}]`, "GET", "/a/b?q=" + templateAttack, false},
		"prefix":                {`[{"rule_id":10145,"scoped":true,"path":"/a/","path_match":"prefix"}]`, "GET", "/a/b?q=" + templateAttack, true},
		"prefix left again":     {`[{"rule_id":10145,"scoped":true,"path":"/a/","path_match":"prefix"}]`, "GET", "/a/../b?q=" + templateAttack, false},
		"prefix left, encoded":  {`[{"rule_id":10145,"scoped":true,"path":"/a/","path_match":"prefix"}]`, "GET", "/a/%2e%2e/b?q=" + templateAttack, false},
		"method":                {`[{"rule_id":10145,"scoped":true,"method":"get"}]`, "GET", "/a?q=" + templateAttack, true},
		"other method":          {`[{"rule_id":10145,"scoped":true,"method":"POST"}]`, "GET", "/a?q=" + templateAttack, false},
		"parameter":             {`[{"rule_id":10145,"scoped":true,"param":"ARGS:q"}]`, "GET", "/a?q=" + templateAttack, true},
		"other parameter":       {`[{"rule_id":10145,"scoped":true,"param":"ARGS:q"}]`, "GET", "/a?q=1&p=" + templateAttack, false},
		"both parameters":       {`[{"rule_id":10145,"scoped":true,"param":"ARGS:q"}]`, "GET", "/a?q=" + templateAttack + "&p=" + templateAttack, false},
		"address":               {`[{"rule_id":10145,"scoped":true,"source_ip":"127.0.0.0/8"}]`, "GET", "/a?q=" + templateAttack, true},
		"other address":         {`[{"rule_id":10145,"scoped":true,"source_ip":"203.0.113.9"}]`, "GET", "/a?q=" + templateAttack, false},
		"address is no address": {`[{"rule_id":10145,"scoped":true,"source_ip":"kantor"}]`, "GET", "/a?q=" + templateAttack, false},
		"two of one rule":       {`[{"rule_id":10145,"scoped":true,"path":"/b"},{"rule_id":10145,"scoped":true,"path":"/a"}]`, "GET", "/a?q=" + templateAttack, true},
	} {
		status, _, _ := exceptionLab(t, o, c.exceptions).do(c.method, "ex.test", c.target, nil)
		if (status == http.StatusOK) != c.passes {
			t.Errorf("%s: %d, passes = %v", name, status, c.passes)
		}
	}
}

func TestExceptionEndsWithoutANewFile(t *testing.T) {
	end := time.Now().Add(3 * time.Second).UTC().Format(time.RFC3339Nano)
	lab := exceptionLab(t, testOrigin(t, answer("ok")), `[{"rule_id":10145,"expires_at":"`+end+`"}]`)
	if got := lab.get("ex.test", "/?q="+templateAttack); got != http.StatusOK {
		t.Fatalf("before the end: %d", got)
	}
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		lab.e.load(false) // as every few seconds in the program
		if lab.get("ex.test", "/?q="+templateAttack) == http.StatusForbidden {
			return
		}
	}
	t.Fatal("the exception still counts after its end")
}

// An exception can end while the rules without it are still being compiled.
func TestExceptionEndsWhileCompiling(t *testing.T) {
	s := site{Domain: "ex.test", Mode: "block", Policy: "basic", Origins: []origin{testOrigin(t, answer("ok"))}}
	key := func(s site) [sha256.Size]byte { return sha256.Sum256([]byte(siteWAFDirectives(s, "basic", ""))) }
	without := key(s)
	for range 10 {
		s.RuleExceptions = []ruleException{{RuleID: 10145, ExpiresAt: time.Now().Add(50 * time.Millisecond).UTC().Format(time.RFC3339Nano)}}
		sh, err := newRouterBuilder("basic", "", nil).compile(s)
		if err != nil {
			t.Fatal(err)
		}
		if sh.wafKey == without { // a busy computer: over before it began
			continue
		}
		if sh.rebuildAt.IsZero() {
			t.Fatal("the exception never ends")
		}
		return
	}
	t.Skip("the computer is too busy")
}

func TestExceptionReports(t *testing.T) {
	var s site
	err := json.Unmarshal([]byte(`{"rule_exceptions":[123, 942100, {"rule_id":10145,"expires_at":"besok"}, {"rule_id":932236,"scoped":true,"param":"NOTHING:x"}, {"rule_id":10000040}, {"path":"/"}]}`), &s)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	compileExceptions(s, func(_, message string) { got = append(got, message) })
	all := strings.Join(got, "\n")
	if len(got) != 4 || !strings.Contains(all, "no rule 123") || !strings.Contains(all, "besok") || !strings.Contains(all, "NOTHING:x") || !strings.Contains(all, "without a rule number") {
		t.Errorf("%d reports:\n%s", len(got), all)
	}
}

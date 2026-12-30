package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func unknownIn(raw string) []string {
	var out []string
	unknownKeys(json.RawMessage(raw), func(field, message string) { out = append(out, field+": "+message) })
	return out
}

func TestUnknownKeysAreNamed(t *testing.T) {
	for _, c := range []struct {
		raw  string
		want []string // the start of each warning
	}{
		{`{"domain":"a.test","custom_rules":[{"field":"uri","op":"equals","value":"/x","actoin":"log"}]}`, []string{"custom_rules[0].actoin: The engine does not know this setting, so it does nothing. Did you mean action?"}},
		{`{"domain":"a.test","custom_rules":[{"when":[{"field":"uri"},{"feild":"ip"}]}]}`, []string{"custom_rules[0].when[1].feild: "}},
		{`{"domain":"a.test","bot_blok":{"enabled":true},"bot_block":{"ai_trainning":true}}`, []string{"bot_block.ai_trainning: The engine does not know this setting, so it does nothing. Did you mean ai_training?", "bot_blok: The engine does not know this setting, so it does nothing. Did you mean bot_block?"}},
		{`{"routes":[{"path":"/","backends":[{"origins":[{"hots":"x"}]}],"auth":{"basic":{"users":[{"nam":"x"}]}}}]}`, []string{"routes[0].auth.basic.users[0].nam: ", "routes[0].backends[0].origins[0].hots: "}},
		{`{"api_security":{"openapi":{"rules":[{"body":{"types":{"a/b":{"zzz":1}},"typs":{}}}],"schemas":{"User":{"zzz":1}}}}}`, []string{"api_security.openapi.rules[0].body.typs: "}},
		{`{"rule_exceptions":[942100,"942110",{"rule_id":942100,"reason":"x","scopd":true}]}`, []string{"rule_exceptions[2].scopd: "}},
		{`{"access_rules":{"cert_x":1,"created_at":1}}`, []string{"access_rules.cert_x: ", "access_rules.created_at: "}},
		{`{"Domain":"a.test","Access_Rules":{"BLOCK_IPS":[]}}`, nil}, // encoding/json reads them
		{`{"_note":"for people","dns_status":"ok","cert_subject":null,"acme_error":"","id":"x","path_rules":null,"access_rules":null}`, nil},
		{`{"zzzzzzzzzzzz":1}`, []string{"zzzzzzzzzzzz: The engine does not know this setting, so it does nothing."}},
		{`[]`, nil},
		{``, nil},
	} {
		got := unknownIn(c.raw)
		ok := len(got) == len(c.want)
		for i := range got {
			ok = ok && strings.HasPrefix(got[i], c.want[i])
		}
		if !ok {
			t.Errorf("%s\n got %q\nwant %q", c.raw, got, c.want)
		}
	}
	if got := unknownIn(`{"zzzzzzzzzzzz":1}`); strings.Contains(got[0], "mean") {
		t.Errorf("a suggestion out of nowhere: %q", got)
	}
}

func TestUnknownKeysAreBounded(t *testing.T) {
	var b strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&b, `,"%s%d":{"a":1}`, strings.Repeat("k", 300), i)
	}
	got := unknownIn("{" + b.String()[1:] + "}")
	if len(got) != mostUnknownKeys+1 || !strings.Contains(got[mostUnknownKeys], "4980 more") {
		t.Fatalf("%d warnings, the last is %q", len(got), got[len(got)-1])
	}
	if len(got[0]) > 200 {
		t.Errorf("a warning of %d bytes", len(got[0]))
	}
}

// testdata/console_sites.json was written by the Console itself, for a site with nearly every
// setting and one from a preset.
func TestConsoleFileHasNoUnknownKeys(t *testing.T) {
	content, err := os.ReadFile("testdata/console_sites.json")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := decodeSites(content)
	if err != nil || len(entries) != 2 {
		t.Fatalf("%d sites, %v", len(entries), err)
	}
	for _, entry := range entries {
		if got := unknownIn(string(entry.raw)); entry.err != nil || len(got) > 0 {
			t.Errorf("%s: %v %q", entry.domain(), entry.err, got)
		}
	}
	// What the Console finds out about a site is listed in one place there.
	store, err := os.ReadFile(filepath.Join("..", "..", "local", "console", "lib", "store.js"))
	if os.IsNotExist(err) {
		t.Skip("the Console is not here")
	}
	facts := regexp.MustCompile(`const FACTS = new Set\(\[([^\]]+)\]`).FindSubmatch(store)
	if err != nil || facts == nil {
		t.Fatalf("the list of facts is not in store.js any more: %v", err)
	}
	for _, name := range regexp.MustCompile(`\w+`).FindAllString(string(facts[1]), -1) {
		if !consoleFact("", name) {
			t.Errorf("the Console writes %q and the engine would warn about it", name)
		}
	}
}

// Validation and /status say it, and the site is served.
func TestUnknownKeysInStatus(t *testing.T) {
	o := testOrigin(t, answer("ok"))
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{o}})
	if s := lab.e.status().Config; s.Warnings == nil || s.WarningsTotal != 0 {
		t.Errorf("a clean file: %+v", s)
	}
	content := strings.Replace(siteJSON(t, site{Domain: "a.test", Origins: []origin{o}, CustomRules: []customRule{{Field: "urii", Op: "equals", Value: "/x"}}}), `"custom_rules"`, `"polcy":"strict","custom_rules"`, 1)
	v := lab.e.validate([]byte(content))
	lab.writeSites(content)
	lab.e.load(true)
	s := lab.e.status().Config
	for where, list := range map[string][]verdictWarning{"validate": v.Warnings, "status": s.Warnings} {
		fields := ""
		for _, w := range list {
			fields += w.Domain + " " + w.Field + ","
		}
		if fields != "a.test polcy,a.test custom_rules[0].field," {
			t.Errorf("%s: %s", where, fields)
		}
	}
	if !v.OK || s.WarningsTotal != 2 || s.Sites != 1 {
		t.Errorf("ok %v, total %d, sites %d", v.OK, s.WarningsTotal, s.Sites)
	}
	if code := lab.get("a.test", "/"); code != 200 {
		t.Errorf("the site answers %d", code)
	}
}

// A large installation: /status works the warnings out once.
func TestManyWarningsAreCut(t *testing.T) {
	var all []siteEntry
	for i := range 1000 {
		raw := fmt.Sprintf(`{"domain":"s%d.test","polcy":"x"}`, i)
		entry := siteEntry{raw: json.RawMessage(raw)}
		if err := json.Unmarshal(entry.raw, &entry.site); err != nil {
			t.Fatal(err)
		}
		all = append(all, entry)
	}
	start := time.Now()
	list, total := warningsOf(all)
	if len(list) != mostStatusWarnings || total != 1000 {
		t.Errorf("%d of %d", len(list), total)
	}
	t.Logf("1000 sites in %v", time.Since(start))
}

func FuzzUnknownKeys(f *testing.F) {
	f.Add([]byte(`{"custom_rules":[{"when":[{"feild":"ip"}]}],"api_security":{"openapi":{"schemas":{"a":{}}}}}`))
	f.Add([]byte(`{"rule_exceptions":[1,{"id":"2"}],"routes":[{"backends":[{"origins":[{}]}]}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		n := 0
		unknownKeys(raw, func(field, _ string) {
			if n++; len(field) > 2000 {
				t.Fatalf("a name of %d bytes", len(field))
			}
		})
		if n > mostUnknownKeys+1 {
			t.Fatalf("%d warnings", n)
		}
	})
}

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// patchRule blocks the parameter q with this content.
func patchRule(id int, content string) string {
	return `SecRule ARGS_GET:q "@streq ` + content + `" "id:` + strconv.Itoa(id) + `,phase:2,deny,status:403,log,t:none,msg:'Test patch (CVE-2026-1)',tag:'aerish-vpatch',tag:'attack-generic'"` + "\n"
}

// patchFolder puts a rule file of its own under the engine; empty = none. The other rule files are
// read once and stay.
func patchFolder(t *testing.T, content string) (write func(content string)) {
	t.Helper()
	aerishRuleLines()
	virtualPatches.get()
	path := filepath.Join(t.TempDir(), patchFileName)
	version := 0
	write = func(content string) {
		t.Helper()
		_ = os.Remove(path)
		if content == "" {
			return
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		// Two versions of the same length within one tick of the clock would look alike.
		version++
		at := time.Now().Add(time.Duration(version) * time.Second)
		_ = os.Chtimes(path, at, at)
	}
	write(content)
	t.Cleanup(func() { virtualPatches.refresh(true, nil) }) // after AERISH_RULES_DIR is back
	t.Setenv("AERISH_RULES_DIR", filepath.Dir(path))
	if content == "" {
		virtualPatches.cur.Store(&patchSet{}) // as in an engine that starts now
	}
	virtualPatches.refresh(true, nil)
	return write
}

const patchKey = "a key for the control port of 32 signs"

func startPatchLab(t *testing.T, sites ...site) *originLab {
	t.Helper()
	lab := startOriginLab(t, sites...)
	lab.e.settings.cur.Store(&engineSettings{ControlKey: patchKey})
	return lab
}

// withExceptions gives the last site exceptions for these rules.
func withExceptions(t *testing.T, ids string, sites ...site) string {
	t.Helper()
	return strings.TrimSuffix(siteJSON(t, sites...), "}]") + `,"rule_exceptions":[` + ids + `]}]`
}

func statusOf(t *testing.T, lab *originLab) configStatus {
	t.Helper()
	_, body := lab.control("GET", "/status", patchKey, "")
	var s statusReport
	if err := json.Unmarshal([]byte(body), &s); err != nil {
		t.Fatal(err)
	}
	return s.Config
}

func TestPatchesAreReadAgain(t *testing.T) {
	write := patchFolder(t, "# first\n"+patchRule(10070, "satu"))
	o := []origin{testOrigin(t, answer("the site"))}
	sites := []site{
		{Domain: "standard.test", Mode: "block", Origins: o},
		{Domain: "same.test", Mode: "block", Origins: o},
		{Domain: "strict.test", Mode: "block", Policy: "strict", Origins: o},
		{Domain: "watch.test", Mode: "monitor", Origins: o},
		{Domain: "off.test", Mode: "off", Origins: o},
		{Domain: "except.test", Mode: "block", Origins: o},
	}
	lab := startPatchLab(t, sites...)
	lab.writeSites(withExceptions(t, "10070,10071", sites...))
	lab.e.load(true)
	before := slices.Clone(lab.e.current.Load().handlers)
	check := func(when string, blocked, open string) {
		t.Helper()
		for _, s := range sites {
			want := 200
			if s.Mode == "block" && s.Domain != "except.test" {
				want = 403
			}
			if got := lab.get(s.Domain, "/?q="+blocked); got != want {
				t.Errorf("%s: %s with %s: %d, want %d", when, s.Domain, blocked, got, want)
			}
			if got := lab.get(s.Domain, "/?q="+open); got != 200 {
				t.Errorf("%s: %s with %s: %d", when, s.Domain, open, got)
			}
		}
	}
	check("at the start", "satu", "dua")
	if s := statusOf(t, lab); s.VirtualPatches.LastError != "" || len(s.VirtualPatches.Rules) != 1 || s.VirtualPatches.Rules[0] != 10070 || s.VirtualPatches.LoadedAt == "" {
		t.Errorf("status: %+v", s.VirtualPatches)
	}

	write(patchRule(10070, "dua"))
	lab.e.load(false) // what watch does
	check("after a change", "dua", "satu")
	now := lab.e.current.Load().handlers
	if !slices.Equal(before, now) {
		t.Error("the sites were built anew, so their connections and counters are gone")
	}
	if now[0].waf() != now[1].waf() || now[0].waf() == now[2].waf() {
		t.Error("equal sites do not share their rules any more")
	}

	good := patchRule(10070, "dua")
	for name, broken := range map[string]string{
		"not a rule":           good + "SecRule",
		"unknown operator":     good + strings.Replace(patchRule(10071, "tiga"), "@streq", "@nothing", 1),
		"bad expression":       good + strings.Replace(patchRule(10071, "(tiga"), "@streq", "@rx", 1),
		"half a file":          good[:len(good)/2],
		"the engine off":       good + "SecRuleEngine Off\n",
		"rules removed":        good + "SecRuleRemoveById 942100\n",
		"behind a comment":     good + "# a\\\nSecRuleEngine Off\n",
		"ctl":                  good + strings.Replace(patchRule(10071, "tiga"), "deny,status:403", "pass,ctl:ruleEngine=Off", 1),
		"a chain without end":  good + strings.Replace(patchRule(10071, "tiga"), "tag:'attack-generic'", "tag:'attack-generic',chain", 1),
		"an open line":         good + strings.TrimSpace(patchRule(10071, "tiga")) + ` \\`,
		"lets pass":            good + strings.Replace(patchRule(10071, "tiga"), "phase:2,deny,status:403", "phase:1,allow", 1),
		"skips":                good + strings.Replace(patchRule(10071, "tiga"), "deny,status:403", "pass,skip:500", 1),
		"skips to the end":     good + strings.Replace(patchRule(10071, "tiga"), "deny,status:403", "pass,skipAfter:END", 1),
		"sets a variable":      good + strings.Replace(patchRule(10071, "tiga"), "deny,status:403", "pass,setvar:tx.inbound_anomaly_score_threshold=999", 1),
		"sets one in a chain":  good + strings.Replace(patchRule(10071, "tiga"), "tag:'attack-generic'", "tag:'attack-generic',chain", 1) + "\nSecRule ARGS \"@rx b\" \"t:none,setvar:tx.inbound_anomaly_score_threshold=999\"\n",
		"another number":       good + patchRule(10042, "tiga"),
		"number of CRS":        good + patchRule(942100, "tiga"),
		"number twice":         good + good,
		"without the tag":      good + strings.Replace(patchRule(10071, "tiga"), "tag:'aerish-vpatch',", "", 1),
		"blocks in silence":    good + strings.Replace(patchRule(10071, "tiga"), ",tag:'attack-generic'", "", 1),
		"without a message":    good + strings.Replace(patchRule(10071, "tiga"), "msg:'Test patch (CVE-2026-1)',", "", 1),
		"comment inside":       good + "SecRule ARGS \\\n# a\n\"@streq a\" \"id:10071\"\n",
		"larger than possible": good + strings.Repeat("# filled up\n", 100000),
		"gone":                 "",
	} {
		write(broken)
		lab.e.load(false)
		check(name, "dua", "satu")
		s := statusOf(t, lab)
		if s.VirtualPatches.LastError == "" || !strings.Contains(s.VirtualPatches.LastError, "The 1 rules from before stay in use.") || len(s.VirtualPatches.Rules) != 1 {
			t.Errorf("%s: status %+v", name, s.VirtualPatches)
		}
		if _, text := lab.control("GET", "/metrics", "", ""); !strings.Contains(text, "aerish_virtual_patches_ok 0\n") || !strings.Contains(text, "aerish_virtual_patches 1\n") {
			t.Errorf("%s: the metrics do not say it", name)
		}
	}

	// The control call answers with the result.
	write("# only a note\n" + patchRule(10071, "tiga") + patchRule(10072, "empat"))
	if _, body := lab.control("POST", "/reload", patchKey, ""); !strings.Contains(body, `"rules":[10071,10072]`) {
		t.Errorf("reload: %s", body)
	}
	if got := lab.get("standard.test", "/?q=empat"); got != 403 {
		t.Errorf("after /reload: %d", got)
	}
	check("after /reload", "tiga", "dua")
	if s := statusOf(t, lab); s.VirtualPatches.LastError != "" {
		t.Errorf("status: %+v", s.VirtualPatches)
	}

	// A site whose settings change later has them too, and so does a file without rules.
	sites[0].Policy = "basic"
	lab.writeSites(withExceptions(t, "10070,10071", sites...))
	lab.e.load(true)
	check("another policy", "tiga", "dua")
	rules := lab.e.current.Load().handlers[0].waf()
	write("# another note\n# only a note\n" + patchRule(10071, "tiga") + "\n# the end\n" + patchRule(10072, "empat"))
	if lab.e.load(false); lab.e.current.Load().handlers[0].waf() != rules || statusOf(t, lab).VirtualPatches.LastError != "" {
		t.Error("everything was compiled again for a comment")
	}
	write("# no patches\n")
	lab.e.load(false)
	if got := lab.get("standard.test", "/?q=tiga"); got != 200 {
		t.Errorf("a file without rules: %d", got)
	}
	if s := statusOf(t, lab); s.VirtualPatches.LastError != "" || len(s.VirtualPatches.Rules) != 0 {
		t.Errorf("a file without rules: %+v", s.VirtualPatches)
	}
}

func TestMissingPatchesAreOnlyAWarning(t *testing.T) {
	write := patchFolder(t, "")
	a := site{Domain: "a.test", Mode: "block", Origins: []origin{testOrigin(t, answer("the site"))}}
	lab := startPatchLab(t, a)
	lab.writeSites(withExceptions(t, "10070", a))
	lab.e.load(true)
	if got := lab.get("a.test", "/?q=satu"); got != 200 {
		t.Errorf("without the file: %d", got)
	}
	s := statusOf(t, lab)
	if !strings.Contains(s.VirtualPatches.LastError, "No virtual patches are in use.") || s.LastError != "" || s.Sites != 1 {
		t.Errorf("status: %+v", s)
	}
	if s.WarningsTotal != 1 || !strings.Contains(s.Warnings[0].Message, "There is no rule 10070") {
		t.Errorf("an exception for a rule that is not there: %+v", s.Warnings)
	}
	write(patchRule(10070, "satu"))
	lab.e.load(false)
	if s := statusOf(t, lab); s.VirtualPatches.LastError != "" || len(s.VirtualPatches.Rules) != 1 || s.WarningsTotal != 0 {
		t.Errorf("when it is there: %+v, warnings %v", s.VirtualPatches, s.Warnings)
	}
}

// All sites or none, also when the mistake shows only with the rules of a site.
func TestPatchesForAllSitesOrNone(t *testing.T) {
	patchFolder(t, patchRule(10070, "satu"))
	o := []origin{testOrigin(t, answer("the site"))}
	lab := startPatchLab(t, site{Domain: "a.test", Mode: "block", Origins: o}, site{Domain: "b.test", Mode: "block", Policy: "strict", Origins: o})
	handlers := lab.e.current.Load().handlers
	a, b := handlers[0].waf(), handlers[1].waf()
	if err := lab.e.builder.repatch(handlers, patchRule(10101, "satu")); err == nil { // a number of the semantic layer
		t.Fatal("two rules have the same number")
	}
	if handlers[0].waf() != a || handlers[1].waf() != b || lab.get("a.test", "/?q=satu") != 403 || lab.get("b.test", "/?q=satu") != 403 {
		t.Error("something changed")
	}
}

// While the rules are exchanged, no request may find none.
func TestPatchesChangeUnderLoad(t *testing.T) {
	write := patchFolder(t, patchRule(10070, "satu"))
	lab := startPatchLab(t, site{Domain: "a.test", Mode: "block", Origins: []origin{testOrigin(t, answer("the site"))}})
	var stop atomic.Bool
	var asked atomic.Int64
	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			for !stop.Load() {
				if got := lab.get("a.test", "/?q=satu"); got != 403 {
					t.Errorf("an attack during the change: %d", got)
				}
				if got := lab.get("a.test", "/?q=biasa"); got != 200 {
					t.Errorf("an honest request during the change: %d", got)
				}
				asked.Add(1)
			}
		})
	}
	for i := range 4 {
		write(patchRule(10070, "satu") + patchRule(10071+i, "lain"))
		lab.e.load(false)
	}
	stop.Store(true)
	wg.Wait()
	if asked.Load() == 0 {
		t.Error("nobody asked")
	}
	if s := statusOf(t, lab); len(s.VirtualPatches.Rules) != 2 || s.VirtualPatches.Rules[1] != 10074 {
		t.Errorf("status: %+v", s.VirtualPatches)
	}
}

func FuzzPatchFile(f *testing.F) {
	content, err := os.ReadFile(filepath.Join("..", "..", "local", "waf", patchFileName))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(string(content[:4000]))
	f.Add(patchRule(10070, "satu") + "\\\nSecRuleEngine Off")
	f.Add("SecRule ARGS \"@rx a\\\n\nSecRuleEngine Off\n\" \"id:10070\"")
	f.Add("SecRule ARGS \"@rx a\" `\nid:10070\n`\n")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 8<<10 || strings.Contains(strings.ToLower(text), "fromfile") {
			return
		}
		set, err := readPatches(text)
		if err != nil {
			return
		}
		// What is accepted adds rules and changes no other: the last line of a site still decides.
		if !slices.IsSorted(set.ids) || len(set.ids) > patchLast-patchFirst+1 {
			t.Errorf("rules %v", set.ids)
		}
		for _, id := range set.ids {
			if id < patchFirst || id > patchLast {
				t.Errorf("rule %d", id)
			}
		}
		if len(set.ids) == 0 && set.text != "" {
			t.Error("text without rules")
		}
		if set.text != "" {
			b := newFieldBatch()
			b.known.patches = patchFieldsOf(set.text)
			b.add("json.a[b].c", "json.a[b].c", text[:min(len(text), 40)])
			again, err := readPatches(set.text)
			if err != nil || !slices.Equal(again.ids, set.ids) || again.text != set.text {
				t.Errorf("without its comments the file says something else: %v", err)
			}
		}
	})
}

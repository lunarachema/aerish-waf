package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A name that somebody configured is not "unknown", and never falls to the application of a
// wider site.
func TestSiteThatCannotBeServedAnswers503(t *testing.T) {
	o := []origin{testOrigin(t, answer("other application"))}
	lab := startOriginLab(t,
		site{Domain: "ok.test", Aliases: []string{"*.ok.test"}, Origins: o},
		site{Domain: "broken.ok.test", Aliases: []string{"www.broken.test", "*.broken.test", "ok.test"}}, // no origins
		site{Domain: "typo.test", Aliases: []string{"www.typo.test"}, Origins: o})
	content := siteJSON(t, lab.e.current.Load().sites...)
	lab.writeSites(strings.Replace(content[:len(content)-1], `"`, `"`, 1) + `,{"domain":"broken.ok.test","aliases":["www.broken.test","*.broken.test","ok.test"]},{"domain":"wrong.test","aliases":["www.wrong.test"],"conn_limit":"many"}]`)
	lab.e.load(true)
	for host, want := range map[string]int{
		"ok.test": 200, "x.ok.test": 200, "typo.test": 200,
		"broken.ok.test": 503, "www.broken.test": 503, "any.broken.test": 503, "wrong.test": 503, "www.wrong.test": 503,
		"unknown.test": 404, "a.b.broken.test": 404,
	} {
		s, body, h := lab.do("GET", host, "/", nil, "Accept", "application/json")
		if s != want || want == 503 && (h.Get("Retry-After") != "30" || !strings.Contains(body, `"unavailable"`)) {
			t.Errorf("%s: %d %v %s, want %d", host, s, h, body, want)
		}
	}
	// A load balancer that asks for this site must not hear that everything is fine.
	if s := lab.get("broken.ok.test", "/healthz"); s != 503 {
		t.Errorf("/healthz of the broken site: %d", s)
	}
	if s := lab.get("unknown.test", "/healthz"); s != 200 {
		t.Errorf("/healthz of the engine: %d", s)
	}
	var b strings.Builder
	lab.e.writeMetrics(&b)
	if !strings.Contains(b.String(), "\naerish_sites_unserved 2\n") || !strings.Contains(b.String(), `aerish_responses_total{site="wrong.test",class="5xx"} 2`) {
		t.Errorf("metrics:\n%s", b.String())
	}
}

// goodLab starts engines one after the other on the same LAST_GOOD_FILE.
func goodLab(t *testing.T, sites string) *originLab {
	t.Helper()
	first := startOriginLab(t)
	first.writeSites(sites)
	lab := &originLab{t: t, e: newEngine(first.e.sitesPath, "standard", "")}
	t.Cleanup(lab.e.close)
	lab.http = lab.serve(lab.e.dataServer(""), lab.e.plainListener)
	return lab
}

func TestLastGoodSettingsSurviveARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "last-good.json")
	t.Setenv("LAST_GOOD_FILE", path)
	o := []origin{testOrigin(t, answer("ok"))}
	good := siteJSON(t, site{Domain: "a.test", Aliases: []string{"www.a.test"}, Origins: o, AccessRules: accessRules{BlockIPs: []string{"192.0.2.1"}}}, site{Domain: "b.test", Origins: o})
	const refused = `[{"domain":"a.test","origins":[]},{"domain":"b.test","origins":5},{"domain":"new.test"}]`

	first := goodLab(t, good)
	if s := first.get("a.test", "/"); s != 200 {
		t.Fatal(s)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", info, err)
	}
	// Refused while the engine runs: what worked stays in the file.
	first.writeSites(refused)
	first.e.load(true)

	second := goodLab(t, refused)
	for host, want := range map[string]int{"a.test": 200, "www.a.test": 200, "b.test": 200, "new.test": 503} {
		if s := second.get(host, "/"); s != want {
			t.Errorf("%s after a restart: %d, want %d", host, s, want)
		}
	}
	if sh := second.e.siteFor("a.test"); sh == nil || len(sh.cfg.AccessRules.BlockIPs) != 1 {
		t.Error("the protection of the last good settings is missing")
	}
	serving := map[string]string{}
	for _, p := range second.e.status().Config.SiteErrors {
		serving[p.Domain] = p.Serving
	}
	if serving["a.test"] != "last_good" || serving["b.test"] != "last_good" || serving["new.test"] != "none" {
		t.Errorf("status says %v", serving)
	}
	// The next restart as well, and a removed site stays removed.
	third := goodLab(t, `[{"domain":"a.test","origins":[]}]`)
	if a, b := third.get("a.test", "/"), third.get("b.test", "/"); a != 200 || b != 404 {
		t.Errorf("a.test %d, b.test %d", a, b)
	}
	if fourth := goodLab(t, refused); fourth.get("b.test", "/") != 503 {
		t.Error("the settings of a removed site came back")
	}
}

// Somebody who edits sites.json by hand notices a mistake only at the next restart. The sites
// that were served until then are newer than sites.json.bak.
func TestLastGoodSitesStandInForAnUnreadableFile(t *testing.T) {
	o := []origin{testOrigin(t, answer("ok"))}
	one, two := site{Domain: "one.test", Origins: o}, site{Domain: "two.test", Origins: o}
	for name, broken := range map[string]string{"a comma too many": siteJSON(t, one, two)[1:], "empty": "", "null": "null", "an object": `{"sites":[]}`, "names only": `["one.test","two.test"]`} {
		for _, bak := range []bool{false, true} {
			t.Setenv("LAST_GOOD_FILE", filepath.Join(t.TempDir(), "last-good.json"))
			first := goodLab(t, siteJSON(t, one, two))
			first.writeSites(broken)
			if bak {
				writeFileNow(t, first.e.sitesPath+".bak", siteJSON(t, one))
			}
			first.e.load(false)
			lab := &originLab{t: t, e: newEngine(first.e.sitesPath, "standard", "")}
			t.Cleanup(lab.e.close)
			lab.http = lab.serve(lab.e.dataServer(""), lab.e.plainListener)
			for round := range 2 { // the second is a look at the file by the watcher
				for _, host := range []string{"one.test", "two.test"} {
					if a, b := first.get(host, "/"), lab.get(host, "/"); a != 200 || b != 200 {
						t.Errorf("%s, bak %v, round %d: %s is %d while running and %d after a restart", name, bak, round, host, a, b)
					}
				}
				if said := lab.e.status().Config.LastError; !strings.Contains(said, "could not be read") || !strings.Contains(said, "LAST_GOOD_FILE") {
					t.Errorf("%s: status says %q", name, said)
				}
				lab.e.load(false)
			}
			lab.writeSites(siteJSON(t, two))
			lab.e.load(false)
			if a, b, said := lab.get("one.test", "/"), lab.get("two.test", "/"), lab.e.status().Config.LastError; a != 404 || b != 200 || said != "" {
				t.Errorf("%s, repaired: %d %d %q", name, a, b, said)
			}
		}
	}
}

// An exception that has ended must not come back to life with the old settings.
func TestLastGoodSettingsKeepExpiryDates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "last-good.json")
	t.Setenv("LAST_GOOD_FILE", path)
	const later, before = "2100-01-01T00:00:00Z", "2020-01-01T00:00:00Z"
	content := `[{"domain":"a.test","mode":"block","policy":"standard","origins":[{"scheme":"http","addr":"` + testOrigin(t, answer("ok")).Addr + `"}],
		"rule_exceptions":[{"rule_id":942100,"expires_at":"` + later + `"}]}]`
	const attack = "/?id=1%27%20OR%201=1--%20-"
	browser := []string{"User-Agent", "Mozilla/5.0", "Accept", "*/*"}
	applies := func(lab *originLab) int {
		return len(lab.e.siteFor("a.test").exceptions.forRequest(request("GET", attack, "", browser...)))
	}
	if first := goodLab(t, content); applies(first) != 1 {
		t.Fatal("the exception does not work; this test checks nothing")
	}
	// Time passes.
	file, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(file), later) {
		t.Fatalf("%v: %s", err, file)
	}
	writeFileNow(t, path, strings.Replace(string(file), later, before, 1))
	second := goodLab(t, `[{"domain":"a.test"}]`)
	if second.e.siteFor("a.test") == nil {
		t.Fatal("the last good settings are not used")
	}
	if n := applies(second); n != 0 {
		t.Error("the expired exception is active again")
	}
	if s := second.get("a.test", attack, browser...); s != 403 {
		t.Errorf("the attack: %d", s)
	}
}

// Whoever may create an Ingress must not get the settings of a Console site of that name,
// and the sites of the controller survive a start before its file is there.
func TestLastGoodSettingsKnowWhoseSiteItIs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "last-good.json")
	at := []origin{{Scheme: "http", Addr: "127.0.0.1:1"}}
	entry := func(name string, ingress bool, origins []origin) siteEntry {
		s := site{Domain: name, Mode: "off", Origins: origins}
		raw, _ := json.Marshal(s)
		return siteEntry{site: s, raw: raw, ingress: ingress}
	}
	round := func(ingressKnown bool, entries ...siteEntry) *router {
		t.Setenv("LAST_GOOD_FILE", path)
		b := newRouterBuilder("standard", "", nil)
		b.lastGood = lastGoodFromEnv()
		rt := b.build(nil, entries)
		b.lastGood.save(rt, ingressKnown)
		if p := b.lastGood.problem(); p != "" {
			t.Fatal(p)
		}
		return rt
	}
	round(true, entry("console.test", false, at), entry("ingress.test", true, at))
	if rt := round(false, entry("console.test", false, at)); rt.count != 1 {
		t.Fatal(rt.count)
	}
	if rt := round(true, entry("console.test", true, nil), entry("ingress.test", true, nil)); rt.siteFor("console.test") != nil || rt.siteFor("ingress.test") == nil {
		t.Error("the settings went to the wrong owner, or were forgotten")
	}
	if rt := round(true, entry("ingress.test", false, nil)); rt.siteFor("ingress.test") != nil {
		t.Error("a Console site got the settings of an Ingress")
	}
}

func TestLastGoodFileThatCannotBeUsed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "last-good.json")
	t.Setenv("LAST_GOOD_FILE", path)
	writeFileNow(t, path, "{ damaged")
	good := siteJSON(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok"))}})
	lab := goodLab(t, good)
	if s := lab.get("a.test", "/"); s != 200 || lab.e.status().Config.LastGoodError != "" {
		t.Errorf("%d, %q: a damaged file should simply be written again", s, lab.e.status().Config.LastGoodError)
	}
	t.Setenv("LAST_GOOD_FILE", filepath.Join(path, "no-folder", "x.json"))
	lab = goodLab(t, good)
	if s := lab.get("a.test", "/"); s != 200 || lab.e.status().Config.LastGoodError == "" {
		t.Errorf("%d, %q: nobody hears that nothing is kept", s, lab.e.status().Config.LastGoodError)
	}
}

// Over HTTPS the visitor needs the certificate of the site before he can read the page, also
// under its further names, which have no certificate of their own.
func TestSiteThatCannotBeServedKeepsItsCertificate(t *testing.T) {
	ca, certs := newTestCA(t), t.TempDir()
	t.Setenv("CERTS_DIR", certs)
	cert, key := ca.issue(t, false, "a", "a.test", "www.a.test")
	storeCert(t, certs, "a.test", cert, key)
	lab := startOriginLab(t, site{Domain: "a.test", Aliases: []string{"www.a.test"}}) // no origins
	for _, name := range []string{"a.test", "www.a.test"} {
		if s, _, err := lab.httpsGet(name, name, nil); s != 503 {
			t.Errorf("%s: %d %v", name, s, err)
		}
	}
	if got := lab.servedCert("unknown.test"); got != "error" {
		t.Errorf("unknown.test got the certificate %s", got)
	}
}

// Settings that cannot even be read still say which names they are about.
func TestUnreadableSiteKeepsItsNames(t *testing.T) {
	entries, err := decodeSites([]byte(`[{"domain":"*","mode":"off","origins":[{"addr":"127.0.0.1:1"}]},{"domain":"*.a.test","wildcard_deep":true,"origins":5}]`))
	if err != nil {
		t.Fatal(err)
	}
	for i := range entries {
		entries[i].ingress = true
	}
	rt := newRouterBuilder("standard", "", nil).build(nil, entries)
	for _, host := range []string{"x.a.test", "y.x.a.test"} {
		if sh, missing := rt.lookup(host); sh != nil || missing != "*.a.test" {
			t.Errorf("%s falls to the wider site: %v, %q", host, sh != nil, missing)
		}
	}
}

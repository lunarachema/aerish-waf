package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

// The Console and the engine agree about every value. The Console writes and checks the same two
// files in deployment/local/console/test/site-settings.test.js; this side needs no Node.js.

// Sites with every newer setting at its limits, as the Console stores them: not one remark.
func TestConsoleLimitsAreFine(t *testing.T) {
	content, err := os.ReadFile("testdata/console_limits.json")
	if err != nil {
		t.Fatal(err)
	}
	// Read once from RESPONSE_CACHE_MB. How much memory this machine has does not matter here.
	before := responseCacheBytes
	responseCacheBytes = func() int64 { return 65536 << 20 }
	defer func() { responseCacheBytes = before }()
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok"))}})
	v := validateSites(content, lab.e.builder, lab.e.current.Load(), warningContext{geoLoaded: true})
	if v.Sites != 3 || !v.OK || len(v.Warnings) > 0 {
		t.Errorf("%d sites, errors %+v, warnings %+v", v.Sites, v.Errors, v.Warnings)
	}
}

// What the Console refuses, the engine reports, beside the same field. Somebody can write
// sites.json without the Console.
func TestConsoleRefusesWhatTheEngineReports(t *testing.T) {
	content, err := os.ReadFile("testdata/console_refused.json")
	if err != nil {
		t.Fatal(err)
	}
	// Engine is another field that the engine names, "silent" when it corrects the value or
	// reads it as not set, or "error" when it does not take the site at all.
	var list []struct {
		Settings      map[string]json.RawMessage
		Field, Engine string
	}
	if err := json.Unmarshal(content, &list); err != nil || len(list) < 60 {
		t.Fatalf("%d values, %v", len(list), err)
	}
	var sites []string
	for i, x := range list {
		settings, _ := json.Marshal(x.Settings)
		sites = append(sites, fmt.Sprintf(`{"domain":"s%d.test","mode":"block","tls":"off","origins":[{"scheme":"http","addr":"192.0.2.1:80"}],%s`, i, settings[1:]))
	}
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok"))}})
	v := validateSites([]byte("["+strings.Join(sites, ",")+"]"), lab.e.builder, lab.e.current.Load(), warningContext{geoLoaded: true})
	for i, x := range list {
		domain := fmt.Sprintf("s%d.test", i)
		var fields []string
		for _, w := range v.Warnings {
			if w.Domain == domain {
				fields = append(fields, w.Field)
			}
		}
		failed := slices.ContainsFunc(v.Errors, func(e verdictError) bool { return e.Domain == domain })
		want := x.Field
		if x.Engine != "" {
			want = x.Engine
		}
		// The engine may name the setting or the entry in it.
		named := slices.ContainsFunc(fields, func(f string) bool {
			return f != "" && (strings.HasPrefix(f, want) || strings.HasPrefix(want, f))
		})
		good := !failed && named
		switch x.Engine {
		case "silent":
			good = !failed && len(fields) == 0
		case "error":
			good = failed
		}
		if !good {
			t.Errorf("%.200s: want %s, got %q, refused %v", x.Settings, want, fields, failed)
		}
	}
}

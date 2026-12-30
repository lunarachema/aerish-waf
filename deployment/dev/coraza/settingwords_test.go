package main

import (
	"strings"
	"testing"
)

// A word that is not known switches a protection off, or on, and the owner has to hear that.
func TestUnknownWordsAreReported(t *testing.T) {
	v := func(settings string) (fields []string) {
		t.Helper()
		content := `[{"domain":"a.test","origins":[{"addr":"127.0.0.1:1"}],` + settings + `}]`
		got := validateSites([]byte(content), newRouterBuilder("standard", "", nil), nil, warningContext{geoLoaded: true})
		if !got.OK {
			t.Fatalf("%s: %+v", settings, got.Errors)
		}
		for _, w := range got.Warnings {
			if !strings.HasPrefix(w.Message, "Unknown value: ") {
				t.Errorf("%s: %+v", settings, w)
			}
			fields = append(fields, w.Field)
		}
		return fields
	}
	for _, c := range []struct{ field, before, after, wrong, right string }{
		{"mode", `"mode":"`, `"`, "blocking", "Monitor"},
		{"policy", `"policy":"`, `"`, "paranoid", " strict "},
		{"tls_min", `"tls_min":"`, `"`, "TLSv1.3", "1.3"},
		{"origin_options.host_header", `"origin_options":{"host_header":"`, `"}`, "visitor", "Site"},
		{"geo_block.mode", `"geo_block":{"countries":["AU"],"mode":"`, `"}`, "deny", " block"},
		{"geo_block.unknown", `"geo_block":{"countries":["AU"],"mode":"block","unknown":"`, `"}`, "deny", "Block"},
		{"vpn_block.level", `"vpn_block":{"enabled":true,"level":"`, `"}`, "high", "Strict"},
		{"dlp.mode", `"dlp":{"enabled":true,"detectors":{"credit_card":true},"mode":"`, `"}`, "deny", "MASK"},
		{"path_rules[1].action", `"path_rules":[{"path":"/a","action":"block"},{"path":"/b","action":"`, `"}]`, "deny", ""},
		{"rate_rules[0].action", `"rate_rules":[{"path":"/a","requests":5,"period":60,"action":"`, `"}]`, "log", "monitor"},
	} {
		if got := v(c.before + c.wrong + c.after); len(got) != 1 || got[0] != c.field {
			t.Errorf("%s %q: warnings about %v", c.field, c.wrong, got)
		}
		if got := v(c.before + c.right + c.after); len(got) != 0 {
			t.Errorf("%s %q: warnings about %v", c.field, c.right, got)
		}
	}
	// The word in the file and the word in the engine are the same one.
	if !(geoBlockCfg{Mode: " Block "}).active() || (geoBlockCfg{Mode: "deny"}).active() {
		t.Error("geo_block.mode")
	}
}

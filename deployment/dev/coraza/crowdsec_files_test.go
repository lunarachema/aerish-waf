package main

// The parser and the scenarios in deployment/integrations/crowdsec against the lines that this
// engine really writes. CrowdSec itself is not here, so the grammar of its expressions is not tested.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

func TestCrowdSecReadsOurLog(t *testing.T) {
	read := func(name string, into any) {
		b, err := os.ReadFile(filepath.Join("../../integrations/crowdsec", name))
		if err == nil {
			err = yaml.UnmarshalWithOptions(b, into, yaml.Strict())
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	var line map[string]any
	b, _ := json.Marshal(securityAuditEvent{RuleID: "942100", MatchedVars: "x", Detail: "x", Repeat: 1, RepeatFrom: "x", RepeatTo: "x"})
	if err := json.Unmarshal(b, &line); err != nil {
		t.Fatal(err)
	}

	var parser struct {
		Name, Description, Filter, Onsuccess string
		Statics                              []struct{ Target, Meta, Value, Expression string }
	}
	read("parsers/s01-parse/aerish-waf-logs.yaml", &parser)
	set := map[string]string{}
	expressions := []string{parser.Filter}
	for _, s := range parser.Statics {
		set[s.Meta] = s.Value
		expressions = append(expressions, s.Expression)
	}
	for _, m := range regexp.MustCompile(`evt\.Unmarshaled\.aerish\.(\w+)`).FindAllStringSubmatch(strings.Join(expressions, " "), -1) {
		if _, there := line[m[1]]; !there {
			t.Errorf("the log has no %s", m[1])
		}
	}
	for _, name := range []string{"source_ip", "log_type", "service"} { // what CrowdSec itself needs
		if _, there := set[name]; !there {
			t.Errorf("the parser does not set %s", name)
		}
	}

	names, err := os.ReadFile("../../local/console/lib/events/threats.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"aerish-waf-attacks", "aerish-waf-probing"} {
		var s struct {
			Type, Name, Description, Filter, Groupby, Distinct, Leakspeed, Blackhole string
			Capacity                                                                 int
			Labels                                                                   map[string]any
		}
		read("scenarios/"+file+".yaml", &s)
		for _, m := range regexp.MustCompile(`evt\.Meta\.(\w+)`).FindAllStringSubmatch(s.Filter+" "+s.Groupby+" "+s.Distinct, -1) {
			if _, there := set[m[1]]; !there {
				t.Errorf("%s: the parser does not set %s", file, m[1])
			}
		}
		if !strings.Contains(s.Filter, "'"+set["log_type"]+"'") || !strings.Contains(s.Filter, "evt.Meta.waf_action == 'blocked'") || s.Capacity < 3 || s.Labels["remediation"] != true {
			t.Errorf("%s: %+v", file, s)
		}
		threats := regexp.MustCompile(`waf_threat in \[(.*?)\]`).FindStringSubmatch(s.Filter)
		if threats == nil {
			t.Fatalf("%s takes every threat", file)
		}
		for _, threat := range strings.Split(threats[1], ", ") {
			if !strings.Contains(string(names), threat) {
				t.Errorf("%s: no event is called %s", file, threat)
			}
			// Who is refused because of a ban or a limit would never get out of it again.
			if slices.Contains([]string{"'temp_ban'", "'global_blocklist'", "'threat_feed'", "'ip_block'", "'rate_limit'", "'conn_limit'", "'geo_block'", "'overload'"}, threat) {
				t.Errorf("%s counts %s", file, threat)
			}
		}
	}
}

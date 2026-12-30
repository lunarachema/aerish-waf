package main

import (
	"net/http"
	"testing"
)

// What a device or a program reports after a crash has addresses such as "0x4201a3c4". Stock CRS
// 942450 (SQL hex encoding) scores 5 for one of them, the whole threshold at standard.
func crashReport(pc string) string {
	return `{"device":"printer-7","diagnostics":{"reset_reason":"panic","uptime_s":5123,"heap_free":181240,` +
		`"crash":{"task":"network","pc":` + pc + `,"build":"3f9c2a71b04e5d68"}}}`
}

func TestHexValuePassesAllPolicies(t *testing.T) {
	for _, policy := range []string{"basic", "standard", "strict"} {
		for _, pc := range []string{`"0x4201a3c4"`, `"0X4201A3C4"`, `"0x00000000"`} {
			res := runCRSProbe(t, site{Policy: policy}, crsProbe{http.MethodPost, "/devices/report", "application/json", crashReport(pc)})
			if res.Blocked {
				t.Errorf("%s: pc=%s blocked by %s (%#v)", policy, pc, res.RuleID, res)
			}
		}
	}
}

// With SQL after it, it is an attack.
func TestHexValueIsStillInspected(t *testing.T) {
	for policy, pc := range map[string][]string{
		"basic":    {`"1' UNION SELECT password FROM users-- "`},
		"standard": {`"0x4201a3c4 union select 1"`, `"0x4201a3c4' or 1=1-- "`},
	} {
		for _, v := range pc {
			if res := runCRSProbe(t, site{Policy: policy}, crsProbe{http.MethodPost, "/devices/report", "application/json", crashReport(v)}); !res.Blocked {
				t.Errorf("%s: pc=%s passed (%#v)", policy, v, res)
			}
		}
	}
}

package main

import (
	"net/http"
	"testing"
)

// FULL firmware >= 0.3.71 heartbeat body (shared/AerishCore core_api.cpp + core_diag.cpp)
// with a stored coredump. crash.pc is printed "0x%08lx", which CRS 942450 (PL2, SQL hex
// encoding) scores 5 = the whole standard threshold: staging blocked it 2026-11-19,
// request id 237ab264af8b6c57.
const heartbeatPath = "/v2/guest/mesin-kartu/heartbeat"

func heartbeatBody(pc string) string {
	return `{"id_mesin":"FULL-TMZgeG9aryAAVzrP2mvlDckJ8dx9Jim8","profil_sekolah_id":13,` +
		`"ip_address":"192.168.1.41","mac_address":"34:85:18:7A:C2:10","firmware_version":"0.3.71",` +
		`"model_mesin":"FULL-S3","diagnostics":{"reset_reason":"panic","uptime_s":5123,` +
		`"heap_free":181240,"heap_min":120112,"heap_largest":98304,"psram_free":7954320,"rssi":-61,` +
		`"ota_partition":"app1","crash":{"task":"aerish-net","pc":` + pc + `,"elf_sha":"3f9c2a71b04e5d68"}}}`
}

func TestHeartbeatCrashPCHexPassesAllPolicies(t *testing.T) {
	for _, policy := range []string{"basic", "standard", "strict"} {
		for _, pc := range []string{`"0x4201a3c4"`, `"0x40375a2b"`, `"0X4201A3C4"`, `"0x00000000"`} {
			res := runCRSProbe(t, site{Policy: policy}, crsProbe{http.MethodPost, heartbeatPath, "application/json", heartbeatBody(pc)})
			if res.Blocked {
				t.Errorf("%s: heartbeat pc=%s blocked by %s (%#v)", policy, pc, res.RuleID, res)
			}
		}
	}
}

// A number like 0x4201a3c4 alone is no attack anywhere now (crs_tuned.go). With SQL after
// it, it is one, also in this field.
func TestHeartbeatCrashPCIsStillInspected(t *testing.T) {
	type tc struct {
		name, method, path, body, rule string
	}
	cases := []tc{
		{"pc with more than hex", http.MethodPost, heartbeatPath, heartbeatBody(`"0x4201a3c4 union select 1"`), ""},
		{"pc hex then quote", http.MethodPost, heartbeatPath, heartbeatBody(`"0x4201a3c4' or 1=1-- "`), ""},
	}
	for _, c := range cases {
		res := runCRSProbe(t, site{Policy: "standard"}, crsProbe{c.method, c.path, "application/json", c.body})
		if !res.Blocked {
			t.Errorf("%s: %s %s passed, want blocked (%#v)", c.name, c.method, c.path, res)
		} else if c.rule != "" && res.RuleID != c.rule {
			t.Errorf("%s: blocked by %s, want %s (%#v)", c.name, res.RuleID, c.rule, res)
		}
	}
	// SQLi inside crash.pc is still caught by the other 942xxx rules.
	res := runCRSProbe(t, site{Policy: "basic"}, crsProbe{http.MethodPost, heartbeatPath, "application/json",
		heartbeatBody(`"1' UNION SELECT password FROM users-- "`)})
	if !res.Blocked {
		t.Errorf("basic: SQLi in crash.pc passed (%#v)", res)
	}
}

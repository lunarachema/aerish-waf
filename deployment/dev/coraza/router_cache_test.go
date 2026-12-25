package main

import (
	"net/http/httptest"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

func cacheTestSite(domain, policy, mode string) site {
	return site{
		Domain: domain,
		Policy: policy,
		Mode:   mode,
		Origins: []origin{{
			Scheme: "http",
			Addr:   "127.0.0.1:1",
		}},
	}
}

func TestBuildRouterSharesIdenticalWAFAndSkipsOffSites(t *testing.T) {
	rt := buildRouter([]site{
		cacheTestSite("one.test", "standard", "block"),
		cacheTestSite("two.test", "standard", "block"),
		cacheTestSite("strict.test", "strict", "block"),
		cacheTestSite("off.test", "standard", "off"),
	}, "standard", "")

	if rt.count != 4 || rt.wafCount != 2 || rt.offCount != 1 {
		t.Fatalf("router counts = sites:%d wafs:%d off:%d, want 4/2/1", rt.count, rt.wafCount, rt.offCount)
	}
	if rt.byHost["off.test"].waf != nil {
		t.Fatal("off site compiled a WAF; want nil pass-through engine")
	}
	if rt.byHost["one.test"].waf != rt.byHost["two.test"].waf {
		t.Fatal("identical site policies did not share one compiled WAF")
	}
	if rt.byHost["one.test"].waf == rt.byHost["strict.test"].waf {
		t.Fatal("different site policies unexpectedly shared a compiled WAF")
	}
}

func TestEngineOverridePreventsOffSiteBypass(t *testing.T) {
	rt := buildRouter([]site{cacheTestSite("forced.test", "standard", "off")}, "standard", "DetectionOnly")
	if rt.count != 1 || rt.offCount != 0 || rt.wafCount != 1 || rt.byHost["forced.test"].waf == nil {
		t.Fatalf("override router counts = sites:%d wafs:%d off:%d", rt.count, rt.wafCount, rt.offCount)
	}
}

// Closing a site releases the patterns its WAF put into Coraza's common store. Sites that
// share the WAF, and sites built later, must still find every attack.
func TestClosedWAFStillProtectsOtherSites(t *testing.T) {
	first := site{Domain: crsTestHost, Mode: "block", Policy: "standard"}
	waf, err := buildSiteWAF(first, "standard", "")
	if err != nil {
		t.Fatal(err)
	}
	(&siteHandler{waf: waf}).close()
	(&siteHandler{waf: waf}).close()
	later, err := buildSiteWAF(first, "standard", "")
	if err != nil {
		t.Fatal(err)
	}
	for name, w := range map[string]coraza.WAF{"shared": waf, "built later": later} {
		for _, c := range readCorpus(t, "attack_requests.txt")[:40] {
			if res := serveCoraza(w, okOrigin(), httptest.NewRecorder(), c.build(t), "attack"); !res.Blocked {
				t.Errorf("%s: passed: %s", name, c.line)
			}
		}
		honest := corpusRequest{method: "GET", path: "/siswa", kind: "query", data: `{"nama":"Rizky Ramadhan"}`}
		if res := serveCoraza(w, okOrigin(), httptest.NewRecorder(), honest.build(t), "honest"); res.Blocked {
			t.Errorf("%s: refused an honest request, rule %s", name, res.RuleID)
		}
	}
}

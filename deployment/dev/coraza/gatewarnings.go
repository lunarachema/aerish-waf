package main

import "fmt"

// gateWarning names a setting of the owner's rules that will not work as written.
type gateWarning struct{ Field, Message string }

// reportFunc receives what a compile step had to leave out or change.
type reportFunc func(field, message string)

func ignoreReport(string, string) {}

func (report reportFunc) at(prefix string, index int, field string) func(message string) {
	return func(message string) { report(fmt.Sprintf("%s[%d].%s", prefix, index, field), message) }
}

// gateWarnings lists everything in a site's own rules that would silently not work.
// It uses the same compile steps as the running engine, so the two cannot disagree.
func gateWarnings(s site) []gateWarning {
	var out []gateWarning
	report := func(field, message string) { out = append(out, gateWarning{field, message}) }
	compilePathRulesWith(s.PathRules, report)
	compileBypassWith(s.BypassRules, report)
	compilePolicyWith(s, report)
	newLimiter(s, nil, report)
	compileRateRules(s, nil, report)
	parseNetsWith(s.VpnBlock.ExtraCIDRs, "vpn_block.extra_cidrs", report)
	compileAPISecurity(s.ApiSecurity, report)
	compileBodyLimit(s.BodyLimit, 0, report)
	compileExceptions(s, report)
	compileDLP(s.Dlp, resolvedSiteEngine(s, ""), report)
	compileUploadCheck(s.UploadCheck, resolvedSiteEngine(s, ""), report)
	compileMaintenance(s.Maintenance, report)
	compileCache(s, newAnswerCache(responseCacheBytes()), report)
	compileWebSocket(s.WebSocket, resolvedSiteEngine(s, ""), report)
	s.Sticky.check(func(message string) { report("sticky.mode", message) })
	routeWarnings(s.Routes, report)
	wordWarnings(s, report)
	return out
}

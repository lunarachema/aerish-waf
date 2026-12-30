package main

// path_rules[]: block a path, or open it only for some addresses.
//
// The first rule that matches decides. The rules are checked for every way the origin may
// read the path (requestpath.go), and one refusal is enough.

import (
	"net"
	"net/http"
	"strings"
)

type pathRule struct {
	Match   string   `json:"match"`   // exact | prefix | regex; missing = prefix
	Path    string   `json:"path"`    // a path, or an RE2 expression
	Action  string   `json:"action"`  // block | allow_only_ips
	IPs     []string `json:"ips"`     // for allow_only_ips
	Methods []string `json:"methods"` // empty = every method
}

type compiledPathRule struct {
	path    pathMatcher
	block   bool
	methods map[string]bool // nil = every method
	allow   []*net.IPNet
}

type compiledPathRules struct{ rules []compiledPathRule }

func compilePathRules(rules []pathRule) *compiledPathRules {
	return compilePathRulesWith(rules, ignoreReport)
}

// compilePathRulesWith leaves out rules that cannot work and reports them. nil = no rules.
func compilePathRulesWith(rules []pathRule, report reportFunc) *compiledPathRules {
	c := &compiledPathRules{}
	for i, r := range rules {
		m, problem := newPathMatcher(r.Match, r.Path, true)
		if problem != "" {
			report.at("path_rules", i, "path")(problem + " This rule does nothing.")
			continue
		}
		cr := compiledPathRule{path: m, block: true, methods: methodSet(r.Methods)}
		if strings.EqualFold(strings.TrimSpace(r.Action), "allow_only_ips") {
			cr.block = false
			cr.allow = parseNetsWith(r.IPs, "path_rules["+itoa(i)+"].ips", report)
			if len(cr.allow) == 0 {
				report.at("path_rules", i, "ips")("No usable address: this path is closed for everybody.")
			}
		}
		c.rules = append(c.rules, cr)
	}
	if len(c.rules) == 0 {
		return nil
	}
	return c
}

func methodSet(methods []string) map[string]bool {
	var set map[string]bool
	for _, raw := range methods {
		if m := strings.ToUpper(strings.TrimSpace(raw)); m != "" {
			if set == nil {
				set = make(map[string]bool)
			}
			set[m] = true
		}
	}
	return set
}

// check reports whether the path rules refuse the request. Certificate validation
// (ACME) must work on a site whatever its rules say.
func (c *compiledPathRules) check(r *http.Request, clientIP net.IP) (blocked bool, status int, reason string) {
	if c == nil || strings.HasPrefix(r.URL.Path, acmeChallengePrefix) {
		return false, 0, ""
	}
	methods := methodReadings(r)
	for _, path := range withoutScript(pathReadings(r)) {
		for _, method := range methods {
			if reason := c.refusal(path, method, clientIP); reason != "" {
				return true, http.StatusForbidden, reason
			}
		}
	}
	return false, 0, ""
}

func (c *compiledPathRules) refusal(path, method string, clientIP net.IP) string {
	for i := range c.rules {
		cr := &c.rules[i]
		if !cr.path.matches(path) {
			continue
		}
		inScope := cr.methods == nil || cr.methods[method]
		switch {
		case cr.block && inScope:
			return "path_rule block " + cr.path.String()
		case cr.block:
			return ""
		case !inScope:
			return "path_rule allow_only_ips " + cr.path.String() + " method not permitted"
		case !matchNet(cr.allow, clientIP):
			return "path_rule allow_only_ips " + cr.path.String() + " address not listed"
		}
		return ""
	}
	return ""
}

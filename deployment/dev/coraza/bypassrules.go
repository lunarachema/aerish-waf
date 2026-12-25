package main

// bypass_rules[]: skip attack inspection and the browser check for a path, for example a
// webhook that trips a rule. Address, country, rate, path and custom rules still apply.
//
// A bypass opens a hole on purpose, so it must not cover more than written: whole path
// segments, case as written, and never a path that an origin could read as another page.

import (
	"net"
	"net/http"
	"strings"
	"time"
)

type bypassRule struct {
	Match     string   `json:"match"`      // exact | prefix | regex; missing = prefix
	Path      string   `json:"path"`       // a path, or an RE2 expression
	ExpiresAt string   `json:"expires_at"` // RFC 3339; empty = never
	Reason    string   `json:"reason"`     // for the history only
	SourceIPs []string `json:"source_ips"` // empty = everybody
}

type compiledBypassRule struct {
	path    pathMatcher
	expires time.Time // zero = never
	sources []*net.IPNet
}

type compiledBypass struct{ rules []compiledBypassRule }

func compileBypass(rules []bypassRule) *compiledBypass { return compileBypassWith(rules, ignoreReport) }

// compileBypassWith leaves out rules that cannot be read exactly: in doubt no bypass.
// Expired rules stay in the file for the history and are not reported.
func compileBypassWith(rules []bypassRule, report reportFunc) *compiledBypass {
	c := &compiledBypass{}
	for i, r := range rules {
		m, problem := newPathMatcher(r.Match, r.Path, false)
		if problem != "" {
			report.at("bypass_rules", i, "path")(problem + " This bypass does nothing.")
			continue
		}
		cr := compiledBypassRule{path: m, sources: parseNetsWith(r.SourceIPs, "bypass_rules["+itoa(i)+"].source_ips", report)}
		if len(cr.sources) == 0 && hasText(r.SourceIPs) {
			report.at("bypass_rules", i, "source_ips")("No usable address. This bypass does nothing.")
			continue
		}
		if at := strings.TrimSpace(r.ExpiresAt); at != "" {
			t, err := time.Parse(time.RFC3339, at)
			if err != nil {
				report.at("bypass_rules", i, "expires_at")("Not a date and time. This bypass does nothing.")
				continue
			}
			cr.expires = t
		}
		c.rules = append(c.rules, cr)
	}
	if len(c.rules) == 0 {
		return nil
	}
	return c
}

// shouldBypass reports whether an active rule covers this request.
func (c *compiledBypass) shouldBypass(r *http.Request, clientIP net.IP) bool {
	if c == nil {
		return false
	}
	path, ok := unambiguousPath(r)
	if !ok {
		return false
	}
	now := time.Now()
	for i := range c.rules {
		cr := &c.rules[i]
		if !cr.expires.IsZero() && !cr.expires.After(now) {
			continue
		}
		if len(cr.sources) > 0 && !matchNet(cr.sources, clientIP) {
			continue
		}
		if cr.path.matches(path) {
			return true
		}
	}
	return false
}

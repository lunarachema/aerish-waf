// Aerish WAF - Coraza data plane: protection{} category toggles.
//
// The Console exposes a customer-facing "Managed WAF" group as a handful of
// coarse booleans (protection { sqli, xss, rce, fileinclusion, protocol,
// scanner, ... }) instead of hundreds of individual CRS rule-ID checkboxes
// (see docs/05-policy-engine.md 5.3 "Protection Groups"). When a category is
// turned OFF the nginx/ModSecurity path drops the matching CRS rule group for
// that site ("protections.<x> = false -> hapus/skip kategori rule terkait";
// 05-policy-engine.md 5.4). This file gives the Coraza path the SAME behaviour
// so a site behaves identically on either data plane, from the SAME sites.json.
//
// HOW A CATEGORY IS DISABLED
// --------------------------
// CRS annotates every attack rule with an "attack-<class>" tag (attack-sqli,
// attack-xss, attack-rce, attack-lfi, attack-rfi, attack-protocol, ...). Coraza
// removes an entire tagged group with `SecRuleRemoveByTag <tag>`. So disabling a
// category == emitting one SecRuleRemoveByTag per CRS tag that category owns.
//
// This is emitted AFTER the CRS include (buildSiteWAF appends
// protectionDirectives(s.Protection) after `Include @owasp_crs/*.conf`) because
// SecRuleRemoveByTag only removes rules that are ALREADY registered - running it
// before the include would silently no-op. It mirrors how buildSiteWAF already
// places per-site SecRuleRemoveById exceptions after the CRS include.
//
// IMPORTANT - EXACT-MATCH SEMANTICS (verified against coraza v3.9.0)
// ------------------------------------------------------------------
// Coraza's SecRuleRemoveByTag -> RuleGroup.DeleteByTag uses utils.InSlice, i.e.
// CASE-SENSITIVE STRING EQUALITY against each of a rule's tags (NOT substring or
// regex). Consequently a single "attack-injection" would NOT remove the rules
// tagged "attack-injection-php" / "attack-injection-generic" /
// "attack-injection-java" - each concrete tag variant must be emitted verbatim.
// The mapping below therefore lists every exact CRS tag a category covers.
//
// DEFAULT / FAIL-SAFE POSTURE
// ---------------------------
// The zero value of protectionCfg is ALL-FALSE, which we deliberately interpret
// as "all protections ON" so an absent/empty `protection` object (the common
// case - most sites never touch these toggles) keeps FULL CRS coverage and emits
// NOTHING. A category is only disabled when its field is EXPLICITLY set to false
// via the *bool pointers, so "not configured" can never silently strip rules.
package main

// protectionCfg is the per-site "Managed WAF" category toggle block. It maps to
// sites.json `protection { ... }`. Every field is a *bool so the three states are
// distinguishable: nil = "not configured" (protection ON, the safe default),
// &true = explicitly ON, &false = explicitly OFF (strip that category's rules).
// Using a plain bool would make the zero value (false) indistinguishable from an
// operator deliberately disabling a category, which would strip rules from every
// site that never set the field - exactly the footgun we avoid here.
type protectionCfg struct {
	SQLi          *bool `json:"sqli"`          // OWASP CRS 942xxx - SQL injection
	XSS           *bool `json:"xss"`           // OWASP CRS 941xxx - cross-site scripting
	RCE           *bool `json:"rce"`           // OWASP CRS 932xxx - remote command execution
	FileInclusion *bool `json:"fileinclusion"` // OWASP CRS 930/931xxx - LFI + RFI (path traversal / remote include)
	Protocol      *bool `json:"protocol"`      // OWASP CRS 920/921xxx - protocol enforcement/attack
	Scanner       *bool `json:"scanner"`       // OWASP CRS 913xxx - security scanner / bot reputation
	Injection     *bool `json:"injection"`     // OWASP CRS 933/934/944xxx - PHP/Node/Java code injection
	SSRF          *bool `json:"ssrf"`          // OWASP CRS 934xxx - server-side request forgery
	Session       *bool `json:"session"`       // OWASP CRS 943xxx - session fixation
	Disclosure    *bool `json:"disclosure"`    // RESPONSE 951-954xxx - data/error leakage
}

// protectionTags maps each category to the EXACT CRS attack tag(s) it disables.
// Each entry produces one `SecRuleRemoveByTag <tag>` line when the category is
// OFF. The tag strings are verified byte-for-byte against the vendored
// rule files in crs/rules (grep 'tag:.attack-...'); do not "simplify"
// them to a shorter prefix - DeleteByTag is exact-match, so e.g. a lone
// "attack-injection" removes nothing (CRS only uses the *-php/*-generic/*-java
// variants), and "attack-reputation" would NOT remove the scanner rules (they
// are tagged "attack-reputation-scanner"). Order is deterministic for stable,
// diff-friendly output.
//
// Category -> CRS tag(s):
//
//	sqli          -> attack-sqli                         (942xxx)
//	                 attack-injection-nosql              (our 10044)
//	xss           -> attack-xss                          (941xxx)
//	rce           -> attack-rce                          (932xxx)
//	fileinclusion -> attack-lfi, attack-rfi              (930xxx + 931xxx)
//	protocol      -> attack-protocol                     (920xxx/921xxx)
//	scanner       -> attack-reputation-scanner           (913xxx)
//	injection     -> attack-injection-php,               (933xxx)
//	                 attack-injection-generic,           (934xxx generic)
//	                 attack-injection-java               (944xxx)
//	ssrf          -> attack-ssrf                         (934xxx SSRF)
//	session       -> attack-fixation                     (943xxx)
//	disclosure    -> attack-disclosure                   (95xxxx response leakage)
var protectionTags = []struct {
	name string
	get  func(protectionCfg) *bool
	tags []string
}{
	{"sqli", func(p protectionCfg) *bool { return p.SQLi }, []string{"attack-sqli", "attack-injection-nosql"}},
	{"xss", func(p protectionCfg) *bool { return p.XSS }, []string{"attack-xss"}},
	{"rce", func(p protectionCfg) *bool { return p.RCE }, []string{"attack-rce"}},
	{"fileinclusion", func(p protectionCfg) *bool { return p.FileInclusion }, []string{"attack-lfi", "attack-rfi"}},
	{"protocol", func(p protectionCfg) *bool { return p.Protocol }, []string{"attack-protocol"}},
	{"scanner", func(p protectionCfg) *bool { return p.Scanner }, []string{"attack-reputation-scanner"}},
	{"injection", func(p protectionCfg) *bool { return p.Injection }, []string{"attack-injection-php", "attack-injection-generic", "attack-injection-java"}},
	{"ssrf", func(p protectionCfg) *bool { return p.SSRF }, []string{"attack-ssrf"}},
	{"session", func(p protectionCfg) *bool { return p.Session }, []string{"attack-fixation"}},
	{"disclosure", func(p protectionCfg) *bool { return p.Disclosure }, []string{"attack-disclosure"}},
}

// protectionDirectives emits `SecRuleRemoveByTag <tag>` for every DISABLED
// category. It returns nil when nothing is disabled (the default / all-ON case),
// so the common site pays zero cost and buildSiteWAF appends an empty slice.
//
// A category is treated as disabled ONLY when its *bool is non-nil AND false: an
// absent field (nil) or an explicit true leaves that category's CRS rules fully
// intact. The integrator appends the result to the site's directive slice right
// after `Include @owasp_crs/*.conf` (see the integration notes).
func protectionDirectives(p protectionCfg) []string {
	var out []string
	for _, c := range protectionTags {
		if b := c.get(p); b != nil && !*b {
			// One comment + one removal line per tag keeps the generated SecLang
			// self-documenting (which toggle stripped which group) for audits.
			out = append(out, "# Aerish protection: "+c.name+" disabled -> remove CRS group")
			for _, tag := range c.tags {
				out = append(out, "SecRuleRemoveByTag "+tag)
			}
		}
	}
	return out
}

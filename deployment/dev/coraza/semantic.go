// Aerish WAF - Coraza data plane: the per-site `semantic` toggle.
//
// The Aerish SEMANTIC detection layer (libinjection SQLi/XSS, rule IDs 10100-10199)
// is loaded VERBATIM from aerish-semantic-include.conf via rules.go (AERISH_RULES_DIR),
// the same file the nginx+ModSecurity data plane uses - that shared source of truth is
// what keeps the two data planes at DECISION PARITY for the shadow diff.
//
// This file no longer emits the rules itself (an earlier build baked a Go re-translation
// in here; we deliberately dropped it so there is exactly ONE source of those rules and
// no risk of double-registering ids 10100-10199). All that remains is the Console's
// per-site `semantic { enabled }` switch: buildSiteWAF appends `SecRuleRemoveByTag
// aerish-semantic` when a site turns the layer off (the rules ARE registered in that
// site's own engine by rules.go, so removing them by tag is valid here).
package main

// semanticCfg is the Console `semantic` sub-object of a site.
//
//	semantic = { enabled: bool }   // default TRUE (protection on unless turned off)
//
// Enabled is a *bool ON PURPOSE. A plain bool cannot tell "operator set it to false"
// apart from "the key was absent in sites.json" - both decode to the zero value false,
// which would silently DISABLE the layer for every legacy site record that predates this
// field. With a pointer, absent/null => nil, and on() resolves nil to the default-ON.
type semanticCfg struct {
	Enabled *bool `json:"enabled"`
}

// on resolves the default-ON semantics: absent (nil) => true, else the set value.
// Safe on the zero value (semanticCfg{}), which is exactly what a site record with no
// `semantic` key unmarshals to, so unconfigured sites keep the protection.
func (c semanticCfg) on() bool {
	return c.Enabled == nil || *c.Enabled
}

// The switch `semantic { enabled }` of a site: libinjection for SQL injection and XSS.
//
// The rules themselves (10100 to 10199) are in aerish-semantic-include.conf (rules.go). A site
// that turns the layer off gets `SecRuleRemoveByTag aerish-semantic` behind them (directives.go).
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

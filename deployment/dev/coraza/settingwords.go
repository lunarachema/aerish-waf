package main

// Settings that are one of a few words. With another one the site does something else than its
// file says: "deny" for a country refuses nobody, only "block" does. The settings with a compile
// step of their own report that there (uploadcheck.go, graphql.go and others).

import (
	"slices"
	"strings"
)

func saysWord(given, word string) bool { return strings.EqualFold(strings.TrimSpace(given), word) }

// wordWarnings names every word that the engine does not know, and what happens instead.
func wordWarnings(s site, report reportFunc) {
	at := func(field, given, instead string, known ...string) {
		if strings.TrimSpace(given) != "" && !slices.ContainsFunc(known, func(word string) bool { return saysWord(given, word) }) {
			report(field, "Unknown value: "+cutText(given, 60)+". "+instead)
		}
	}
	at("mode", s.Mode, "The site is protected as with block.", "off", "monitor", "block")
	at("policy", s.Policy, "It counts as missing.", "basic", "standard", "strict")
	at("tls_min", s.TLSMin, "TLS 1.2 is the oldest version.", "1.1", "1.2", "1.3")
	at("origin_options.host_header", s.OriginOptions.HostHeader, "It counts as missing.", "site", "origin")
	at("geo_block.mode", s.GeoBlock.Mode, "Nobody is refused because of his country.", "off", "block", "allow")
	at("geo_block.unknown", s.GeoBlock.Unknown, "It counts as missing.", "block", "allow")
	if s.VpnBlock.Enabled {
		at("vpn_block.level", s.VpnBlock.Level, "Networks of data centres are not refused.", "standard", "strict")
	}
	if s.Dlp.Enabled {
		at("dlp.mode", s.Dlp.Mode, "Nothing is blocked or masked, only recorded.", "monitor", "block", "redact", "mask")
	}
	if s.Mtls.Enabled {
		at("mtls.mode", s.Mtls.Mode, "Every visitor needs a certificate.", "optional", "require")
	}
	for i, r := range s.PathRules {
		at("path_rules["+itoa(i)+"].action", r.Action, "The path is closed for everybody.", "block", "allow_only_ips")
	}
	for i, r := range s.RateRules {
		at("rate_rules["+itoa(i)+"].action", r.Action, "The limit refuses visitors, as with block.", "block", "monitor")
	}
}

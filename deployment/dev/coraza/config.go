package main

// Site configuration as the Console writes it (sites.json), and small helpers.

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"
)

// ---- Console schema (subset we consume; JSON tags match sites.json) ----------

type origin struct {
	Scheme   string `json:"scheme"`
	Host     string `json:"host"`
	Port     string `json:"port"`
	Addr     string `json:"addr"`
	Weight   int    `json:"weight"`    // share of the traffic; below 1 counts as 1
	IsBackup bool   `json:"is_backup"` // used only while every other origin is down
}

type site struct {
	Domain         string            `json:"domain"`
	Aliases        []string          `json:"aliases"`       // further names; "*.a.test" covers exactly one label
	WildcardDeep   bool              `json:"wildcard_deep"` // "*.a.test" of this site also covers x.y.a.test (Gateway API)
	TLS            string            `json:"tls"`           // off | custom | auto; only used by validation
	Origins        []origin          `json:"origins"`
	Routes         []siteRoute       `json:"routes"`         // other origins for some paths (routes.go)
	OriginOptions  originOptions     `json:"origin_options"` // timeouts, Host and TLS towards the origins (upstream.go)
	HealthCheck    originHealthCheck `json:"health_check"`   // background checks of the origins (origins.go)
	Sticky         stickyCfg         `json:"sticky"`         // a visitor stays with one origin (sticky.go)
	Maintenance    maintenanceCfg    `json:"maintenance"`    // 503 for everybody but a few addresses (maintenance.go)
	Compression    compressionCfg    `json:"compression"`    // gzip for what the origin sends unpacked (compress.go)
	Cache          cacheCfg          `json:"cache"`          // answers for everybody are kept in memory (cache.go)
	Policy         string            `json:"policy"`         // basic | standard | strict
	Mode           string            `json:"mode"`           // off | monitor | block
	RuleExceptions []ruleException   `json:"rule_exceptions"`
	// CRSAllowedMethods overrides the CRS method allowlist (tx.allowed_methods, read by
	// rule 911100) for THIS host. Empty = defaultCRSAllowedMethods. Not to be confused
	// with api_security.allowed_methods, which is a separate pre-WAF positive gate.
	CRSAllowedMethods []string `json:"crs_allowed_methods"`
	// Pre-WAF policy layers (policy.go).
	AccessRules accessRules  `json:"access_rules"`
	RateLimit   rateLimitCfg `json:"rate_limit"`
	RateRules   []rateRule   `json:"rate_rules"` // limits for single pages (raterules.go)
	BotBlock    botBlockCfg  `json:"bot_block"`
	CustomRules []customRule `json:"custom_rules"`
	GeoBlock    geoBlockCfg  `json:"geo_block"`
	VpnBlock    vpnBlockCfg  `json:"vpn_block"`
	Dlp         dlpCfg       `json:"dlp"`
	// Ported ruleset/response-header layers (types defined in the feature files;
	// we only add the fields here so buildSiteWAF / the "/" handler can read them).
	Semantic        semanticCfg        `json:"semantic"`         // libinjection SQLi/XSS deny-early (semantic.go)
	Protection      protectionCfg      `json:"protection"`       // per-category CRS group toggles (protection.go)
	SecurityHeaders securityHeadersCfg `json:"security_headers"` // baseline + per-site response headers (secheaders.go)
	// ---- Phase-2 ported layers (types defined in the feature files) --------------
	PathRules   []pathRule           `json:"path_rules"`         // per-path block / allow_only_ips pre-WAF check (pathrules.go)
	BypassRules []bypassRule         `json:"bypass_rules"`       // per-path WAF-off escape hatch (bypassrules.go)
	ApiSecurity apiSecurityCfg       `json:"api_security"`       // what the API accepts (apisec.go)
	ConnLimit   int                  `json:"conn_limit"`         // per-IP concurrent-connection cap (0=off) -> 429 (connlimit.go)
	BodyLimit   bodyLimitCfg         `json:"body_limit"`         // request body size -> 413 (bodylimit.go)
	Redirect    bool                 `json:"redirect"`           // HTTP->HTTPS 301 on the plaintext :8080 path (tls.go)
	TLSMin      string               `json:"tls_min"`            // "1.1"|"1.2"|"1.3" per-site min TLS version (tls.go)
	Mtls        siteMTLS             `json:"mtls"`               // per-site mTLS from sites.json (clientcert.go)
	Challenge   challengeCfg         `json:"challenge"`          // browser check (challenge.go)
	UploadCheck uploadCheckCfg       `json:"upload_check"`       // is a file what its name says? (uploadcheck.go)
	Dynamic     dynamicProtectionCfg `json:"dynamic_protection"` // inject /__aerish/cdp.js into HTML (client_protection.go)
	WebSocket   websocketCfg         `json:"websocket"`          // inspection of the messages that visitors send (websocket.go)
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

// siteEntry is one element of sites.json. A site that cannot be decoded must not take
// the others down, so it carries its error instead.
type siteEntry struct {
	site    site
	raw     json.RawMessage // as it was read
	err     error
	ingress bool // from the ingress controller (ingress.go), not from the Console
	taken   bool // an ingress site whose name belongs to a site of the Console
}

func (s siteEntry) domain() string { return hostOnly(s.site.Domain) }

// decodeSites reads the content of sites.json. The error is about the file as a whole.
func decodeSites(b []byte) ([]siteEntry, error) {
	var raw []json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, errors.New("expected a list of sites")
	}
	entries := make([]siteEntry, len(raw))
	for i, item := range raw {
		if err := json.Unmarshal(item, &entries[i].site); err != nil {
			var name struct {
				Domain  string   `json:"domain"`
				Aliases []string `json:"aliases"`
				Deep    bool     `json:"wildcard_deep"`
			}
			_ = json.Unmarshal(item, &name)
			entries[i] = siteEntry{site: site{Domain: name.Domain, Aliases: name.Aliases, WildcardDeep: name.Deep}, err: err}
		}
		entries[i].raw = item
	}
	// ["a.test"] or a list of something else. An empty list has a meaning: there are no sites.
	if len(entries) > 0 && !slices.ContainsFunc(entries, func(e siteEntry) bool { return e.domain() != "" }) {
		return nil, errors.New("no entry of the list is a site with a domain")
	}
	return entries, nil
}

func readSites(path string) ([]byte, []siteEntry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	entries, err := decodeSites(b)
	return b, entries, err
}

// hostOnly turns a Host header or a configured name into the form the routing table
// uses: lower case, without port, trailing dot or IPv6 brackets.
func hostOnly(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if strings.HasPrefix(h, "[") {
		end := strings.IndexByte(h, ']')
		if end < 0 {
			return ""
		}
		return h[1:end]
	}
	// More than one colon is an IPv6 address without brackets, which has no port.
	if name, _, ok := strings.Cut(h, ":"); ok && strings.Count(h, ":") == 1 {
		h = name
	}
	return strings.TrimSuffix(h, ".")
}

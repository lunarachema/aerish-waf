package main

// The owner's address lists, the bad-bot check and custom rules ("virtual patches").
//
// allow_ips means "only these addresses may open the site". It does not switch off any
// other protection for them.
//
// trusted_ips are known visitors, such as the office or a payment provider. Countries, VPN
// lists, public attacker lists, automatic bans, the bad-bot check, rate limits and the
// browser check do not concern them, and they get in although allow_ips does not name them.
// Attacks from them are still inspected, and every block list of the owner is stronger.

import (
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

type accessRules struct {
	AllowIPs []string `json:"allow_ips"`
	BlockIPs []string `json:"block_ips"`
	// Coraza only; see the top of this file.
	TrustedIPs []string `json:"trusted_ips"`
}

type botBlockCfg struct {
	Enabled      bool `json:"enabled"`
	BlockEmptyUA bool `json:"block_empty_ua"`
}

type customRule struct {
	Field       string `json:"field"` // uri | method | ip | arg | header | cookie
	Op          string `json:"op"`    // equals | regex | regex_i
	Value       string `json:"value"`
	Name        string `json:"name"` // of the arg, header or cookie
	Description string `json:"description"`
}

// refusal is why a layer does not let a request pass; nil = it may continue.
type refusal struct {
	status     int
	threat     string
	ruleID     string
	reason     string
	retryAfter int // seconds, for 429
}

func refuse(threat, reason string) *refusal {
	return &refusal{status: http.StatusForbidden, threat: threat, reason: reason}
}

// badUARe lists attack tools, not general clients such as curl. Keep it the same as
// deployment/local/waf/aerish-bot-include.conf.
var badUARe = regexp.MustCompile(`(?i)(sqlmap|nikto|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|ffuf|feroxbuster|wpscan|acunetix|nessus|openvas|nexpose|arachni|w3af|skipfish|hydra|medusa|jaeles|whatweb|wfuzz|xsser|commix|netsparker|qualys|zmeu|dominomap)`)

type compiledPolicy struct {
	block  *cidrSet
	allow  *cidrSet
	trust  *cidrSet
	limits bool // allow_ips has entries: everybody else is refused
	bot    botBlockCfg
	custom []compiledCustomRule
}

func parseNets(list []string) []*net.IPNet { return parseNetsWith(list, "", ignoreReport) }

// parseNetsWith reads addresses and CIDR ranges and reports entries that are neither.
func parseNetsWith(list []string, field string, report reportFunc) []*net.IPNet {
	var out []*net.IPNet
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(len(ip)*8, len(ip)*8)})
		} else if _, n, err := net.ParseCIDR(s); err == nil {
			out = append(out, n)
		} else {
			report(field, "Not an IP address or range, ignored: "+s)
		}
	}
	return out
}

func hasText(list []string) bool { return strings.TrimSpace(strings.Join(list, "")) != "" }

func itoa(n int) string { return strconv.Itoa(n) }

func matchNet(nets []*net.IPNet, ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func compilePolicy(s site) *compiledPolicy { return compilePolicyWith(s, ignoreReport) }

func compilePolicyWith(s site, report reportFunc) *compiledPolicy {
	p := &compiledPolicy{
		block:  newCIDRSet(parseNetsWith(s.AccessRules.BlockIPs, "access_rules.block_ips", report)),
		allow:  newCIDRSet(parseNetsWith(s.AccessRules.AllowIPs, "access_rules.allow_ips", report)),
		trust:  newCIDRSet(parseNetsWith(s.AccessRules.TrustedIPs, "access_rules.trusted_ips", report)),
		limits: hasText(s.AccessRules.AllowIPs),
		bot:    s.BotBlock,
		custom: compileCustomRules(s.CustomRules, report),
	}
	if p.limits && p.allow.size() == 0 {
		// Before, a list without one usable entry was ignored and the site stayed open.
		p.limits = false
		report("access_rules.allow_ips", "No usable address in the list, so the site is open for everybody.")
	}
	return p
}

func (p *compiledPolicy) trusts(ip net.IP) bool { return p.trust.contains(ip) }

func (p *compiledPolicy) check(r *http.Request, ip net.IP) *refusal {
	if p.block.contains(ip) {
		return refuse("ip_block", "on the site's block list")
	}
	trusted := p.trusts(ip)
	if p.limits && !trusted && !p.allow.contains(ip) {
		return refuse("ip_block", "not in the site's allow list")
	}
	if p.bot.Enabled && !trusted {
		agent := strings.Join(r.Header.Values("User-Agent"), " ")
		if p.bot.BlockEmptyUA && strings.TrimSpace(agent) == "" {
			return refuse("bot", "no user agent")
		}
		if tool := badUARe.FindString(agent); tool != "" {
			return refuse("bot", "user agent of the tool "+strings.ToLower(tool))
		}
	}
	// Certificate validation must work whatever the rules say.
	if len(p.custom) > 0 && !strings.HasPrefix(r.URL.Path, acmeChallengePrefix) {
		for i := range p.custom {
			if p.custom[i].matches(r, ip) {
				return refuse("custom_rule", p.custom[i].String())
			}
		}
	}
	return nil
}

// ---- Custom rules ----------------------------------------------------------------

type compiledCustomRule struct {
	field, op, value, name, desc string
	re                           *regexp.Regexp
}

func (cr *compiledCustomRule) String() string {
	s := cr.field
	if cr.name != "" {
		s += " " + cr.name
	}
	s += " " + cr.op + " " + cr.value
	if cr.desc != "" {
		s += " (" + cr.desc + ")"
	}
	return s
}

// compileCustomRules leaves out rules that cannot work and reports them.
func compileCustomRules(rules []customRule, report reportFunc) []compiledCustomRule {
	var out []compiledCustomRule
	for i, r := range rules {
		cr := compiledCustomRule{
			field: strings.ToLower(strings.TrimSpace(r.Field)), op: strings.ToLower(strings.TrimSpace(r.Op)),
			value: r.Value, name: strings.TrimSpace(r.Name), desc: r.Description,
		}
		switch cr.field {
		case "uri", "method", "ip":
			cr.name = ""
		case "arg", "header", "cookie":
			if cr.name == "" {
				report.at("custom_rules", i, "name")("The name is missing. This rule does nothing.")
				continue
			}
		default:
			report.at("custom_rules", i, "field")("Unknown field: " + r.Field + ". This rule does nothing.")
			continue
		}
		expr := cr.value
		switch cr.op {
		case "equals":
			out = append(out, cr)
			continue
		case "regex_i":
			expr = "(?i)" + expr
		case "regex":
		default:
			report.at("custom_rules", i, "op")("Unknown comparison: " + r.Op + ". This rule does nothing.")
			continue
		}
		var err error
		if cr.re, err = regexp.Compile(expr); err != nil {
			report.at("custom_rules", i, "value")("The expression does not work: " + err.Error() + ". This rule does nothing.")
			continue
		}
		out = append(out, cr)
	}
	return out
}

func (cr *compiledCustomRule) matches(r *http.Request, ip net.IP) bool {
	for _, value := range cr.readings(r, ip) {
		if cr.re != nil && cr.re.MatchString(value) || cr.re == nil && value == cr.value {
			return true
		}
	}
	return false
}

// readings lists every value an application may see. Something that is missing counts as
// one empty value, so "header X-Token equals (nothing)" can find requests without it.
func (cr *compiledCustomRule) readings(r *http.Request, ip net.IP) []string {
	var out []string
	switch cr.field {
	case "uri":
		return uriReadings(r)
	case "method":
		return methodReadings(r)
	case "ip":
		if ip == nil {
			return []string{""}
		}
		return []string{ip.String()}
	case "arg":
		out = withDecoded(queryValues(r.URL.RawQuery, func(name string) bool { return name == cr.name }))
	case "header":
		out = r.Header.Values(cr.name)
		if strings.EqualFold(cr.name, "Host") {
			out = []string{r.Host} // net/http takes it out of the headers
		}
	case "cookie":
		out = withDecoded(cookieValues(r, func(name string) bool { return name == cr.name }))
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}

// uriReadings: path and query as sent, decoded, and with the path as an origin may
// resolve it.
func uriReadings(r *http.Request) []string {
	query := ""
	if r.URL.RawQuery != "" {
		query = "?" + r.URL.RawQuery
	}
	decoded := decodeFully(query)
	out := []string{r.URL.RequestURI()}
	for _, path := range pathReadings(r) {
		out = append(out, path+query)
		if decoded != query {
			out = append(out, path+decoded)
		}
	}
	return out
}

// queryValues returns the values of the matching names in a query string or form body.
// Both "&" and ";" separate pairs, because some applications read it that way; a value
// with ";" inside is returned whole as well.
func queryValues(raw string, match func(name string) bool) []string {
	var out []string
	for _, pair := range strings.Split(raw, "&") {
		name, value, _ := strings.Cut(pair, "=")
		if match(argName(name)) {
			out = append(out, decodePercent(value, true))
		}
		if !strings.Contains(pair, ";") {
			continue
		}
		for _, part := range strings.Split(pair, ";") {
			if name, value, _ := strings.Cut(part, "="); match(argName(name)) {
				out = append(out, decodePercent(value, true))
			}
		}
	}
	return out
}

// argName decodes a parameter name. PHP reads "id[]" and "id[x]" as the parameter "id".
func argName(raw string) string {
	name := strings.TrimLeft(decodePercent(raw, true), " ")
	if base, _, ok := strings.Cut(name, "["); ok && base != "" {
		return base
	}
	return name
}

func cookieValues(r *http.Request, match func(name string) bool) []string {
	var out []string
	for _, line := range r.Header.Values("Cookie") {
		for _, pair := range strings.Split(line, ";") {
			if name, value, _ := strings.Cut(strings.TrimSpace(pair), "="); match(strings.TrimSpace(name)) {
				out = append(out, strings.Trim(strings.TrimSpace(value), `"`))
			}
		}
	}
	return out
}

// withDecoded adds the fully decoded form of values that still contain escapes.
func withDecoded(values []string) []string {
	out := values
	for _, v := range values {
		if d := decodeFully(v); d != v {
			out = append(out, d)
		}
	}
	return out
}

func decodeFully(s string) string {
	for range maxPathDecodes {
		next := decodePercent(s, true)
		if next == s {
			break
		}
		s = next
	}
	return s
}

package main

// The owner's address lists and the bad-bot check. Custom rules are in customrules.go.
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
	AITraining   bool `json:"ai_training"` // refuse crawlers that collect training data (aicrawlers.go); needs no enabled
}

// refusal is why a layer does not let a request pass; nil = it may continue.
type refusal struct {
	status     int
	threat     string
	ruleID     string
	reason     string
	retryAfter int        // seconds, for 429
	busy       *busyError // not the request is the problem, but the load (overload.go)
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
	custom *customRules // nil = none (customrules.go)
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

func (p *compiledPolicy) checkAddress(ip net.IP) *refusal {
	if p.block.contains(ip) {
		return refuse("ip_block", "on the site's block list")
	}
	if p.limits && !p.trusts(ip) && !p.allow.contains(ip) {
		return refuse("ip_block", "not in the site's allow list")
	}
	return nil
}

func (p *compiledPolicy) check(r *http.Request, ip net.IP) *refusal {
	if no := p.checkAddress(ip); no != nil {
		return no
	}
	if (p.bot.Enabled || p.bot.AITraining) && !p.trusts(ip) {
		if no := p.checkAgent(r); no != nil {
			return no
		}
	}
	return p.custom.check(r, ip)
}

func (p *compiledPolicy) checkAgent(r *http.Request) *refusal {
	agent := strings.Join(r.Header.Values("User-Agent"), " ")
	if p.bot.AITraining {
		if no := aiCrawlerRefusal(r, agent); no != nil {
			return no
		}
	}
	if p.bot.Enabled {
		if p.bot.BlockEmptyUA && strings.TrimSpace(agent) == "" {
			return refuse("bot", "no user agent")
		}
		if tool := badUARe.FindString(agent); tool != "" {
			return refuse("bot", "user agent of the tool "+strings.ToLower(tool))
		}
	}
	return nil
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

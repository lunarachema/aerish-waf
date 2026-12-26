package main

// What an event says about an attack: the kind, the most telling rule and every rule that
// contributed. An anomaly score is made of many rules; naming one of them at random made
// SQL injections look like code execution.

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// tagThreats maps the tags of CRS and Aerish rules to the threat names of events.
var tagThreats = map[string]string{
	"attack-sqli": "sql_injection", "attack-xss": "xss", "attack-rce": "rce",
	"attack-lfi": "lfi", "attack-rfi": "rfi", "attack-ssrf": "ssrf",
	"attack-injection-php": "php", "attack-injection-java": "java",
	"attack-injection-generic": "injection", "attack-injection": "injection", "attack-xxe": "injection",
	"attack-protocol": "protocol", "attack-multipart-header": "protocol", "attack-deprecated-header": "protocol",
	"attack-fixation": "session_fixation", "attack-disclosure": "disclosure",
	"attack-reputation": "reputation", "attack-reputation-scanner": "scanner",
	"attack-file-upload": "upload", "attack-generic": "waf",
}

// nodeRules are the JavaScript rules among the CRS rules for generic attacks.
var nodeRules = map[int]bool{934100: true, 934101: true, 934130: true}

// errorPage is the CRS rule for an answer with status 5xx. The status of the event says that
// already, so this rule names an event only when nothing else was found.
const errorPage = "950100"

// unnamed: nothing was found so far that deserves to name the event.
func (ev *wafEvent) unnamed() bool { return ev.Action == "allowed" || ev.RuleID == errorPage }

// threatOf returns the kind of attack a rule looks for; attack is false for the rules
// that only prepare or count something and match on every request.
func threatOf(rule types.RuleMetadata) (threat string, attack bool) {
	if nodeRules[rule.ID()] {
		return "nodejs", true
	}
	for _, tag := range rule.Tags() {
		if threat := tagThreats[strings.ToLower(tag)]; threat != "" {
			return threat, true
		}
	}
	for _, tag := range rule.Tags() {
		if strings.HasPrefix(tag, "attack-") {
			return "waf", true
		}
	}
	return "", false
}

type ruleSummary struct {
	ruleID, threat, severity string
	where                    string // "942100 ARGS:q; 942190 ARGS:q"
	inAnswer                 bool   // nothing in the request matched, only rules about the answer
}

type attackMatch struct {
	types.MatchedRule
	threat string
}

// attackMatches leaves out rules without a message: CRS uses them for counting.
func attackMatches(rules []types.MatchedRule) []attackMatch {
	var out []attackMatch
	for _, m := range rules {
		threat, attack := threatOf(m.Rule())
		if attack && (strings.TrimSpace(m.Message()) != "" || strings.TrimSpace(m.Data()) != "") {
			out = append(out, attackMatch{m, threat})
		}
	}
	return out
}

func summarize(rules []types.MatchedRule) ruleSummary {
	matches := attackMatches(rules)
	if len(matches) == 0 {
		return ruleSummary{}
	}
	where := matchedVarNames(matches)
	if more := slices.DeleteFunc(slices.Clone(matches), func(m attackMatch) bool { return strconv.Itoa(m.Rule().ID()) == errorPage }); len(more) > 0 {
		matches = more
	}
	threat := mainThreat(matches)
	var best *attackMatch
	for i := range matches {
		if m := &matches[i]; m.threat == threat && (best == nil || ruleWeight(m) > ruleWeight(best)) {
			best = m
		}
	}
	return ruleSummary{
		ruleID: strconv.Itoa(best.Rule().ID()), threat: threat,
		severity: best.Rule().Severity().String(), where: where,
		// The same kind has rules about requests: the search for backups and admin pages.
		inAnswer: !slices.ContainsFunc(matches, func(m attackMatch) bool {
			return m.threat != "disclosure" || m.Rule().Phase() < types.PhaseResponseHeaders
		}),
	}
}

// sureRules understand SQL and HTML instead of looking for words, or know the addresses
// behind which clouds keep their secrets (934110).
var sureRules = map[int]bool{934110: true, 941100: true, 942100: true, 10110: true, 10120: true, 10130: true, 10132: true}

// ruleWeight says how telling a rule is. In CRS a small severity number is severe.
func ruleWeight(m *attackMatch) int {
	weight := max(1, 6-m.Rule().Severity().Int())
	if sureRules[m.Rule().ID()] {
		weight += 5
	}
	return weight
}

// mainThreat is the kind with the most and heaviest rules.
func mainThreat(matches []attackMatch) string {
	weights := map[string]int{}
	counted := map[int]bool{}
	for i := range matches {
		if m := &matches[i]; !counted[m.Rule().ID()] {
			counted[m.Rule().ID()] = true
			weights[m.threat] += ruleWeight(m)
		}
	}
	best := matches[0].threat // at equal weight the rule that matched first decides
	for i := range matches {
		if weights[matches[i].threat] > weights[best] {
			best = matches[i].threat
		}
	}
	return best
}

const (
	mostVarEntries = 60
	longestVarName = 64
)

// matchedVarNames lists which rule matched in which variable. Only names, never values:
// the list goes into logs. Names come from the visitor, so they are cut and cleaned.
func matchedVarNames(matches []attackMatch) string {
	seen := map[string]bool{}
	var out []string
	for _, m := range matches {
		var names []string
		for _, data := range m.MatchedDatas() {
			if data.Variable() == variables.TX || data.Variable() == variables.Unknown {
				continue // a counter of the rules, nothing the visitor sent
			}
			names = append(names, " "+varName(data))
		}
		if names == nil {
			names = []string{""}
		}
		sort.Strings(names) // Coraza returns them in random order
		for _, name := range names {
			entry := strconv.Itoa(m.Rule().ID()) + name
			if seen[entry] || name != "" && len(out) >= mostVarEntries {
				continue
			}
			seen[entry] = true
			out = append(out, entry)
		}
	}
	return strings.Join(out, "; ")
}

func varName(data types.MatchData) string {
	name := data.Variable().Name()
	if strings.HasPrefix(name, "ARGS") && !strings.HasSuffix(name, "NAMES") {
		name = "ARGS"
	}
	key := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == ';' {
			return -1
		}
		return r
	}, data.Key())
	if len(key) > longestVarName {
		key = key[:longestVarName]
	}
	if key == "" {
		return name
	}
	return name + ":" + key
}

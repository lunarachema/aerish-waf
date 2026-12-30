// Aerish WAF - Coraza data plane: whole-word variants of CRS 932235 / 932236.
//
// CRS 932235 (PL1) and 932236 (PL2), "Unix Command Injection (command without
// evasion)", look for a Unix command word after a shell separator (; | & ` $( newline
// = { ...) or a wrapper (env, eval, nohup, time, ...). 932236 also matches at the very
// START of a value. Most command alternatives have no right-hand word boundary, so in
// ordinary Indonesian school data:
//
//	"IPA" / "IPS"     -> `ip`     (subject codes, class names)
//	"Idris", "Ida"    -> `id`     (student names)
//	"Evaluasi ..."    -> `eval`   (quiz / material descriptions)
//	"Top Up Saldo"    -> `top`    "Ping Pong" -> `ping`    "LS" -> `ls`
//
// all block on a PL2 site, and with a newline or `=` in front they score on PL1 too.
// Excluding fields one at a time cannot keep up with free text.
//
// Fix: each stock rule is replaced by a variant derived from the embedded CRS text at
// startup (so a CRS upgrade keeps it in sync), with the same targets, actions, tags,
// paranoia level and anomaly score, and a changed regex:
//  1. the command word must END at a word boundary (crsWordEnd), and
//  2. for 932236 only, the `^(?:json\.)?` (start-of-value) alternative is dropped.
//
// Still detected: every command in shell context (`;id;`, `|id`, `$(id)`, "\nid",
// `nohup id`, `;cat /etc/hosts`, `;ip addr`). Given up: a value that is ONLY a bare
// command (`id`, `ls -la`), and a command glued to letters (`;idx`), which a shell
// would not run anyway. The PL1 RCE/LFI rules still catch the dangerous bare forms
// (932230/932250/932260, 930120 /etc/passwd).
//
// Variants sit BEFORE the CRS include (so they run ahead of the phase-2 blocking
// evaluation) and the stock rule is removed right after it. If a stock rule cannot
// be transformed (unexpected CRS layout) the engine does not start (checkCRS).
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"aerish.com/coraza-waf/crs"
)

const (
	crsRCEFile = "@owasp_crs/REQUEST-932-APPLICATION-ATTACK-RCE.conf"
	// crsWordEnd follows the command group: end of value, a non-word byte, or (when the
	// alternative already consumed a delimiter, as in "cat ") a word boundary.
	crsWordEnd = `(?:$|[^0-9A-Z_a-z]|\b)`
	// crsDelimiter follows many commands in the text of CRS.
	crsDelimiter = `[\s\x0b&\),<>\|]`

	crs932235VariantID = "10000012"
	crs932236VariantID = "10000010"
)

type crsWordVariant struct {
	stockID     string
	newID       string
	skipID      string
	paranoia    int  // CRS paranoia level of the stock rule
	stripAnchor bool // drop the `^|` start-of-value alternative
}

var crsWordVariants = []crsWordVariant{
	{stockID: "932235", newID: crs932235VariantID, skipID: "10000013", paranoia: 1},
	{stockID: "932236", newID: crs932236VariantID, skipID: "10000011", paranoia: 2, stripAnchor: true},
}

type wordVariants struct {
	rules    []string       // SecLang, to go BEFORE the CRS include
	replaced map[int]string // number of the stock rule -> number of its variant
}

var crsVariants = sync.OnceValues(func() (wordVariants, error) {
	content, err := fs.ReadFile(crs.FS, crsRCEFile)
	if err != nil {
		return wordVariants{}, err
	}
	out := wordVariants{replaced: map[int]string{}}
	for _, v := range crsWordVariants {
		rule, err := buildCRSWordVariant(string(content), v)
		if err != nil {
			return wordVariants{}, fmt.Errorf("rule %s: %w", v.stockID, err)
		}
		id, _ := strconv.Atoi(v.stockID)
		out.rules, out.replaced[id] = append(out.rules, rule), v.newID
	}
	return out, nil
})

// crsRCEVariants returns the variants. They are only missing when the engine does not
// start anyway (checkCRS).
func crsRCEVariants() (rules []string, replaced map[int]string) {
	v, _ := crsVariants()
	return v.rules, v.replaced
}

var lineContinuation = regexp.MustCompile(`\\\n[ \t]*`)

// buildCRSWordVariant extracts `SecRule <targets> "<operator>" "<actions>"` of the stock
// rule from the CRS file text and re-emits it under the variant id with the whole-word
// regex, gated on the same paranoia level.
func buildCRSWordVariant(text string, v crsWordVariant) (string, error) {
	idx := strings.Index(text, `"id:`+v.stockID+`,`)
	if idx < 0 {
		return "", fmt.Errorf("rule %s not found in %s", v.stockID, crsRCEFile)
	}
	start := strings.LastIndex(text[:idx], "\nSecRule ")
	if start < 0 {
		return "", errors.New("SecRule line not found")
	}
	end := strings.Index(text[idx+1:], "\"\n")
	if end < 0 {
		return "", errors.New("end of action list not found")
	}
	actions := lineContinuation.ReplaceAllString(text[idx:idx+1+end+1], "")
	if strings.Contains(actions, "chain") || strings.Count(actions, `"`) != 2 {
		return "", errors.New("unexpected action list layout")
	}

	head := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(text[start+1:idx]), `\`))
	parts := strings.SplitN(head, " ", 3) // SecRule, targets, "operator"
	if len(parts) != 3 || parts[0] != "SecRule" {
		return "", errors.New("unexpected SecRule layout")
	}
	targets, operator := parts[1], strings.TrimSpace(parts[2])
	const plain, anchored = `"@rx (?i)(?:`, `"@rx (?i)(?:^(?:json\.)?|`
	switch {
	case v.stripAnchor:
		if !strings.HasPrefix(operator, anchored) || strings.Count(operator, anchored) != 1 {
			return "", fmt.Errorf("operator no longer starts with %q", anchored)
		}
		operator = plain + strings.TrimPrefix(operator, anchored)
	case !strings.HasPrefix(operator, plain) || strings.HasPrefix(operator, `"@rx (?i)(?:^`):
		return "", fmt.Errorf("operator no longer starts with %q", plain)
	}
	if !strings.HasSuffix(operator, `)"`) {
		return "", errors.New("operator no longer ends with the command group")
	}
	// CRS wants another character after some commands: | id at the end of a value is one too.
	if !strings.Contains(operator, crsDelimiter) {
		return "", errors.New("commands no longer end with " + crsDelimiter)
	}
	operator = strings.ReplaceAll(operator, crsDelimiter, `\b`)
	operator = strings.TrimSuffix(operator, `"`) + crsWordEnd + `"`
	operator = strings.Replace(operator, `"@rx `, `"@rxShell `, 1) // crs_tuned.go

	actions = strings.Replace(actions, `"id:`+v.stockID+`,`, `"id:`+v.newID+`,`, 1)
	if i := strings.Index(actions, "msg:'"); i >= 0 {
		if j := strings.Index(actions[i+5:], "'"); j >= 0 {
			at := i + 5 + j
			actions = actions[:at] + " (Aerish whole-word variant of " + v.stockID + ")" + actions[at:]
		}
	}
	actions = strings.TrimSuffix(actions, `"`) + `,tag:'aerish-crs-variant'"`

	marker := "END-AERISH-" + v.stockID + "-WHOLE-WORD"
	return strings.Join([]string{
		`SecRule TX:DETECTION_PARANOIA_LEVEL "@lt ` + strconv.Itoa(v.paranoia) + `" "id:` + v.skipID + `,phase:2,pass,nolog,skipAfter:` + marker + `"`,
		`SecRule ` + targets + ` ` + operator + ` ` + actions,
		`SecMarker "` + marker + `"`,
	}, "\n"), nil
}

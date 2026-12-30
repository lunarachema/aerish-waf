package main

// Which fields of a body the virtual patches have to see on their own.
//
// Of a body with many fields the rules see the first 300 one by one and the others as one text
// (bodyguard.go), and a number or a name that comes again is left out. The rules of the CRS look
// for words anywhere, and find them there. A patch often asks for one name or for a whole value:
// 300 small fields in front of the attack, or a second value of the same name, would hide it.

import (
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/corazawaf/coraza/v3"
)

const (
	mostPatchHits    = 100  // of one patch in one batch: after so many it has seen what it looks for
	mostPatchGuesses = 500  // of one patch in one batch, when only Coraza knows whether it matches
	mostForPatches   = 1000 // of all patches in one batch, see SecArgumentsLimit in directives.go
)

// patchFields are the questions of all patches about arguments, those in a chain as well.
type patchFields struct {
	names []patchQuestion // about the name of a field
	all   []patchQuestion // about the value of every field
	some  []patchQuestion // about the values of fields with certain names
	which *patchNames     // of some, all together
}

type patchQuestion struct {
	number int // for patchCount
	fields *patchNames
	steps  []string
	each   bool              // multiMatch: asked before each step as well
	not    bool              // !@...
	match  func(string) bool // nil = only Coraza knows
}

// patchCount counts for one batch.
type patchCount struct {
	hits, guesses []int
	total         int
}

// patchNames is one or several keys of targets, such as ARGS:/^a/.
type patchNames struct {
	re  *regexp.Regexp // nil = every name
	dfa *rxDFA
}

func (n *patchNames) has(name string) bool {
	if n.re == nil {
		return true
	}
	if n.dfa != nil {
		if matched, ok := n.dfa.match(name); ok {
			return matched
		}
	}
	return n.re.MatchString(name)
}

// hasEither also asks for the name that PHP makes of it: Coraza files every value under both.
func (n *patchNames) hasEither(name string) bool {
	if n.has(lowerKey(name)) {
		return true
	}
	php := phpName(name)
	return php != name && n.has(lowerKey(php))
}

func newPatchNames(keys []string) *patchNames {
	var exprs []string
	for _, key := range keys {
		expr, ok := keyExpression(key)
		if !ok {
			return &patchNames{}
		}
		exprs = append(exprs, expr)
	}
	expr := "(?s)(?:" + strings.Join(exprs, "|") + ")"
	return &patchNames{regexp.MustCompile(expr), newRxDFA(expr, false)}
}

// The sites have the same patches, so the last answer is kept.
var lastPatchFields atomic.Pointer[struct {
	text   string
	fields *patchFields
}]

// patchFieldsOf reads the text that readPatches accepted. nil = no patch asks for arguments.
func patchFieldsOf(text string) *patchFields {
	if last := lastPatchFields.Load(); last != nil && last.text == text {
		return last.fields
	}
	p := &patchFields{}
	var keys []string
	n := 0
	for _, rule := range patchLines(text) {
		m := quickRuleText.FindStringSubmatch(rule)
		if m == nil {
			continue
		}
		q := patchQuestion{each: strings.Contains(strings.ToLower(m[3]), "multimatch")}
		for _, step := range ruleSteps.FindAllStringSubmatch(m[3], -1) {
			if q.steps = append(q.steps, step[1]); step[1] == "none" {
				q.steps = nil
			}
		}
		q.match, q.not = patchOperator(strings.ReplaceAll(m[2], `\"`, `"`))
		names, all, chosen := patchTargets(m[1])
		if names {
			q.number, n = n, n+1
			p.names = append(p.names, q)
		}
		if all {
			q.number, n = n, n+1
			p.all = append(p.all, q)
		}
		if len(chosen) > 0 {
			q.number, n = n, n+1
			q.fields = newPatchNames(chosen)
			p.some = append(p.some, q)
			keys = append(keys, chosen...)
		}
	}
	if n == 0 {
		p = nil
	} else if len(keys) > 0 {
		p.which = newPatchNames(keys)
	}
	lastPatchFields.Store(&struct {
		text   string
		fields *patchFields
	}{text, p})
	return p
}

// patchLines puts the lines of a rule together that end with a backslash.
func patchLines(text string) []string {
	var rules []string
	rule := ""
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if part, more := strings.CutSuffix(line, `\`); more {
			rule += part
			continue
		}
		if rule += line; rule != "" && rule[0] != '#' {
			rules = append(rules, rule)
		}
		rule = ""
	}
	return rules
}

func patchTargets(list string) (names, all bool, chosen []string) {
	for _, target := range splitTargets(quotedKey.ReplaceAllString(list, ":$1")) {
		variable, key, some := strings.Cut(strings.TrimPrefix(target, "&"), ":")
		switch strings.ToUpper(variable) {
		case "ARGS_NAMES", "ARGS_POST_NAMES":
			names = true
		case "ARGS", "ARGS_POST":
			if all = all || !some; some {
				chosen = append(chosen, key)
			}
		}
	}
	return names, all, chosen
}

// patchOperator returns nil for an operator that is not understood here.
func patchOperator(text string) (match func(string) bool, not bool) {
	text, not = strings.CutPrefix(text, "!")
	name, argument, _ := strings.Cut(text, " ")
	if !strings.HasPrefix(name, "@") {
		name, argument, text = "@rx", text, "@rx "+text
	}
	argument = strings.TrimSpace(argument)
	switch name = strings.ToLower(name); name {
	case "@rx", "@pm", "@detectsqli", "@detectxss":
		ask := quickAsked.get(text)
		return func(s string) bool { return ask(&quickText{text: s}) }, not
	}
	if strings.Contains(argument, "%{") {
		return nil, not
	}
	switch name {
	case "@streq":
		return func(s string) bool { return s == argument }, not
	case "@contains":
		return func(s string) bool { return strings.Contains(s, argument) }, not
	case "@beginswith":
		return func(s string) bool { return strings.HasPrefix(s, argument) }, not
	case "@endswith":
		return func(s string) bool { return strings.HasSuffix(s, argument) }, not
	}
	return nil, not
}

// ask reports whether the patch matches this text, or that only Coraza can say so.
func (q *patchQuestion) ask(text string) (hit, guess bool) {
	if q.match == nil {
		return false, true
	}
	for _, name := range q.steps {
		if q.each && q.match(text) != q.not {
			return true, false
		}
		step := quickSteps[name]
		if step == nil {
			return false, true
		}
		var ok bool
		if text, ok = step(text); !ok {
			return false, true
		}
	}
	return q.match(text) != q.not, false
}

// wantedByPatch reports whether a patch has to see this field on its own. newName: the body had
// no field of this kind yet. Rows of a list have the same names, so those are judged once.
func (b *fieldBatch) wantedByPatch(name, kind, value string, newName bool) bool {
	k := b.known
	p := k.patches
	if p == nil || b.asked.total >= mostForPatches {
		return false
	}
	chosen := false
	if p.which != nil {
		if newName || len(k.chosen) >= mostForPatches {
			if chosen = p.which.hasEither(name); chosen && len(k.chosen) < mostForPatches {
				if k.chosen == nil {
					k.chosen = map[string]bool{}
				}
				k.chosen[strings.Clone(kind)] = true
			}
		} else {
			chosen = len(k.chosen) > 0 && k.chosen[kind]
		}
	}
	wanted := false
	if newName {
		for i := range p.names {
			q := &p.names[i]
			if b.asked.note(p, q, name) {
				wanted = true
			} else if php := phpName(name); php != name && b.asked.note(p, q, php) {
				wanted = true
			}
		}
	}
	for i := range p.all {
		wanted = b.asked.note(p, &p.all[i], value) || wanted
	}
	if chosen {
		for i := range p.some {
			if q := &p.some[i]; q.fields.hasEither(name) {
				wanted = b.asked.note(p, q, value) || wanted
			}
		}
	}
	if wanted {
		b.asked.total++
	}
	return wanted
}

// note asks one question and counts the answer.
func (c *patchCount) note(p *patchFields, q *patchQuestion, text string) bool {
	hit, guess := q.ask(text)
	if !hit && !guess {
		return false
	}
	if c.hits == nil {
		n := len(p.names) + len(p.all) + len(p.some)
		c.hits, c.guesses = make([]int, n), make([]int, n)
	}
	counter, most := c.hits, mostPatchHits
	if guess {
		counter, most = c.guesses, mostPatchGuesses
	}
	if counter[q.number] >= most {
		return false
	}
	counter[q.number]++
	return true
}

// ---- Where the text comes from -----------------------------------------------------------

// These lines stand around the patches in the rules of a site.
const patchesBegin, patchesEnd = "# virtual patches", "# end of the virtual patches"

func patchesIn(directives string) string {
	_, rest, _ := strings.Cut(directives, "\n"+patchesBegin+"\n")
	text, _, _ := strings.Cut(rest, "\n"+patchesEnd)
	return text
}

// fieldBatchFor is newFieldBatch for a body that the rules of waf will see.
func fieldBatchFor(waf coraza.WAF) *fieldBatch {
	b := newFieldBatch()
	if w, ok := waf.(*siteWAF); ok {
		b.known.patches = w.patches
	}
	return b
}

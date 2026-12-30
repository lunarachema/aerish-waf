package main

// The values of a large JSON body that can set off no rule.
//
// Coraza needs about 60 µs for one value, because it hands it to 200 rules one by one. A list
// of 30 rows has 300 values, and most of them are names, dates and codes. This file asks the
// same questions for one value in less than 10 µs: the operators are the same (rxfilter.go,
// crs_tuned.go), only the way to them is shorter. Values for which every answer is no are
// put together and given to Coraza as one text, so that all of a body still passes through
// the rules. Any other value stays alone, as does one for which a question is not understood.
//
// quickrules_test.go compares the answers with those of Coraza.

import (
	"hash/maphash"
	"io/fs"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
	"github.com/corazawaf/libinjection-go"
)

const (
	plainAlone   = 4   // the first values are not looked at here, a login gains nothing
	longestPlain = 128 // longer values gain nothing, and together they could cost several times as much
	joinedPieces = 8   // when the joined text itself would set off a rule
)

// quickRules are the rules about arguments, asked without Coraza.
type quickRules struct {
	level     string       // paranoia level, one digit; rules above it never run
	selectors []string     // names for which there are rules of their own
	selected  *quickNames  // all of selectors; nil = none
	groups    []quickGroup // by what is done to the value first
	search    *wordScanner // for the lists of quickAsked
	known     *nameAnswers // nil = nothing is remembered
}

// quickRegistry keeps every question once, like rxRegistry: all sites have nearly the same rules.
type quickRegistry struct {
	mu     sync.Mutex
	byText map[string]quickOperator
	asks   []string   // names of textTests in use
	words  [][]string // the lists of @pm
	search *wordScanner
	chosen map[string]*quickNames
}

var quickAsked = &quickRegistry{byText: map[string]quickOperator{}, chosen: map[string]*quickNames{}}

type quickGroup struct {
	key     string
	steps   []quickStep
	decodes bool // base64
	tests   []quickTest
}

type quickTest struct {
	names, values bool   // what the rule looks at
	operator      string // several rules have the same
	matches       quickOperator
}

// quickText is a value after the steps of a group.
type quickText struct {
	text    string
	lists   *wordScanner
	sets    []uint64 // which words of the expressions occur in it, as in rxScan
	words   []uint64 // which lists have a word that may occur in it
	listed  bool     // words is filled
	asked   uint64   // textTests that were asked already, one bit each
	answers uint64
	signs   textSigns // 0 = not looked at yet
}

type quickOperator func(*quickText) bool

// quickStep is a transformation. false = this one is not worked out here.
type quickStep func(string) (string, bool)

var (
	quickRuleText = regexp.MustCompile(`(?s)^\s*SecRule\s+(\S+)\s+"((?:[^"\\]|\\.)*)"\s*(.*)$`)
	paranoiaTag   = regexp.MustCompile(`paranoia-level/(\d)`)
	paranoiaSet   = regexp.MustCompile(`blocking_paranoia_level=(\d)`)
	ruleSteps     = regexp.MustCompile(`\bt:(\w+)`)
)

// countsNames is a rule that matches every name, only to count it for 921180. Names that
// occur twice are never joined.
const countsNames = 921170

// levelRule is our first rule, which sets the paranoia level (directives.go).
const levelRule = 10000001

// learn is called for each compiled rule. A chained rule is called with its first part, and
// without that the others do not count.
func (q *quickRules) learn(rule types.RuleMetadata) {
	raw := rule.Raw()
	if rule.ID() == levelRule {
		if m := paranoiaSet.FindStringSubmatch(raw); m != nil {
			q.level = m[1]
		}
		return
	}
	m := quickRuleText.FindStringSubmatch(raw)
	if m == nil || rule.ID() == countsNames {
		return
	}
	if above := paranoiaTag.FindStringSubmatch(raw); above != nil && q.level != "" && above[1] > q.level {
		return
	}
	test := q.targets(m[1])
	if !test.names && !test.values {
		return
	}
	test.operator = strings.ReplaceAll(m[2], `\"`, `"`)
	test.matches = quickAsked.get(test.operator)
	var steps []string
	for _, step := range ruleSteps.FindAllStringSubmatch(m[3], -1) {
		if strings.Contains(m[3], "multiMatch") { // asks before each step too
			q.group(steps).add(test)
		}
		if name := step[1]; name == "none" {
			steps = nil
		} else {
			steps = append(steps, name)
		}
	}
	q.group(steps).add(test)
}

// targets reads which arguments a rule looks at. Rules for single names have nothing to do
// with JSON, whose names start with "json.", unless they choose them with an expression.
func (q *quickRules) targets(list string) (t quickTest) {
	list = quotedKey.ReplaceAllString(list, ":$1")
	for _, target := range splitTargets(list) {
		variable, key, chosen := strings.Cut(target, ":")
		switch variable = strings.ToUpper(variable); variable {
		case "ARGS", "ARGS_POST", "ARGS_NAMES", "ARGS_POST_NAMES", "&ARGS", "&ARGS_POST", "&ARGS_NAMES", "&ARGS_POST_NAMES", "ARGS_COMBINED_SIZE":
		default:
			continue
		}
		if chosen {
			if expr, isRegexp := strings.CutPrefix(key, "/"); isRegexp {
				expr = "(?is:" + strings.TrimSuffix(expr, "/") + ")"
				if _, err := regexp.Compile(expr); err == nil {
					q.selectors = append(q.selectors, expr)
					continue
				}
			} else if !strings.HasPrefix(strings.ToLower(key), jsonPrefix) {
				continue
			}
		}
		if strings.HasSuffix(variable, "_NAMES") {
			t.names = true
		} else {
			t.values = true
		}
	}
	return t
}

// quotedKey is a key like ARGS:'/^a/'.
var quotedKey = regexp.MustCompile(`:'([^']*)'`)

// splitTargets splits at | and at the comma, but not inside of an expression.
func splitTargets(list string) []string {
	var out []string
	from, inside := 0, false
	separates := func(i int) bool { return i == len(list) || list[i] == '|' || list[i] == ',' }
	for i := range len(list) {
		switch {
		case list[i] == '/' && (inside && separates(i+1) || !inside && i > 0 && list[i-1] == ':'):
			inside = !inside
		case separates(i) && !inside:
			out = append(out, list[from:i])
			from = i + 1
		}
	}
	return append(out, list[from:])
}

func (q *quickRules) group(names []string) *quickGroup {
	var steps []quickStep
	var used []string
	decoded := false
	for _, name := range names {
		step, known := quickSteps[name]
		if unchanged := plainSteps[name]; unchanged && !decoded {
			continue
		}
		if !known {
			step = func(string) (string, bool) { return "", false }
		}
		steps, used = append(steps, step), append(used, name)
		decoded = decoded || strings.HasPrefix(name, "base64")
	}
	key := strings.Join(used, " ")
	for i := range q.groups {
		if q.groups[i].key == key {
			return &q.groups[i]
		}
	}
	q.groups = append(q.groups, quickGroup{key: key, steps: steps, decodes: decoded})
	return &q.groups[len(q.groups)-1]
}

func (g *quickGroup) add(t quickTest) {
	for i := range g.tests {
		if have := &g.tests[i]; have.operator == t.operator {
			have.names, have.values = have.names || t.names, have.values || t.values
			return
		}
	}
	g.tests = append(g.tests, t)
}

// ---- The questions -----------------------------------------------------------------------

func (q *quickRegistry) get(text string) quickOperator {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.byText[text] == nil {
		q.byText[text] = q.operator(text)
	}
	return q.byText[text]
}

// scanner is called when all rules of a site are known.
func (q *quickRegistry) scanner() *wordScanner {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.search == nil || q.search.sets != len(q.words) {
		q.search = newWordScanner(q.words)
	}
	return q.search
}

func (q *quickRegistry) names(exprs []string) *quickNames {
	if len(exprs) == 0 {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	expr := strings.Join(slices.Compact(slices.Sorted(slices.Values(exprs))), "|")
	if q.chosen[expr] == nil {
		q.chosen[expr] = &quickNames{regexp.MustCompile(expr), newRxDFA(expr, false)}
	}
	return q.chosen[expr]
}

func (q *quickRegistry) operator(text string) quickOperator {
	always := func(*quickText) bool { return true }
	if strings.HasPrefix(text, "!") {
		return always // it matches what the rest does not
	}
	name, argument, _ := strings.Cut(text, " ")
	if !strings.HasPrefix(name, "@") {
		name, argument = "@rx", text
	}
	name = name[1:]
	if evidence := confirmedBy[name]; evidence != nil || name == "rx" {
		rx, err := compileRX(plugintypes.OperatorOptions{Arguments: argument})
		if err != nil {
			return always
		}
		known := wellKnown[name]
		return func(t *quickText) bool {
			return rx.couldMatch(t) && (evidence == nil || evidence(t.text)) || known != nil && t.hasSigns() && known(t.text)
		}
	}
	if test := textTests[name]; test != nil {
		return q.once(name, test)
	}
	switch name {
	case "detectSQLi":
		return q.once(name, func(s string) bool { found, _ := libinjection.IsSQLi(s); return found })
	case "detectXSS":
		return q.once(name, libinjection.IsXSS)
	case "pm":
		return q.list(strings.Fields(strings.ToLower(argument)))
	case "pmFromFile", "addressFromFile", "secretFile", "functionFromFile", "shellWordFromFile":
		// All but the first also look at what stands around the word.
		if files, err := tunedCRS(); err == nil {
			if content, err := fs.ReadFile(files, "@owasp_crs/"+argument); err == nil {
				words := wordLines(string(content))
				if name == "secretFile" {
					words = append(words, secretFileNames(words, argument)...)
				}
				return q.list(words)
			}
		}
	case "validateByteRange":
		return outsideRange(argument)
	}
	return always
}

// once asks a question only once about the same text.
func (q *quickRegistry) once(name string, test func(string) bool) quickOperator {
	n := slices.Index(q.asks, name)
	if n < 0 {
		n = len(q.asks)
		q.asks = append(q.asks, name)
	}
	if n >= 64 {
		return func(t *quickText) bool { return test(t.text) }
	}
	bit := uint64(1) << n
	return func(t *quickText) bool {
		if t.asked&bit == 0 {
			t.asked |= bit
			if test(t.text) {
				t.answers |= bit
			}
		}
		return t.answers&bit != 0
	}
}

// couldMatch is Evaluate without a transaction.
func (o *rxOperator) couldMatch(t *quickText) bool {
	for _, n := range o.needs {
		if n/64 < len(t.sets) && t.sets[n/64]&(1<<(n%64)) == 0 {
			return false
		}
	}
	matches := func(text string) bool {
		if o.dfa != nil {
			if matched, ok := o.dfa.match(text); ok {
				return matched
			}
		}
		return o.re.MatchString(text)
	}
	return matches(t.text) || o.bytewise && !isASCII(t.text) && matches(bytesAsRunes(t.text))
}

// list looks for words anywhere in a text, in upper or lower case.
func (q *quickRegistry) list(words []string) quickOperator {
	if len(words) == 0 || slices.Contains(words, "") {
		return func(*quickText) bool { return true }
	}
	n := len(q.words)
	q.words = append(q.words, words)
	return func(t *quickText) bool {
		if !t.listed && t.lists != nil {
			t.words, t.listed = t.lists.scanInto(t.words, t.text), true
		}
		if n/64 < len(t.words) && t.words[n/64]&(1<<(n%64)) == 0 {
			return false
		}
		text := strings.ToLower(t.text)
		return slices.ContainsFunc(words, func(word string) bool { return strings.Contains(text, word) })
	}
}

func outsideRange(ranges string) quickOperator {
	var allowed [256]bool
	for part := range strings.SplitSeq(ranges, ",") {
		first, last, isRange := strings.Cut(strings.TrimSpace(part), "-")
		if !isRange {
			last = first
		}
		from, err1 := strconv.Atoi(first)
		to, err2 := strconv.Atoi(last)
		if err1 != nil || err2 != nil || from < 0 || to > 255 {
			return func(*quickText) bool { return true }
		}
		for b := from; b <= to; b++ {
			allowed[b] = true
		}
	}
	return func(t *quickText) bool {
		for i := range len(t.text) {
			if !allowed[t.text[i]] {
				return true
			}
		}
		return false
	}
}

// ---- What the rules do to a value first --------------------------------------------------

// isPlain: letters, digits and signs that no transformation in plainSteps changes. Long
// texts gain nothing either.
func isPlain(s string) bool {
	word := false
	for i := range len(s) {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
			word = true
		case c == '-':
			if i > 0 && s[i-1] == '-' {
				return false // a comment in SQL
			}
		case c != ' ' && c != '_' && c != '.' && c != ':' && c != ',' && c != '@':
			return false
		}
	}
	return word && len(s) <= longestPlain
}

// plainSteps change nothing in text that isPlain accepts, and neither in several of them
// joined with line breaks. normalizePathWin cuts something off at the end, which cannot bring
// a word of a list into the text.
var plainSteps = map[string]bool{
	"urlDecodeUni": true, "utf8toUnicode": true, "htmlEntityDecode": true, "jsDecode": true, "cssDecode": true,
	"escapeSeqDecode": true, "removeNulls": true, "replaceComments": true, "removeCommentsChar": true,
	"normalizePath": true, "normalizePathWin": true,
}

// quickSteps do what the transformations of Coraza do. The first ones are only needed after
// base64, where nearly any byte can stand.
var quickSteps = map[string]quickStep{
	"urlDecodeUni": func(s string) (string, bool) {
		for i := range len(s) {
			if s[i] == '%' && i+1 < len(s) && (isHex(s[i+1]) || lowerByte(s[i+1]) == 'u') {
				return "", false
			}
		}
		return strings.ReplaceAll(s, "+", " "), true
	},
	"jsDecode": func(s string) (string, bool) {
		if strings.IndexByte(s, '\\') < 0 {
			return s, true
		}
		var out strings.Builder
		for i := 0; i < len(s); i++ {
			if s[i] == '\\' {
				if i++; i == len(s) || s[i] == '\\' || isLetter(s[i]) || '0' <= s[i] && s[i] <= '9' {
					return "", false
				}
			}
			out.WriteByte(s[i])
		}
		return out.String(), true
	},
	"htmlEntityDecode": func(s string) (string, bool) { return s, strings.IndexByte(s, '&') < 0 },
	"replaceComments":  func(s string) (string, bool) { return s, !strings.Contains(s, "/*") },
	"removeNulls":      func(s string) (string, bool) { return strings.ReplaceAll(s, "\x00", ""), true },

	"base64Decode":       func(s string) (string, bool) { return looseBase64(s), true },
	"base64DecodeText":   func(s string) (string, bool) { return base64Text(s), true },
	"lowercase":          func(s string) (string, bool) { return strings.ToLower(s), isASCII(s) },
	"uppercase":          func(s string) (string, bool) { return strings.ToUpper(s), isASCII(s) },
	"compressWhitespace": func(s string) (string, bool) { return oneSpace(s, " \t\n\v\f\r"), isASCII(s) },
	"cmdLine": func(s string) (string, bool) {
		if !isASCII(s) || strings.ContainsAny(s, "\"'\\^/(") {
			return "", false
		}
		return oneSpace(strings.ToLower(s), " ,;\t\r\n"), true
	},
	"removeWhitespace": func(s string) (string, bool) {
		if strings.IndexFunc(s, unicode.IsSpace) < 0 && strings.IndexByte(s, 0xa0) < 0 {
			return s, true
		}
		var out strings.Builder
		out.Grow(len(s))
		for i := 0; i < len(s); {
			if c := s[i]; c < utf8.RuneSelf {
				if c != ' ' && (c < '\t' || c > '\r') {
					out.WriteByte(c)
				}
				i++
				continue
			}
			r, size := utf8.DecodeRuneInString(s[i:])
			if !unicode.IsSpace(r) && s[i] != 0xa0 {
				out.WriteString(s[i : i+size])
			}
			i += size
		}
		return out.String(), true
	},
}

// oneSpace puts one space in place of each run of the given characters.
func oneSpace(s, of string) string {
	var out strings.Builder
	out.Grow(len(s))
	within := false
	for i := range len(s) {
		if strings.IndexByte(of, s[i]) < 0 {
			out.WriteByte(s[i])
			within = false
		} else if !within {
			out.WriteByte(' ')
			within = true
		}
	}
	return out.String()
}

// ---- One value ---------------------------------------------------------------------------

// prepare is called when all rules are known.
func (q *quickRules) prepare() {
	q.search = quickAsked.scanner()
	q.selected = quickAsked.names(q.selectors)
	q.known = new(nameAnswers)
	slices.SortStableFunc(q.groups, func(a, b quickGroup) int { return len(a.key) - len(b.key) })
}

// quickLook is reused from value to value.
type quickLook struct {
	texts []quickText // what the steps made of the value
	used  int
}

// silent reports whether no rule would match this text as a name or as a value. joined: it
// was put together from such texts, so what a part of it is in base64 is known already.
func (q *quickRules) silent(look *quickLook, text string, isName, joined bool) bool {
	expressions := rxCompiled.scan.Load()
	if expressions == nil || len(q.groups) == 0 {
		return false
	}
	look.used = 0
	for i := range q.groups {
		g := &q.groups[i]
		if g.decodes && joined {
			continue
		}
		now := text
		for _, step := range g.steps {
			var ok bool
			if now, ok = step(now); !ok {
				return false
			}
		}
		if now == "" {
			continue
		}
		t := look.at(now, expressions, q.search)
		for _, test := range g.tests {
			if (isName && test.names || !isName && test.values) && test.matches(t) {
				return false
			}
		}
	}
	return true
}

// at returns the entry for a text. Different steps often have the same result.
func (l *quickLook) at(text string, expressions, lists *wordScanner) *quickText {
	var sameWords []uint64
	for i := range l.used {
		t := &l.texts[i]
		if t.text == text {
			return t
		}
		if len(t.text) == len(text) && isASCII(text) && strings.EqualFold(t.text, text) {
			sameWords = t.sets // these are looked for in upper and lower case
		}
	}
	if l.used == len(l.texts) {
		l.texts = append(l.texts, quickText{})
	}
	t := &l.texts[l.used]
	l.used++
	*t = quickText{text: text, lists: lists, sets: t.sets, words: t.words}
	if sameWords != nil {
		t.sets = append(t.sets[:0], sameWords...)
	} else {
		t.sets = expressions.scanInto(t.sets, text)
	}
	return t
}

// chosen: there are rules only for this name, or rules that must not look at it.
func (q *quickRules) chosen(name string) bool { return q.selected != nil && q.selected.has(name) }

// quickNames are several expressions for names in one.
type quickNames struct {
	re  *regexp.Regexp
	dfa *rxDFA // answers faster than re; nil = none
}

func (n *quickNames) has(name string) bool {
	if n.dfa != nil {
		if matched, ok := n.dfa.match(name); ok {
			return matched
		}
	}
	return n.re.MatchString(name)
}

// silentName asks about a name and about other, the one that PHP makes of it: Coraza files
// every value under both, and shows the rules both.
func (q *quickRules) silentName(look *quickLook, name, other string) bool {
	return !q.chosen(name) && !q.chosen(other) && q.silent(look, name, true, false) && q.silent(look, other, true, false)
}

var phpSigns = strings.NewReplacer(" ", "_", ".", "_", "[", "_")

// phpName does what PHPName in internal/url of Coraza does.
func phpName(name string) string {
	name, _, _ = strings.Cut(name, "\x00")
	name = strings.TrimLeft(name, " ")
	at := strings.IndexByte(name, '[')
	if at == 0 {
		return ""
	}
	if at < 0 || strings.IndexByte(name[at:], ']') < 0 {
		return phpSigns.Replace(name)
	}
	return phpSigns.Replace(name[:at]) + name[at:]
}

// nameAnswers remembers names, because an application sends the same ones again and again. Two
// that share a place push each other out, so nobody can fill the memory with names.
type nameAnswers [512]atomic.Pointer[nameAnswer]

type nameAnswer struct {
	name   string
	silent bool
}

const longestRemembered = 64

var nameSeed = maphash.MakeSeed()

// silentName is asked for a name whose values may be joined.
func (w *siteWAF) silentName(look *quickLook, name, other string) bool {
	if w.quick.known == nil || len(name) > longestRemembered || rxCompiled.scan.Load() == nil {
		return !w.isSecret(name) && w.quick.silentName(look, name, other)
	}
	place := &w.quick.known[maphash.String(nameSeed, name)%uint64(len(w.quick.known))]
	if known := place.Load(); known != nil && known.name == name {
		return known.silent
	}
	answer := !w.isSecret(name) && w.quick.silentName(look, name, other)
	place.Store(&nameAnswer{name, answer})
	return answer
}

// ---- One batch ---------------------------------------------------------------------------

// joinSilent puts the values of b together that can set off no rule. others are the names
// of the arguments in the address.
func (w *siteWAF) joinSilent(b *fieldBatch, others []string) {
	if len(b.plain) < 2 {
		return
	}
	times := make(map[string]int, len(b.args))
	php := make([]string, len(b.args))
	for i, a := range b.args {
		php[i] = phpName(a.name)
		times[lowerKey(php[i])]++
	}
	for _, name := range others {
		times[lowerKey(phpName(name))]++
	}
	joins := make([]bool, len(b.args))
	var silent []field
	look := new(quickLook)
	for _, i := range b.plain {
		a := b.args[i]
		if isPlain(a.name) && isPlain(a.value) && times[lowerKey(php[i])] == 1 && w.silentName(look, a.name, php[i]) && w.quick.silent(look, a.value, false, false) {
			joins[i] = true
			silent = append(silent, a)
		}
	}
	b.plain = nil
	joined := w.join(look, silent)
	kept := b.args[:0]
	for i, a := range b.args {
		if !joins[i] {
			kept = append(kept, a)
		}
	}
	b.args = append(kept, joined...)
}

// join returns as few fields as possible. Together the values could look like something that
// none of them is.
func (w *siteWAF) join(look *quickLook, silent []field) []field {
	if len(silent) < 2 {
		return silent
	}
	if text := joinedText(silent); w.quick.silent(look, text, false, true) {
		return []field{{joinedName, text}}
	}
	var out []field
	size := (len(silent) + joinedPieces - 1) / joinedPieces
	for part := range slices.Chunk(silent, size) {
		if text := joinedText(part); len(part) > 1 && w.quick.silent(look, text, false, true) {
			out = append(out, field{joinedName + "." + strconv.Itoa(len(out)), text})
		} else {
			out = append(out, part...)
		}
	}
	return out
}

func joinedText(fields []field) string {
	var text strings.Builder
	for _, f := range fields {
		text.WriteString(f.name)
		text.WriteByte('\n')
		text.WriteString(f.value)
		text.WriteByte('\n')
	}
	return text.String()
}

// isSecret: some rules must not look at the argument with this name.
func (w *siteWAF) isSecret(name string) bool {
	return slices.ContainsFunc(w.groups, func(g secretGroup) bool { return g.variable == variables.Args && g.has(name) })
}

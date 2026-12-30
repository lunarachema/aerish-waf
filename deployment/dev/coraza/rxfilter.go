package main

// A quick test in front of the regular expressions of the rules.
//
// Go's regexp needs about 10 ns per byte and expression. With 200 expressions a page of
// text kept a processor busy for half a second. But nearly every expression can match
// only where certain words or characters stand, for example "union" or "<script". This
// file works out those words from the expression, looks for the words of all rules in one
// pass over a value, and runs only the expressions whose words are there. The result is
// always the same as without the filter (rxfilter_test.go).
//
// It replaces the "rx" operator of Coraza and is otherwise the same as that one.

import (
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
	"unsafe"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/types"
	"rsc.io/binaryregexp"
)

func init() { plugins.RegisterOperator("rx", newRXOperator) }

type anyRegexp interface {
	FindStringSubmatch(string) []string
	MatchString(string) bool
}

type rxOperator struct {
	re       anyRegexp
	needs    []int  // word sets that must all be present; empty = always run
	dfa      *rxDFA // answers most values faster than re; nil = none
	bytewise bool   // try a value with other than ASCII characters once more byte by byte
}

// newRXOperator reads an expression like Coraza: ^ and $ are the ends of the whole value,
// \s includes the vertical tab and (?i) is about A to Z only. Macros in an expression are
// not supported; no rule has one.
func newRXOperator(o plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	return compileRX(o)
}

func compileRX(o plugintypes.OperatorOptions) (*rxOperator, error) {
	if op, ok := rxCompiled.byRule.Load(o.Arguments); ok {
		own := *op.(*rxOperator)
		return &own, nil
	}
	expr := "(?s)" + asciiFold(pcreSpaceClasses(o.Arguments))
	bytes := matchesArbitraryBytes(expr)
	compile := func(e string) (anyRegexp, error) { return regexp.Compile(e) }
	if bytes {
		compile = func(e string) (anyRegexp, error) { return binaryregexp.Compile(e) }
	}
	op, err := rxCompiled.get(expr, compile, bytes)
	if err != nil {
		return nil, err
	}
	rxCompiled.byRule.Store(o.Arguments, op)
	own := *op // CharMatchOnly is about one rule, the rest is shared
	return &own, nil
}

// CharMatchOnly is called by Coraza for a rule with !@rx.
func (o *rxOperator) CharMatchOnly() { o.bytewise = false }

func (o *rxOperator) Evaluate(tx plugintypes.TransactionState, value string) bool {
	if len(o.needs) > 0 && !rxMayMatch(tx, value, o.needs) {
		return false
	}
	if o.match(tx, value, false) {
		return true
	}
	return o.bytewise && !isASCII(value) && o.match(tx, bytesAsRunes(value), true)
}

// mayMatch is the part of Evaluate that costs little. false: Evaluate would say no as well.
func (o *rxOperator) mayMatch(tx plugintypes.TransactionState, value string) bool {
	if len(o.needs) > 0 && !rxMayMatch(tx, value, o.needs) {
		return false
	}
	if o.dfa == nil || o.bytewise && !isASCII(value) {
		return true
	}
	matched, ok := o.dfa.match(value)
	return matched || !ok
}

// match runs the expression. asRunes: value comes from bytesAsRunes.
func (o *rxOperator) match(tx plugintypes.TransactionState, value string, asRunes bool) bool {
	if o.dfa != nil {
		if matched, ok := o.dfa.match(value); ok && (!matched || !tx.Capturing()) {
			return matched
		}
	}
	if !tx.Capturing() {
		return o.re.MatchString(value)
	}
	match := o.re.FindStringSubmatch(value)
	for i, c := range match {
		if i == 10 {
			break
		}
		if asRunes {
			c = runesAsBytes(c)
		}
		tx.CaptureField(i, c)
	}
	return len(match) > 0
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// ---- All expressions and their words ----------------------------------------------------

// rxRegistry keeps every expression once: all sites use the same rules.
type rxRegistry struct {
	mu     sync.Mutex
	byRE   map[string]*rxOperator
	byRule sync.Map   // the same by the expression as it stands in the rule: string -> *rxOperator
	sets   [][]string // word sets by number
	scan   atomic.Pointer[wordScanner]
	stale  bool
}

var rxCompiled = &rxRegistry{byRE: map[string]*rxOperator{}}

func (g *rxRegistry) get(expr string, compile func(string) (anyRegexp, error), bytes bool) (*rxOperator, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if op := g.byRE[expr]; op != nil {
		return op, nil
	}
	re, err := compile(expr)
	if err != nil {
		return nil, err
	}
	op := &rxOperator{re: re, dfa: newRxDFA(expr, bytes), bytewise: !bytes && countsMultibyte(expr)}
	needs := neededWords(expr)
	if bytes {
		needs = nil // the words are characters, not bytes
	}
	for _, set := range needs {
		op.needs = append(op.needs, len(g.sets))
		g.sets = append(g.sets, set)
		g.stale = true
	}
	g.byRE[expr] = op
	return op, nil
}

// prepare builds the scanner after rules were compiled. Until then new rules run without
// the quick test.
func (g *rxRegistry) prepare() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stale {
		g.scan.Store(newWordScanner(g.sets))
		g.stale = false
	}
}

// ---- One transaction --------------------------------------------------------------------

// rxScans remembers per transaction which word sets a value contains, because the same
// value is given to many rules.
var rxScans sync.Map // plugintypes.TransactionState -> *rxScan

type rxScan struct {
	scanner *wordScanner
	last    valueKey // rules come in groups with the same value
	found   []uint64
	seen    map[valueKey][]uint64
	keep    []string // keeps the values alive, so that an address is never used twice
}

type valueKey struct {
	at   *byte
	size int
}

// rxBegin and rxEnd surround the use of a transaction.
func rxBegin(tx types.Transaction) {
	if s := rxCompiled.scan.Load(); s != nil {
		rxScans.Store(tx, &rxScan{scanner: s, seen: map[valueKey][]uint64{}})
	}
}

func rxEnd(tx types.Transaction) { rxScans.Delete(tx) }

func rxMayMatch(tx plugintypes.TransactionState, value string, needs []int) bool {
	v, ok := rxScans.Load(tx)
	if !ok || value == "" {
		return true
	}
	s := v.(*rxScan)
	if needs[len(needs)-1] >= s.scanner.sets {
		return true
	}
	key := valueKey{unsafe.StringData(value), len(value)}
	if key != s.last {
		found, known := s.seen[key]
		if !known {
			found = s.scanner.scan(value)
			s.seen[key] = found
			s.keep = append(s.keep, value)
		}
		s.last, s.found = key, found
	}
	if s.found == nil {
		return true
	}
	for _, n := range needs {
		if s.found[n/64]&(1<<(n%64)) == 0 {
			return false
		}
	}
	return true
}

// ---- Looking for all words at once (Aho-Corasick) --------------------------------------

type wordScanner struct {
	sets    int
	class   [256]uint8 // bytes that occur in no word are class 0; upper case = lower case
	classes int
	next    []int32 // state*classes+class
	found   [][]int32
	ends    []bool        // found[state] is not empty
	single  [256][]uint64 // the sets with a word that is only this byte, one bit each; nil = none
}

// wordStart: only the beginning of a word is looked for. That keeps the table small
// enough for the processor's cache and hardly ever lets an expression run needlessly.
const wordStart = 5

func newWordScanner(sets [][]string) *wordScanner {
	w := &wordScanner{sets: len(sets), classes: 1}
	for _, set := range sets {
		for _, word := range set {
			word = word[:min(len(word), wordStart)]
			for i := 0; i < len(word) && len(word) > 1; i++ {
				if w.class[word[i]] == 0 {
					w.class[word[i]] = uint8(w.classes)
					w.classes++
				}
			}
		}
	}
	for b := 'A'; b <= 'Z'; b++ {
		w.class[b] = w.class[b+'a'-'A']
	}
	w.addState()
	for n, set := range sets {
		for _, word := range set {
			if len(word) == 1 {
				if w.single[word[0]] == nil {
					w.single[word[0]] = make([]uint64, len(sets)/64+1)
				}
				mark(w.single[word[0]], []int32{int32(n)})
				continue
			}
			word = word[:min(len(word), wordStart)]
			state := int32(0)
			for i := 0; i < len(word); i++ {
				at := int(state)*w.classes + int(w.class[word[i]])
				if w.next[at] == 0 {
					w.next[at] = w.addState()
				}
				state = w.next[at]
			}
			if f := w.found[state]; len(f) == 0 || f[len(f)-1] != int32(n) {
				w.found[state] = append(f, int32(n))
			}
		}
	}
	for b := 'A'; b <= 'Z'; b++ {
		w.single[b] = w.single[b+'a'-'A']
	}
	w.link()
	for _, f := range w.found {
		w.ends = append(w.ends, len(f) > 0)
	}
	return w
}

func (w *wordScanner) addState() int32 {
	w.next = append(w.next, make([]int32, w.classes)...)
	w.found = append(w.found, nil)
	return int32(len(w.found) - 1)
}

// link completes the table, so that scanning is one step per byte.
func (w *wordScanner) link() {
	fail := make([]int32, len(w.found))
	var queue []int32
	for c := range w.classes {
		if s := w.next[c]; s != 0 {
			queue = append(queue, s)
		}
	}
	for ; len(queue) > 0; queue = queue[1:] {
		s := queue[0]
		w.found[s] = union(w.found[s], w.found[fail[s]])
		for c := range w.classes {
			at := int(s)*w.classes + c
			back := w.next[int(fail[s])*w.classes+c]
			if t := w.next[at]; t != 0 {
				fail[t] = back
				queue = append(queue, t)
			} else {
				w.next[at] = back
			}
		}
	}
}

func union(a, b []int32) []int32 {
	if len(b) == 0 {
		return a
	}
	out := append(append(make([]int32, 0, len(a)+len(b)), a...), b...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	n := 0
	for i, v := range out {
		if i == 0 || v != out[n-1] {
			out[n] = v
			n++
		}
	}
	return out[:n:n]
}

// scan returns the sets that occur in value, nil when it cannot tell: (?i)k and (?i)s also
// match the letters K (U+212A) and ſ (U+017F).
func (w *wordScanner) scan(value string) []uint64 { return w.scanInto(nil, value) }

// scanInto is scan with an old result that is no longer needed.
func (w *wordScanner) scanInto(out []uint64, value string) []uint64 {
	if strings.Contains(value, "\u212a") || strings.Contains(value, "\u017f") {
		return nil
	}
	if n := w.sets/64 + 1; cap(out) < n {
		out = make([]uint64, n)
	} else {
		out = out[:n]
		clear(out)
	}
	var bytes [256]bool
	state := 0
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !bytes[b] {
			bytes[b] = true
			for n, sets := range w.single[b] {
				out[n] |= sets
			}
		}
		state = int(w.next[state*w.classes+int(w.class[b])])
		if w.ends[state] {
			mark(out, w.found[state])
		}
	}
	return out
}

func mark(out []uint64, sets []int32) {
	for _, n := range sets {
		out[n/64] |= 1 << (n % 64)
	}
}

func lowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		b += 'a' - 'A'
	}
	return b
}

// ---- Which words does an expression need? ----------------------------------------------

const (
	mostWords   = 6000 // in one set
	mostProduct = 200  // when neighbours are joined
	mostNeeds   = 3
)

// wordInfo describes a part of an expression. All words are in lower case.
type wordInfo struct {
	exact []string   // everything it can match, nil = too much
	needs [][]string // of each set at least one word is in every match
}

// neededWords returns sets of words: a text without a word of every set cannot match.
func neededWords(expr string) [][]string {
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil
	}
	needs := wordsOf(tree).all()
	sort.SliceStable(needs, func(i, j int) bool { return wordScore(needs[i]) > wordScore(needs[j]) })
	return needs[:min(len(needs), mostNeeds)]
}

// wordScore says how rarely a text contains one of the words, higher is rarer.
func wordScore(set []string) float64 {
	chance := 0.0
	for _, word := range set {
		p := 1.0
		for i := 0; i < len(word); i++ {
			p *= letterShare(word[i])
		}
		chance += p
	}
	return -chance
}

// letterShare is roughly how often a character stands in Indonesian and English texts,
// forms and JSON.
func letterShare(b byte) float64 {
	const common = "a en itrusdkmlgpboh,.\"yc:0123456789jw=&-_/f"
	if i := strings.IndexByte(common, b); i >= 0 {
		return 0.15 / float64(1+i/2)
	}
	return 0.002
}

func usable(set []string) bool {
	if len(set) == 0 || len(set) > mostWords {
		return false
	}
	for _, word := range set {
		if word == "" {
			return false
		}
	}
	return true
}

func (w wordInfo) all() [][]string {
	if usable(w.exact) {
		return append([][]string{w.exact}, w.needs...)
	}
	return w.needs
}

func (w wordInfo) best() []string {
	var best []string
	for _, set := range w.all() {
		if best == nil || wordScore(set) > wordScore(best) {
			best = set
		}
	}
	return best
}

func wordsOf(re *syntax.Regexp) wordInfo {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return wordInfo{exact: []string{""}}
	case syntax.OpLiteral:
		return literalWords(re)
	case syntax.OpCharClass:
		return classWords(re)
	case syntax.OpCapture:
		return wordsOf(re.Sub[0])
	case syntax.OpConcat:
		return concatWords(re.Sub)
	case syntax.OpAlternate:
		return alternateWords(re.Sub)
	case syntax.OpQuest:
		if sub := wordsOf(re.Sub[0]); sub.exact != nil && len(sub.exact) < mostProduct {
			return wordInfo{exact: append([]string{""}, sub.exact...)}
		}
	case syntax.OpPlus:
		return wordInfo{needs: wordsOf(re.Sub[0]).all()}
	case syntax.OpRepeat:
		if re.Min > 0 {
			return wordInfo{needs: wordsOf(re.Sub[0]).all()}
		}
	}
	return wordInfo{}
}

func literalWords(re *syntax.Regexp) wordInfo {
	for _, r := range re.Rune {
		if r >= 0x80 && (re.Flags&syntax.FoldCase != 0) || r == utf8.RuneError {
			return wordInfo{}
		}
	}
	return wordInfo{exact: []string{asciiLower(string(re.Rune))}}
}

func classWords(re *syntax.Regexp) wordInfo {
	var out []string
	for i := 0; i+1 < len(re.Rune); i += 2 {
		low, high := re.Rune[i], re.Rune[i+1]
		if low == high && (low == 0x212a || low == 0x17f) {
			continue // see scan
		}
		if high >= 0x80 || high-low > 32 {
			return wordInfo{}
		}
		for r := low; r <= high; r++ {
			if word := asciiLower(string(r)); !contains(out, word) {
				out = append(out, word)
			}
		}
	}
	return wordInfo{exact: out}
}

func contains(list []string, s string) bool {
	for _, have := range list {
		if have == s {
			return true
		}
	}
	return false
}

func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

func concatWords(subs []*syntax.Regexp) wordInfo {
	joined, whole := []string{""}, true
	var needs [][]string
	flush := func() {
		if usable(joined) {
			needs = append(needs, joined)
		}
		joined = []string{""}
	}
	for _, sub := range subs {
		w := wordsOf(sub)
		switch {
		case w.exact == nil:
			whole = false
			flush()
			needs = append(needs, w.needs...)
		case len(joined)*len(w.exact) > mostProduct:
			whole = false
			flush()
			joined = w.exact
		default:
			product := make([]string, 0, len(joined)*len(w.exact))
			for _, a := range joined {
				for _, b := range w.exact {
					product = append(product, a+b)
				}
			}
			joined = product
		}
	}
	if whole {
		return wordInfo{exact: joined}
	}
	flush()
	return wordInfo{needs: needs}
}

func alternateWords(subs []*syntax.Regexp) wordInfo {
	var exact, need []string
	allExact, allNeed := true, true
	for _, sub := range subs {
		w := wordsOf(sub)
		if w.exact == nil {
			allExact = false
		} else {
			exact = append(exact, w.exact...)
		}
		if best := w.best(); best == nil {
			allNeed = false
		} else {
			need = append(need, best...)
		}
	}
	switch {
	case allExact && len(exact) <= mostWords:
		return wordInfo{exact: exact}
	case allNeed && usable(need):
		return wordInfo{needs: [][]string{need}}
	}
	return wordInfo{}
}

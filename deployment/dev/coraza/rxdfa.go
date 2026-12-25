package main

// "Does this expression match anywhere?" with a table instead of Go's regexp.
//
// Go's regexp follows all possible positions in the expression for every character, about
// 200 ns per byte for the large rules. This file remembers each set of positions the first
// time it occurs (a state) and which state follows for a character, so that later bytes
// need one table look-up. States are made only when a text needs them. When an expression
// needs too many, its table is thrown away and the text goes to regexp, so the memory is
// bounded and the answer is always the same (rxdfa_test.go compares both).
//
// It answers only yes or no. For the matched text the caller still runs the expression.

import (
	"encoding/binary"
	"regexp/syntax"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

const (
	dfaMostStates    = 1500     // of one expression
	dfaMostPositions = 12 << 20 // of all expressions together, 4 bytes each
)

var dfaPositions atomic.Int64

type rxDFA struct {
	prog  *syntax.Prog
	bytes bool // the expression is about bytes, not characters
	class [256]uint8
	high  []rune // borders between classes of characters from 0x80
	base  uint8  // class of the first high character
	reps  []rune // one character for each class

	mu     sync.Mutex
	states map[string]*dfaState
	first  atomic.Pointer[dfaState]
	held   int64
}

type dfaState struct {
	before rune // stands for the character before: -1 start, '\n', 'a' word, ' ' other
	at     []uint32
	next   []atomic.Pointer[dfaState] // by class, the last one is the end of the text
}

// dfaMatched is the state after a match, dfaTooMany says that the table is full.
var dfaMatched, dfaTooMany = &dfaState{}, &dfaState{}

func newRxDFA(expr string, bytes bool) *rxDFA {
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil
	}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil {
		return nil
	}
	d := &rxDFA{prog: prog, bytes: bytes}
	if !d.findClasses() {
		return nil
	}
	d.reset()
	return d
}

// findClasses groups the characters that no part of the expression tells apart.
func (d *rxDFA) findClasses() bool {
	cut := map[rune]bool{0: true, 0x80: true}
	edge := func(low, high rune) { cut[low], cut[high+1] = true, true }
	for _, r := range []rune{'\n', '_'} {
		edge(r, r)
	}
	edge('0', '9')
	edge('A', 'Z')
	edge('a', 'z')
	for i := range d.prog.Inst {
		in := &d.prog.Inst[i]
		if len(in.Rune) == 1 {
			edge(in.Rune[0], in.Rune[0])
			for r := unicode.SimpleFold(in.Rune[0]); r != in.Rune[0]; r = unicode.SimpleFold(r) {
				edge(r, r)
			}
			continue
		}
		for k := 0; k+1 < len(in.Rune); k += 2 {
			edge(in.Rune[k], in.Rune[k+1])
		}
	}
	var cuts []rune
	for r := range cut {
		if r <= unicode.MaxRune {
			cuts = append(cuts, r)
		}
	}
	slices.Sort(cuts)
	if len(cuts) > 250 {
		return false
	}
	d.reps = cuts
	c := 0
	for b := range 256 {
		for c+1 < len(cuts) && cuts[c+1] <= rune(b) {
			c++
		}
		d.class[b] = uint8(c)
	}
	i, _ := slices.BinarySearch(cuts, 0x80)
	d.base, d.high = uint8(i), cuts[i:]
	return true
}

func (d *rxDFA) highClass(r rune) uint8 {
	return d.base + uint8(sort.Search(len(d.high), func(i int) bool { return d.high[i] > r })-1)
}

// match reports whether the expression matches somewhere in s; ok = false: cannot tell.
func (d *rxDFA) match(s string) (matched, ok bool) {
	st := d.first.Load()
	for i := 0; i < len(s); {
		class := d.class[s[i]]
		if s[i] < 0x80 || d.bytes {
			i++
		} else {
			r, size := utf8.DecodeRuneInString(s[i:])
			class = d.highClass(r)
			i += size
		}
		next := st.next[class].Load()
		if next == nil {
			next = d.step(st, int(class))
		}
		if len(next.next) == 0 {
			return next == dfaMatched, next == dfaMatched
		}
		st = next
	}
	end := len(d.reps)
	next := st.next[end].Load()
	if next == nil {
		next = d.step(st, end)
	}
	return next == dfaMatched, next != dfaTooMany
}

// step works out what follows st for one class of characters.
func (d *rxDFA) step(st *dfaState, class int) *dfaState {
	d.mu.Lock()
	defer d.mu.Unlock()
	if next := st.next[class].Load(); next != nil {
		return next
	}
	c := rune(-1)
	if class < len(d.reps) {
		c = d.reps[class]
	}
	walk := dfaWalk{prog: d.prog, seen: make([]bool, len(d.prog.Inst)), char: c, flags: syntax.EmptyOpContext(st.before, c)}
	for _, pc := range st.at {
		walk.from(pc)
	}
	walk.from(uint32(d.prog.Start))
	next := dfaMatched
	if !walk.matched {
		next = d.state(contextOf(c), walk.after)
	}
	if next != dfaTooMany {
		st.next[class].Store(next)
	}
	return next
}

// dfaWalk follows the expression without reading, then over one character.
type dfaWalk struct {
	prog    *syntax.Prog
	seen    []bool
	char    rune // -1 = end of the text
	flags   syntax.EmptyOp
	after   []uint32
	matched bool
}

func (w *dfaWalk) from(pc uint32) {
	if w.seen[pc] || w.matched {
		return
	}
	w.seen[pc] = true
	switch in := &w.prog.Inst[pc]; in.Op {
	case syntax.InstAlt, syntax.InstAltMatch:
		w.from(in.Out)
		w.from(in.Arg)
	case syntax.InstCapture, syntax.InstNop:
		w.from(in.Out)
	case syntax.InstEmptyWidth:
		if syntax.EmptyOp(in.Arg)&^w.flags == 0 {
			w.from(in.Out)
		}
	case syntax.InstMatch:
		w.matched = true
	case syntax.InstRune, syntax.InstRune1, syntax.InstRuneAny, syntax.InstRuneAnyNotNL:
		if w.char >= 0 && in.MatchRune(w.char) {
			w.after = append(w.after, in.Out)
		}
	}
}

func contextOf(c rune) rune {
	switch {
	case c == -1 || c == '\n':
		return c
	case syntax.IsWordChar(c):
		return 'a'
	}
	return ' '
}

// state returns the state for a set of positions. Call with the lock held.
func (d *rxDFA) state(before rune, at []uint32) *dfaState {
	slices.Sort(at)
	at = slices.Compact(at)
	key := binary.AppendVarint(make([]byte, 0, 4+4*len(at)), int64(before))
	for _, pc := range at {
		key = binary.LittleEndian.AppendUint32(key, pc)
	}
	if st := d.states[string(key)]; st != nil {
		return st
	}
	size := int64(2*len(at) + 2*len(d.reps) + 30)
	if len(d.states) >= dfaMostStates || dfaPositions.Load()+size > dfaMostPositions {
		d.reset()
		return dfaTooMany
	}
	st := &dfaState{before: before, at: at, next: make([]atomic.Pointer[dfaState], len(d.reps)+1)}
	d.states[string(key)] = st
	d.held += size
	dfaPositions.Add(size)
	return st
}

func (d *rxDFA) reset() {
	dfaPositions.Add(-d.held)
	d.held = 0
	first := &dfaState{before: -1, next: make([]atomic.Pointer[dfaState], len(d.reps)+1)}
	d.states = map[string]*dfaState{}
	d.first.Store(first)
}

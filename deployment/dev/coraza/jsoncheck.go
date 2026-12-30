package main

// Checking JSON from strangers against a schema (apischema.go).
//
// The text is read in place, without building a copy of it. Every step is counted, and a
// text that needs too many is refused: with nested "anyOf" a hundred bytes can keep a
// processor busy for seconds. No message repeats a value, only names.

import (
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// What a check costs and what a text may cost. An ordinary text needs 2 for each byte; all
// of baseWork takes about 30 ms, and the largest text (jsonCheckMax) at most 0.2 seconds.
const (
	stepWork    = 10 // for each schema that is applied
	patternWork = 12 // for each byte an expression looks at
	baseWork    = 10_000_000
	byteWork    = 14
)

// mismatch says what does not fit, for the event: "body siswa[0].nis is missing". The text
// is only put together for the one that is told: with "anyOf" most of them are not.
type mismatch struct {
	run     *schemaRun
	at      *place
	field   string // a missing field of at
	problem string
	wanted  string
	kind    bool  // already the type is wrong, so another form was probably meant
	unread  error // nothing was compared, because the engine has too much to do or the visitor left
}

func (m *mismatch) String() string {
	where := m.at.label
	if m.run != nil {
		where = m.run.nameOf(m.at, m.field)
	}
	return where + " " + m.problem + m.wanted
}

func problemAt(label, problem string) *mismatch {
	return &mismatch{at: &place{label: label}, problem: problem}
}

// place is where the check is, as a chain up to the whole text.
type place struct {
	up       *place
	label    string // of the whole text: "body", "query page"
	from, to int    // the name of a field, with its quotes
	index    int
}

type schemaRun struct {
	text       []byte // valid JSON
	left       int
	onlyListed bool // refuse fields that the file does not list
}

func newSchemaRun(text []byte, onlyListed bool) *schemaRun {
	return &schemaRun{text: text, left: baseWork + byteWork*len(text), onlyListed: onlyListed}
}

// matches checks a whole text, which must be valid JSON.
func (run *schemaRun) matches(s *apiSchema, label string) *mismatch {
	_, no := run.value(s, run.space(0), 0, &place{label: label})
	return no
}

func (run *schemaRun) spend(work int) bool { run.left -= work; return run.left >= 0 }

func (run *schemaRun) refuse(at *place, problem string) *mismatch {
	return &mismatch{run: run, at: at, problem: problem}
}

func (run *schemaRun) tooMuch() *mismatch { return problemAt("body", "takes too long to check") }

// ---- Values --------------------------------------------------------------------------------

// value checks what starts at i and returns where it ends.
func (run *schemaRun) value(s *apiSchema, i, depth int, at *place) (int, *mismatch) {
	if depth > jsonDepth {
		return i, run.refuse(at, "is nested too deeply")
	}
	return run.fits(s, i, depth, at, run.onlyListed)
}

func (run *schemaRun) onlyListedFields(s *apiSchema, i int, at *place) *mismatch {
	listed := s.names()
	if listed.open || listed.none() && !s.closed {
		return nil
	}
	for i = run.space(i + 1); run.text[i] != '}'; {
		from := i
		i = run.stringEnd(i)
		if name := run.str(from, i); !listed.has(name) {
			return run.refuse(&place{up: at, from: from, to: i}, notListed)
		}
		i = run.next(run.skip(run.space(run.space(i) + 1)))
	}
	if run.left < 0 {
		return run.tooMuch()
	}
	return nil
}

const notListed = "is not in the description"

// fits applies one schema. alone: it is the whole schema of this value, so a field that it
// does not list is in no other part either.
func (run *schemaRun) fits(s *apiSchema, i, depth int, at *place, alone bool) (end int, no *mismatch) {
	if !run.spend(stepWork) {
		return i, run.tooMuch()
	}
	if s == nil || s.anything {
		return run.skip(i), nil
	}
	first := run.text[i]
	if s.nullable && first == 'n' {
		return i + len("null"), nil
	}
	if s.never {
		return i, run.refuse(at, "is not allowed")
	}
	var number jsonNumber
	kind := kindString
	switch first {
	case '{':
		kind = kindObject
	case '[':
		kind = kindArray
	case 'n':
		kind = kindNull
	case 't', 'f':
		kind = kindBool
	case '"':
	default:
		end = run.skip(i)
		number = parseNumber(string(run.text[i:end]))
		kind = number.kind()
	}
	if s.kinds != 0 && s.kinds&kind == 0 {
		return i, &mismatch{run: run, at: at, problem: "has the wrong type, expected ", wanted: s.wanted, kind: true}
	}
	if s.enum != nil {
		if plain, _ := run.plain(i, depth); !s.enum[plain] {
			return i, run.refuse(at, "is not one of the listed values")
		}
	}
	switch kind {
	case kindObject:
		end, no = run.object(s, i, depth, at, alone || s.closed)
	case kindArray:
		end, no = run.array(s, i, depth, at)
	case kindString:
		end, no = run.string(s, i, at)
	case kindInteger, kindNumber:
		no = run.number(s, number, at)
	default:
		end = run.skip(i)
	}
	if no == nil && (s.not != nil || !s.plainObject()) {
		no = run.combined(s, i, depth, at)
		if no == nil && !s.plainObject() && kind == kindObject && (alone || s.closed) {
			no = run.onlyListedFields(s, i, at)
		}
	}
	return end, no
}

func (run *schemaRun) number(s *apiSchema, n jsonNumber, at *place) *mismatch {
	switch {
	case s.least != nil && n.less(*s.least):
		return run.refuse(at, "is smaller than "+s.least.String())
	case s.most != nil && s.most.less(n):
		return run.refuse(at, "is larger than "+s.most.String())
	case s.above != nil && !s.above.less(n):
		return run.refuse(at, "is not larger than "+s.above.String())
	case s.below != nil && !n.less(*s.below):
		return run.refuse(at, "is not smaller than "+s.below.String())
	case s.step != nil && !n.multipleOf(*s.step):
		return run.refuse(at, "is not a multiple of "+s.step.String())
	case s.format == nil || n.kind() != kindInteger:
	case s.format.name == "int64" && !n.exact, s.format.name == "int32" && (!n.exact || n.whole != int64(int32(n.whole))):
		return run.refuse(at, "is not a valid "+s.format.name)
	}
	return nil
}

func (run *schemaRun) string(s *apiSchema, i int, at *place) (int, *mismatch) {
	end := run.stringEnd(i)
	format := s.format != nil && s.format.fits != nil
	if s.minLength < 0 && s.maxLength < 0 && s.pattern == nil && !format {
		return end, nil
	}
	text := run.str(i, end)
	length := utf8.RuneCountInString(text)
	switch {
	case length < s.minLength:
		return i, run.refuse(at, "is shorter than "+itoa(s.minLength)+" characters")
	case s.maxLength >= 0 && length > s.maxLength:
		return i, run.refuse(at, "is longer than "+itoa(s.maxLength)+" characters")
	}
	if s.pattern != nil {
		if !run.spend(patternWork * len(text)) {
			return i, run.tooMuch()
		}
		if !s.pattern.MatchString(text) {
			return i, run.refuse(at, "does not fit the pattern")
		}
	}
	if format && (len(text) > 400 || !s.format.fits(text)) {
		return i, run.refuse(at, "is not a valid "+s.format.name)
	}
	return end, nil
}

func (run *schemaRun) array(s *apiSchema, i, depth int, at *place) (int, *mismatch) {
	count, found := 0, 0
	var seen map[string]bool
	for i = run.space(i + 1); run.text[i] != ']'; count++ {
		here := &place{up: at, index: count}
		entry := s.items
		if count < len(s.prefix) {
			entry = s.prefix[count]
		}
		end, no := run.value(entry, i, depth+1, here)
		if no != nil {
			return i, no
		}
		if s.contains != nil {
			if _, no := run.value(s.contains, i, depth+1, here); no == nil {
				found++
			}
		}
		if s.unique {
			if seen == nil {
				seen = map[string]bool{}
			}
			plain, _ := run.plain(i, depth)
			if seen[plain] {
				return i, run.refuse(here, "is in the list twice")
			}
			seen[plain] = true
		}
		if run.left < 0 {
			return i, run.tooMuch()
		}
		i = run.next(end)
	}
	switch {
	case count < s.minItems:
		return i, run.refuse(at, "has fewer than "+itoa(s.minItems)+" entries")
	case s.maxItems >= 0 && count > s.maxItems:
		return i, run.refuse(at, "has more than "+itoa(s.maxItems)+" entries")
	case s.contains != nil && (found < s.minContains || found == 0 && s.minContains < 0 || s.maxContains >= 0 && found > s.maxContains):
		return i, run.refuse(at, "does not have the expected entries")
	}
	return i + 1, nil
}

func (run *schemaRun) object(s *apiSchema, i, depth int, at *place, strict bool) (int, *mismatch) {
	start := i
	var few [32]bool
	seen := few[:]
	if len(s.required) > len(few) {
		seen = make([]bool, len(s.required))
	}
	strict = strict && s.plainObject() && (s.closed || len(s.fields)+len(s.patterns) > 0)
	count := 0
	var names map[string]bool
	if s.needs != nil {
		names = map[string]bool{}
	}
	for i = run.space(i + 1); run.text[i] != '}'; count++ {
		here := &place{up: at, from: i}
		i = run.stringEnd(i)
		here.to = i
		name := run.str(here.from, i)
		i = run.space(run.space(i) + 1)
		end, known := -1, false
		var no *mismatch
		if field, ok := s.fields[name]; ok {
			known = true
			end, no = run.value(field, i, depth+1, here)
		}
		for _, p := range s.patterns {
			if no == nil && run.spend(patternWork*len(name)) && p.name.MatchString(name) {
				known = true
				end, no = run.value(p.schema, i, depth+1, here)
			}
		}
		switch {
		case no != nil || known:
		case s.extra != nil && s.extra.never, s.extra == nil && strict:
			no = run.refuse(here, notListed)
		case s.extra != nil:
			end, no = run.value(s.extra, i, depth+1, here)
		default:
			end = run.skip(i)
		}
		if no == nil && s.fieldNames != nil {
			if _, bad := run.fits(s.fieldNames, here.from, depth+1, here, false); bad != nil {
				no = run.refuse(here, "has a name that is not allowed")
			}
		}
		if no != nil {
			return i, no
		}
		if run.left < 0 {
			return i, run.tooMuch()
		}
		if number, ok := s.required[name]; ok {
			seen[number] = true
		}
		if names != nil {
			names[name] = true
		}
		i = run.next(end)
	}
	for number, name := range s.requiredNames {
		if !seen[number] {
			return i, run.missing(at, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(s.needs)) {
		for _, other := range s.needs[name] {
			if names[name] && !names[other] {
				return i, run.missing(at, other)
			}
		}
	}
	switch {
	case count < s.minFields:
		return i, run.refuse(at, "has fewer than "+itoa(s.minFields)+" fields")
	case s.maxFields >= 0 && count > s.maxFields:
		return i, run.refuse(at, "has more than "+itoa(s.maxFields)+" fields")
	}
	for _, name := range slices.Sorted(maps.Keys(s.needsForm)) {
		if run.hasField(start, name) {
			if _, no := run.fits(s.needsForm[name], start, depth, at, false); no != nil {
				return i, no
			}
		}
	}
	return i + 1, nil
}

func (run *schemaRun) missing(at *place, name string) *mismatch {
	return &mismatch{run: run, at: at, field: name, problem: "is missing"}
}

func (run *schemaRun) hasField(i int, name string) bool {
	for i = run.space(i + 1); run.text[i] != '}'; {
		from := i
		i = run.stringEnd(i)
		if run.str(from, i) == name {
			return true
		}
		i = run.next(run.skip(run.space(run.space(i) + 1)))
	}
	return false
}

// combined applies the other schemas that belong to the same value.
func (run *schemaRun) combined(s *apiSchema, i, depth int, at *place) *mismatch {
	if s.ref != nil {
		if _, no := run.fits(s.ref, i, depth, at, false); no != nil {
			return no
		}
	}
	for _, x := range s.all {
		if _, no := run.fits(x, i, depth, at, false); no != nil {
			return no
		}
	}
	if len(s.any) > 0 {
		if n, no := run.howMany(s.any, 1, i, depth, at); n == 0 {
			return no
		}
	}
	if len(s.one) > 0 {
		if n, no := run.howMany(s.one, 2, i, depth, at); n == 0 {
			return no
		} else if n > 1 {
			return run.refuse(at, "fits more than one of the listed forms")
		}
	}
	if s.not != nil {
		if _, no := run.fits(s.not, i, depth, at, false); no == nil {
			return run.refuse(at, "has a form that is not allowed")
		}
	}
	if s.when != nil {
		next := s.then
		if _, no := run.fits(s.when, i, depth, at, false); no != nil {
			next = s.other
		}
		if next != nil {
			if _, no := run.fits(next, i, depth, at, false); no != nil {
				return no
			}
		}
	}
	if run.left < 0 {
		return run.tooMuch() // what was skipped above did not decide anything
	}
	return nil
}

// howMany counts the forms that fit, up to enough. When none does and only one has the
// right type, its problem is the one worth telling.
func (run *schemaRun) howMany(forms []*apiSchema, enough, i, depth int, at *place) (count int, why *mismatch) {
	near := 0
	for _, form := range forms {
		_, no := run.fits(form, i, depth, at, false)
		if run.left < 0 {
			return 0, run.tooMuch()
		}
		if no == nil {
			if count++; count == enough {
				return count, nil
			}
		} else if !no.kind || no.at != at {
			near++
			why = no
		}
	}
	if near != 1 {
		why = run.refuse(at, "fits none of the listed forms")
	}
	return count, why
}

// ---- Reading the text ------------------------------------------------------------------------

func (run *schemaRun) space(i int) int {
	for i < len(run.text) {
		switch run.text[i] {
		case ' ', '\t', '\n', '\r':
			i++
			run.left--
		default:
			return i
		}
	}
	return i
}

// next goes from the end of an entry to the next one or to the closing bracket.
func (run *schemaRun) next(i int) int {
	if i = run.space(i); run.text[i] == ',' {
		i = run.space(i + 1)
	}
	return i
}

func (run *schemaRun) stringEnd(i int) int {
	start := i
	for i++; run.text[i] != '"'; i++ {
		if run.text[i] == '\\' {
			i++
		}
	}
	run.left -= i - start
	return i + 1
}

// skip returns the end of the value at i.
func (run *schemaRun) skip(i int) int {
	depth := 0
	for i < len(run.text) {
		switch run.text[i] {
		case '"':
			i = run.stringEnd(i)
			if depth == 0 {
				return i
			}
			continue
		case '{', '[':
			depth++
		case '}', ']':
			if depth--; depth < 0 {
				return i // the end of a number
			}
			if depth == 0 {
				return i + 1
			}
		case ',', ' ', '\t', '\n', '\r':
			if depth == 0 {
				return i
			}
		}
		i++
		run.left--
	}
	return i
}

func (run *schemaRun) str(from, to int) string {
	raw := run.text[from+1 : to-1]
	if !slices.Contains(raw, '\\') {
		return string(raw)
	}
	var s string
	_ = json.Unmarshal(run.text[from:to], &s)
	return s
}

// plain writes a value so that equal values give equal texts: 1.0 and 1, "\u0061" and "a",
// fields in any order.
func (run *schemaRun) plain(i, depth int) (string, int) {
	start := i
	switch run.text[i] {
	case '"':
		end := run.stringEnd(i)
		return strconv.Quote(run.str(i, end)), end
	case '[', '{':
		if depth > jsonDepth || !run.spend(stepWork) {
			run.left = -1
			return "", i
		}
		closing := run.text[i] + 2
		var parts []string
		for i = run.space(i + 1); run.text[i] != closing && run.left >= 0; {
			name := ""
			if closing == '}' {
				from := i
				i = run.stringEnd(i)
				name = strconv.Quote(run.str(from, i)) + ":"
				i = run.space(run.space(i) + 1)
			}
			part, end := run.plain(i, depth+1)
			parts = append(parts, name+part)
			i = run.next(end)
		}
		if closing == '}' {
			slices.Sort(parts)
		}
		run.left -= i - start
		return string(run.text[start]) + strings.Join(parts, ",") + string(closing), i + 1
	case 't', 'f', 'n':
		end := run.skip(i)
		return string(run.text[i:end]), end
	}
	end := run.skip(i)
	return parseNumber(string(run.text[i:end])).String(), end
}

// ---- Names for people --------------------------------------------------------------------------

func (run *schemaRun) nameOf(at *place, field string) string {
	var parts []string
	if field != "" {
		parts = append(parts, "."+safeName(field))
	}
	for ; at.up != nil; at = at.up {
		if at.to > 0 {
			parts = append(parts, "."+safeName(run.str(at.from, at.to)))
		} else {
			parts = append(parts, "["+itoa(at.index)+"]")
		}
	}
	if len(parts) == 0 {
		return at.label
	}
	slices.Reverse(parts)
	return at.label + " " + clip(strings.TrimPrefix(strings.Join(parts, ""), "."), 120)
}

// safeName: a name that a stranger chose must not look like a part of our sentence.
func safeName(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("_-.$@:/[]", r) {
			return r
		}
		return '_'
	}, clip(name, 60))
}

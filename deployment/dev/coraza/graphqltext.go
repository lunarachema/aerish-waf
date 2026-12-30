package main

// Counting what a GraphQL text asks for: how deep, how many aliases and fields at the root,
// and whether it asks about the schema (graphql.go decides about the numbers).
//
// This is no parser. It reads on after everything it does not expect and only says that the
// text is broken, because the servers refuse such a text themselves. What matters is where a
// quoted text or a comment ends: a mistake there would hide the rest. Servers differ in that,
// so a text with such a place is read in every way that a common server has (reading).
//
// The text is read once from the start to the end, and a fragment is counted once, whatever
// number of places uses it. Twenty fragments that each use the next one twice stand for a
// million fields, and cost as much as twenty fragments.

import (
	"bytes"
	"unicode"
	"unicode/utf8"
)

const (
	graphqlNesting   = 200       // brackets in each other, of any kind
	graphqlFragments = 10_000    // uses of fragments in one text, and also operations and fragments
	graphqlMost      = 1_000_000 // counting stops here
	graphqlNoEnd     = 2 * graphqlMost
)

// graphqlCount is what one operation asks for, with its fragments.
type graphqlCount struct {
	depth     int // fields in each other; graphqlNoEnd: a fragment that contains itself
	aliases   int
	roots     int  // fields at the root
	schema    bool // __schema or __type
	fragments bool // more than graphqlFragments of something
}

func (c *graphqlCount) atLeast(other graphqlCount) {
	c.depth, c.aliases, c.roots = max(c.depth, other.depth), max(c.aliases, other.aliases), max(c.roots, other.roots)
	c.schema, c.fragments = c.schema || other.schema, c.fragments || other.fragments
}

// reading is how one kind of server reads. The specification is the zero value.
type reading struct {
	lines  lineEnds
	quotes quoteEnds
	// ends: a text in " ends with the line, without a complaint (graphql-go-tools).
	ends bool
}

// lineEnds says which characters end a comment.
type lineEnds int

const (
	endsAsWritten lineEnds = iota // \n and \r, as in the specification
	endsOnlyLF                    // \n
	endsUnicode                   // also U+2028 and U+2029, as in older versions of graphql-java
)

// quoteEnds says where a text in """ ends.
type quoteEnds int

const (
	quotesFirst       quoteEnds = iota // at the first """ without \ in front, as in the specification
	quotesWholeRun                     // all quotes in a row belong to the end (gqlgen)
	quotesFive                         // up to five of them do, and "\""" is an end as well (graphql-ruby, the part in C)
	quotesThreeOrFive                  // three, or five when there are so many; \ only hides exactly three (graphql-ruby)
	quotesPairs                        // \\""" is \ and the end (Hasura)
	quotesUnclosed                     // without an end it is "" and the start of another text, also behind \""" (async-graphql, Hasura)
	quotesNone                         // """ is always "" and the start of another text (graph-gophers, which differs in more)
)

// countGraphQL returns the largest numbers of all operations in a text, whatever common server
// reads it. problem says why no server can; what was found until then, and behind it, still
// counts.
func countGraphQL(text []byte) (count graphqlCount, problem string) {
	count, problem, overLine := readGraphQL(text, reading{})
	also := func(r reading) {
		more, _, _ := readGraphQL(text, r)
		count.atLeast(more)
	}
	lone := loneCR(text)
	if lone {
		also(reading{lines: endsOnlyLF})
	}
	if bytes.Contains(text, []byte("\u2028")) || bytes.Contains(text, []byte("\u2029")) {
		also(reading{lines: endsUnicode})
	}
	if overLine {
		also(reading{ends: true})
	}
	blocks := bytes.Contains(text, []byte(`"""`))
	if !blocks && problem == "" && !bytes.Contains(text, []byte("//")) && !bytes.Contains(text, []byte("/*")) {
		return count, problem
	}
	// These differ also in honest texts, where they take a part of a long text for fields. That
	// makes no sense as a whole, and then no server takes it that way.
	complete := func(r reading) {
		if more, wrong, _ := readGraphQL(text, r); wrong == "" {
			count.atLeast(more)
			problem = ""
		}
	}
	complete(reading{quotes: quotesNone})
	if !blocks {
		return count, problem
	}
	long, masked := bytes.Contains(text, []byte(`""""`)), bytes.Contains(text, []byte(`\"""`))
	if long || masked {
		complete(reading{quotes: quotesFive})
	}
	if long {
		complete(reading{quotes: quotesWholeRun})
		complete(reading{quotes: quotesThreeOrFive})
		if lone {
			complete(reading{quotes: quotesThreeOrFive, lines: endsOnlyLF})
		}
	}
	if masked {
		complete(reading{quotes: quotesPairs})
		complete(reading{quotes: quotesUnclosed})
	}
	return count, problem
}

// loneCR finds a \r without \n behind it.
func loneCR(text []byte) bool {
	for {
		at := bytes.IndexByte(text, '\r')
		if at < 0 {
			return false
		}
		if at+1 == len(text) || text[at+1] != '\n' {
			return true
		}
		text = text[at+2:]
	}
}

type graphqlText struct {
	reading
	text     []byte
	i        int
	problem  string
	overLine bool // a text in " goes over the end of the line
	endless  bool // from here on no text in """ has an end

	parts []graphqlPart
	uses  []graphqlUse
	names map[string]int // of the fragments, number in parts
	over  graphqlCount   // what is certain without counting on
}

// graphqlPart is an operation or a fragment. Two fragments with the same name are one, because
// servers differ in which of them they take, if any.
type graphqlPart struct {
	graphqlCount
	fragment bool
	use      int // the last one, plus one; 0 = it uses none

	state int // see resolve
	above int // levels above it on the way to it
}

// graphqlUse is "...Name" in a part.
type graphqlUse struct {
	name  []byte
	level int // of the fields beside it, 1 = the root of the part
	next  int // the use before it in the same part, plus one
}

func readGraphQL(text []byte, r reading) (count graphqlCount, problem string, overLine bool) {
	g := &graphqlText{text: text, reading: r}
	g.read()
	count = g.over
	for i := range g.parts {
		if !g.parts[i].fragment {
			g.resolve(i)
			count.atLeast(g.parts[i].graphqlCount)
		}
	}
	return count, g.problem, g.overLine
}

func (g *graphqlText) broken(problem string) {
	if g.problem == "" {
		g.problem = problem
	}
}

const (
	graphqlUnfinished = "it ends in the middle"
	graphqlStranger   = "it has a character that has no place there"
)

// read goes through the definitions. Between them and in front of their "{" depth is 0.
func (g *graphqlText) read() {
	var fields [graphqlNesting]bool // for each open "{": it belongs to a field
	depth, level := 0, 0            // open "{", and those of fields
	part := -1                      // the definition that is read
	inline, directive := false, false
	for {
		g.ignored()
		if g.i >= len(g.text) {
			break
		}
		if len(g.parts) > graphqlFragments { // "{}{}{}..." would take 30 times its length in memory
			g.over.fragments = true
			return
		}
		switch c := g.text[g.i]; {
		case g.letter(true) > 0:
			name := g.name()
			switch {
			case directive:
				directive = false
			case depth > 0:
				inline = false
				g.field(&g.parts[part], name, level)
			case part < 0:
				part = g.define(string(name) == "fragment")
			}
			continue
		case c == '{':
			if depth == len(fields) {
				g.over.depth = graphqlNesting + 1
				return
			}
			if part < 0 {
				part = g.define(false)
			}
			if fields[depth] = !inline; !inline {
				level++
			}
			depth++
			inline = false
			g.parts[part].depth = max(g.parts[part].depth, level)
		case c == '}':
			if depth == 0 {
				g.broken(graphqlStranger)
				break
			}
			if depth--; fields[depth] {
				level--
			}
			if inline = false; depth == 0 {
				part = -1
			}
		case c == '(':
			if !g.values(depth) {
				return
			}
			continue
		case c == '@':
			directive = true
		case c == '"':
			if depth > 0 || part >= 0 { // in front of a definition it describes it
				g.broken(graphqlStranger)
			}
			g.quoted()
			continue
		case c == '.':
			if !g.dots() || depth == 0 {
				g.broken(graphqlStranger)
				continue
			}
			inline = g.spread(&g.parts[part], level)
			if g.over.fragments {
				return
			}
			continue
		case depth > 0 && (c == '!' || c == '?' || c == '[' || c == ']'):
			// "name!" and "list[!]" say that a field must not be null. Some servers know that.
		case depth > 0 && c == ':':
			// In front of it is a name that only some servers accept, such as "é".
			g.parts[part].aliases++
			g.broken(graphqlStranger)
		default:
			g.broken(graphqlStranger)
		}
		g.i++
	}
	if depth > 0 || part >= 0 {
		g.broken(graphqlUnfinished)
	}
}

// define begins an operation or a fragment and returns its number.
func (g *graphqlText) define(fragment bool) int {
	if fragment {
		g.ignored()
		name := string(g.name())
		if at, ok := g.names[name]; ok {
			return at
		}
		if g.names == nil {
			g.names = map[string]int{}
		}
		g.names[name] = len(g.parts)
	}
	g.parts = append(g.parts, graphqlPart{fragment: fragment})
	return len(g.parts) - 1
}

// field counts one field. name may turn out to be its alias.
func (g *graphqlText) field(p *graphqlPart, name []byte, level int) {
	g.ignored()
	if g.i < len(g.text) && g.text[g.i] == ':' {
		p.aliases++
		g.i++
		g.ignored()
		if name = g.name(); len(name) == 0 {
			g.broken(graphqlStranger)
		}
	}
	if level == 1 {
		p.roots++
	}
	// Names with "__" belong to GraphQL. Some applications can be asked for their schema below
	// another field as well, so the level does not matter.
	if string(name) == "__schema" || string(name) == "__type" {
		p.schema = true
	}
}

// dots reads "...". graph-gophers also takes ". . .", so that counts as well.
func (g *graphqlText) dots() bool {
	together := bytes.HasPrefix(g.text[g.i:], []byte("..."))
	for range 3 {
		if g.ignored(); g.i >= len(g.text) || g.text[g.i] != '.' {
			return false
		}
		g.i++
	}
	if !together && g.quotes != quotesNone {
		g.broken(graphqlStranger)
	}
	return true
}

// spread reads what follows "...". inline: the next "{" holds more fields of the same level.
func (g *graphqlText) spread(p *graphqlPart, level int) (inline bool) {
	g.ignored()
	name := g.name()
	switch string(name) {
	case "on":
		g.ignored()
		g.name()
		return true
	case "":
		return true
	}
	if len(g.uses) == graphqlFragments {
		g.over.fragments = true
		return false
	}
	g.uses = append(g.uses, graphqlUse{name: name, level: level, next: p.use})
	p.use = len(g.uses)
	return false
}

// values skips what stands in round brackets. false = the brackets go too deep.
func (g *graphqlText) values(depth int) bool {
	open := 0
	for {
		g.ignored()
		if g.i >= len(g.text) {
			g.broken(graphqlUnfinished)
			return true
		}
		switch g.text[g.i] {
		case '"':
			g.quoted()
			continue
		case '(', '[', '{':
			if open++; depth+open > graphqlNesting {
				g.over.depth = graphqlNesting + 1
				return false
			}
		case ')', ']', '}':
			if open--; open == 0 {
				g.i++
				return true
			}
		}
		g.i++
	}
}

// ---- Characters --------------------------------------------------------------------------

func isNameStart(c byte) bool { return c == '_' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' }

// letter returns the length of the letter that stands here, 0 when there is none. graph-gophers
// takes those of all languages.
func (g *graphqlText) letter(first bool) int {
	c := g.text[g.i]
	switch {
	case isNameStart(c), !first && '0' <= c && c <= '9':
		return 1
	case c < utf8.RuneSelf || g.quotes != quotesNone:
		return 0
	}
	if r, size := utf8.DecodeRune(g.text[g.i:]); unicode.IsLetter(r) || !first && unicode.IsDigit(r) {
		return size
	}
	return 0
}

// name reads a name, which is empty when there is none.
func (g *graphqlText) name() []byte {
	from := g.i
	for g.i < len(g.text) {
		size := g.letter(g.i == from)
		if size == 0 {
			break
		}
		g.i += size
	}
	return g.text[from:g.i]
}

// ignored skips what has no meaning between words: spaces, commas, comments, byte order marks,
// and "&" for Absinthe.
func (g *graphqlText) ignored() {
	for g.i < len(g.text) {
		switch c := g.text[g.i]; c {
		case ' ', '\t', '\n', '\r', ',', '&':
			g.i++
		case '#':
			for g.i++; g.i < len(g.text) && !g.lineEnd(); {
				g.i++
			}
		case 0xef:
			if !bytes.HasPrefix(g.text[g.i:], utf8BOM) {
				return
			}
			g.i += len(utf8BOM)
		case 0xe2:
			if g.lines != endsUnicode || !g.lineEnd() {
				return
			}
			g.i += len("\u2028")
		case '/':
			if g.quotes != quotesNone || !g.goComment() {
				return
			}
		default:
			return
		}
	}
}

// goComment skips // and /* */, which graph-gophers knows because it reads with the scanner
// for Go.
func (g *graphqlText) goComment() bool {
	rest, end := g.text[g.i:], 0
	switch {
	case bytes.HasPrefix(rest, []byte("//")):
		if end = bytes.IndexByte(rest, '\n'); end < 0 {
			end = len(rest)
		}
	case bytes.HasPrefix(rest, []byte("/*")):
		if end = bytes.Index(rest[2:], []byte("*/")) + 4; end < 4 {
			return false
		}
	default:
		return false
	}
	g.i += end
	return true
}

func (g *graphqlText) lineEnd() bool {
	switch g.text[g.i] {
	case '\n':
		return true
	case '\r':
		return g.lines != endsOnlyLF
	case 0xe2:
		rest := g.text[g.i:]
		return g.lines == endsUnicode && len(rest) > 2 && rest[1] == 0x80 && rest[2]&^1 == 0xa8
	}
	return false
}

// quoted skips "text" or """text""". A line cannot end in the first kind. For the servers that
// let it, the text goes on or ends there; the others refuse everything.
func (g *graphqlText) quoted() {
	if g.quotes != quotesNone && bytes.HasPrefix(g.text[g.i:], []byte(`"""`)) {
		g.blockText()
		return
	}
	for g.i++; g.i < len(g.text); g.i++ {
		switch g.text[g.i] {
		case '"':
			g.i++
			return
		case '\\':
			g.i++
		case '\n', '\r':
			if g.quotes == quotesNone && g.text[g.i] == '\r' {
				continue // no end of a line for it
			}
			g.overLine = true
			g.broken("a text in it goes over the end of the line")
			if g.ends {
				return
			}
		}
	}
	g.i = len(g.text)
	g.broken(graphqlUnfinished)
}

func (g *graphqlText) blockText() {
	start := g.i
	masked := -1 // behind the last \"""
	for g.i += 3; !g.endless; {
		at := bytes.Index(g.text[g.i:], []byte(`"""`))
		if at < 0 {
			g.endless = true // or a visitor had the rest looked through again and again
			break
		}
		from := g.i + at
		size, hidden := g.quoteEnd(from)
		if !hidden {
			g.i = from + size
			return
		}
		masked, g.i = from+size, from+3
	}
	// graphql-java and graphql-ruby look for the longest match that works. When \""" is the last
	// one, it is the end. Others, and all of them when there is none, take two quotes for an
	// empty text, and the third one begins the next.
	if g.i = start + 2; masked >= 0 && g.quotes != quotesPairs && g.quotes != quotesUnclosed {
		g.i = masked
	}
}

// quoteEnd looks at three or more quotes: how many of them are the end of the text, unless they
// are hidden by a \ in front. Everything before g.i was looked at.
func (g *graphqlText) quoteEnd(from int) (size int, hidden bool) {
	most := len(g.text) - from
	if size = 3; g.quotes != quotesWholeRun {
		most = min(most, 5) // so that a million quotes are not counted again and again
	}
	for size < most && g.text[from+size] == '"' {
		size++
	}
	hidden = g.text[from-1] == '\\'
	switch g.quotes {
	case quotesWholeRun:
	case quotesFive:
		hidden = hidden && (from-2 < g.i || g.text[from-2] != '"')
	case quotesThreeOrFive:
		if hidden = hidden && size == 3; size == 4 {
			size = 3
		}
	case quotesPairs:
		before := from
		for before > g.i && g.text[before-1] == '\\' {
			before--
		}
		return 3, (from-before)%2 == 1
	default:
		size = 3
	}
	return size, hidden
}

// ---- Fragments ---------------------------------------------------------------------------

const (
	partCounted   = 1 // its fragments are included
	partOnTheWay  = 2 // they are being counted
	partUntouched = 0
)

// resolve adds the fragments to a part. It keeps its own list of what it is in the middle of,
// because a visitor chooses how many fragments use each other.
func (g *graphqlText) resolve(first int) {
	type step struct {
		part int
		use  int // the next one, plus one
	}
	if len(g.uses) == 0 {
		return
	}
	g.parts[first].state = partOnTheWay
	way := []step{{first, g.parts[first].use}}
	for len(way) > 0 {
		at := &way[len(way)-1]
		p := &g.parts[at.part]
		if at.use == 0 {
			p.state = partCounted
			way = way[:len(way)-1]
			continue
		}
		use := &g.uses[at.use-1]
		number, known := g.names[string(use.name)]
		if !known {
			at.use = use.next // the servers refuse it
			continue
		}
		f := &g.parts[number]
		switch f.state {
		case partUntouched:
			// It is counted first, and then this use is looked at again.
			f.state, f.above = partOnTheWay, p.above+use.level-1
			way = append(way, step{number, f.use})
			continue
		case partOnTheWay:
			// It contains itself. That has no end only when each round goes deeper.
			if p.above+use.level-1 > f.above {
				p.depth = graphqlNoEnd
			}
		case partCounted:
			p.include(&f.graphqlCount, use.level)
		}
		at.use = use.next
	}
}

func (p *graphqlPart) include(f *graphqlCount, level int) {
	p.depth = min(max(p.depth, level-1+f.depth), graphqlNoEnd)
	p.aliases = min(p.aliases+f.aliases, graphqlMost)
	if level == 1 {
		p.roots = min(p.roots+f.roots, graphqlMost)
	}
	p.schema = p.schema || f.schema
}

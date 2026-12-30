package main

// api_security.graphql: how much one GraphQL request may ask for. All GraphQL goes to one
// address, and one request can hold a thousand logins ("a1: login(...) a2: login(...)"), so
// neither the limits of requests nor the attack inspection see that.
//
//   - max_depth: fields in each other, { a { b } } is 2.
//   - max_aliases: other names for fields. Without one the same field cannot be asked for
//     twice with different values.
//   - max_root_fields: fields at the root of a query.
//   - max_batch: queries in one request.
//   - introspection "block": no questions about the schema (__schema, __type).
//
// The first three count for one query with its fragments (graphqltext.go), so together a
// request can hold max_batch times as much. What counts is the largest number that any common
// server may see: every "query" that stands there twice is judged, and texts are looked for
// whatever type the request names, because some servers do not look at it.
//
// Limits: a body that is larger than 4 MB, compressed or in a character set that hides its
// text cannot be checked and counts as too much. Of a form with files only the part before the
// first file is held back; the rest is followed while it is sent (graphqlupload.go). A text
// that cannot be read is recorded and passes, because the server will refuse it. Queries that
// the server knows by a number (persisted queries) have no text to check. WebSocket and gRPC
// messages are not looked at.

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

type graphqlCfg struct {
	Mode          string   `json:"mode"`            // off | monitor | block; missing = off
	Paths         []string `json:"paths"`           // each covers what is below it; missing = /graphql
	MaxDepth      *int     `json:"max_depth"`       // missing = 15
	MaxAliases    *int     `json:"max_aliases"`     // missing = 15
	MaxRootFields *int     `json:"max_root_fields"` // missing = 20
	MaxBatch      *int     `json:"max_batch"`       // missing = 10
	Introspection string   `json:"introspection"`   // allow | block; missing = allow
}

type graphqlRules struct {
	block                        bool
	paths                        []pathMatcher
	wordPress                    bool // also every address with ?graphql
	depth, aliases, roots, batch int
	hideSchema                   bool
}

// compileGraphQL returns nil when it is off.
func compileGraphQL(cfg graphqlCfg, report reportFunc) *graphqlRules {
	at := func(field, message string) { report("api_security.graphql."+field, message) }
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode != "monitor" && mode != "block" {
		if mode != "" && mode != "off" {
			at("mode", "Unknown value, so GraphQL is not limited.")
		}
		return nil
	}
	g := &graphqlRules{
		block:   mode == "block",
		depth:   numberWithin(cfg.MaxDepth, 1, graphqlNesting, 15, "max_depth", at),
		aliases: numberWithin(cfg.MaxAliases, 0, 100_000, 15, "max_aliases", at),
		roots:   numberWithin(cfg.MaxRootFields, 1, 100_000, 20, "max_root_fields", at),
		batch:   numberWithin(cfg.MaxBatch, 1, 1000, 10, "max_batch", at),
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Introspection)) {
	case "", "allow":
	case "block":
		g.hideSchema = true
	default:
		at("introspection", "Unknown value, so questions about the schema are allowed.")
	}
	for i, path := range cfg.Paths {
		if path = strings.TrimSpace(path); path == "" {
			continue
		}
		if strings.ContainsAny(path, "*?") {
			at("paths["+itoa(i)+"]", "The characters * and ? have no meaning here. Write how the path begins.")
		}
		if short := strings.TrimRight(path, "/"); short != "" {
			path = short // "/graphql/" means "/graphql" as well
		}
		m, problem := newPathMatcher("prefix", path, true)
		if problem != "" {
			at("paths["+itoa(i)+"]", problem+" This path is not checked.")
			continue
		}
		g.paths = append(g.paths, m)
		g.wordPress = g.wordPress || strings.HasSuffix(strings.ToLower(path), "/graphql")
	}
	if len(g.paths) == 0 {
		if len(cfg.Paths) > 0 {
			at("paths", "No usable path in the list, so /graphql is checked.")
		}
		m, _ := newPathMatcher("prefix", "/graphql", true)
		g.paths, g.wordPress = []pathMatcher{m}, true
	}
	return g
}

// numberWithin returns a number of the settings, or the nearest one that is possible.
func numberWithin(n *int, least, most, missing int, field string, report reportFunc) int {
	switch {
	case n == nil:
		return missing
	case *n < least:
		report(field, fmt.Sprintf("%d is too small, %d is used.", *n, least))
		return least
	case *n > most:
		report(field, fmt.Sprintf("%d is too large, %d is used.", *n, most))
		return most
	}
	return *n
}

func (g *graphqlRules) covers(r *http.Request) bool {
	paths := pathReadings(r)
	for i := range g.paths {
		if g.paths[i].matchesAny(paths) {
			return true
		}
	}
	return g.wordPress && r.URL.RawQuery != "" && asksWordPress(r.URL.RawQuery)
}

// asksWordPress: WPGraphQL answers at /graphql, and at every address with ?graphql.
func asksWordPress(raw string) bool {
	for more := true; more; {
		var pair string
		pair, raw, more = strings.Cut(raw, "&")
		name, _, _ := strings.Cut(pair, "=")
		if name, _, _ = strings.Cut(argName(name), "\x00"); strings.EqualFold(name, "graphql") {
			return true
		}
	}
	return false
}

// check returns what is too much: refused, or observed when the site only watches or the text
// cannot be read.
func (g *graphqlRules) check(r *http.Request) (refused, observed *refusal) {
	if g == nil || !g.covers(r) {
		return nil, nil
	}
	run := &graphqlRun{rules: g}
	body, err := run.takeBody(r)
	if size := len(r.URL.RawQuery) + body.size(); err == nil && size > 0 {
		err = inTurn(r, turn{heavy: heavy(size, 0)}, func() {
			run.arguments(r.URL.RawQuery, false, "query")
			run.readBody(body)
			run.chosen(r.URL.RawQuery)
		})
	}
	if err != nil {
		busy := errNoHeavyTurn // also for a visitor who left, and reads no answer
		_ = errors.As(err, &busy)
		return &refusal{status: http.StatusServiceUnavailable, threat: overloadThreat, busy: busy}, nil
	}
	return run.outcome()
}

// graphqlRun is one request.
type graphqlRun struct {
	rules *graphqlRules
	graphqlCount
	texts   int    // queries that were found
	entries int    // queries that a list announces, with or without a text
	closed  string // why the request cannot be checked
	broken  string // why a text cannot be read
}

func (run *graphqlRun) outcome() (refused, observed *refusal) {
	var too []string
	limit := func(n int, what string, most int) {
		if n > most {
			too = append(too, fmt.Sprintf("%s (limit %d)", what, most))
		}
	}
	switch g := run.rules; {
	case run.depth == graphqlNoEnd:
		too = append(too, "a fragment that contains itself has no end")
	case run.depth > graphqlNesting:
		limit(run.depth, "a depth of more than "+itoa(graphqlNesting), g.depth)
	default:
		limit(run.depth, "a depth of "+itoa(run.depth), g.depth)
	}
	limit(run.aliases, itoa(run.aliases)+" aliases", run.rules.aliases)
	limit(run.roots, itoa(run.roots)+" fields at the root", run.rules.roots)
	batch := max(run.texts, run.entries)
	limit(batch, itoa(batch)+" queries in one request", run.rules.batch)
	if run.fragments {
		too = append(too, "more than "+itoa(graphqlFragments)+" operations, fragments or uses of them")
	}
	if run.schema && run.rules.hideSchema {
		too = append(too, "a question about the schema")
	}
	if run.closed != "" {
		too = append(too, run.closed)
	}
	switch {
	case len(too) > 0:
		no := refuse("graphql", "GraphQL: "+strings.Join(too, ", "))
		if run.rules.block {
			return no, nil
		}
		return nil, no
	case run.broken != "":
		return nil, refuse("graphql", "GraphQL: the text cannot be read, "+run.broken)
	}
	return nil, nil
}

// ---- Finding the texts -------------------------------------------------------------------

// text judges one GraphQL text. another: it is a different way to read one that is judged as
// well, so it is no further query, and it does not matter when it makes no sense.
func (run *graphqlRun) text(text []byte, another bool) {
	if len(bytes.TrimLeft(text, " \t\r\n,\ufeff")) == 0 {
		return
	}
	if !another {
		run.texts++
	}
	if run.texts > run.rules.batch {
		return // that is too much already
	}
	count, problem := countGraphQL(text)
	run.atLeast(count)
	if problem != "" && !another && run.broken == "" {
		run.broken = problem
	}
}

// arguments judges every query in an address or a form. Servers take the first, the last, or
// all of them joined with a comma, which has no meaning in GraphQL. another: see text.
func (run *graphqlRun) arguments(raw string, another bool, names ...string) (found int) {
	var joined []byte
	each := func(pair string, part bool) {
		name, value, _ := strings.Cut(pair, "=")
		name, _, _ = strings.Cut(argName(name), "\x00")
		if !foldsToAny(name, names) {
			return
		}
		read := func(text string, another bool) {
			if len(names) == 1 {
				run.text([]byte(text), another)
			} else {
				run.any([]byte(text), another)
			}
		}
		text := decodePercent(strings.ReplaceAll(value, "+", " "), false)
		read(text, part || another)
		if other := decodePercent(value, true); other != text { // %u0022
			read(other, true)
		}
		if !part {
			if found++; found > 1 {
				joined = append(joined, ',')
			}
			joined = append(joined, text...)
		}
	}
	for more := raw != ""; more; {
		var pair string
		pair, raw, more = strings.Cut(raw, "&")
		each(pair, false)
		for rest, part, some := pair, "", strings.Contains(pair, ";"); some; {
			part, rest, some = strings.Cut(rest, ";")
			each(part, true)
		}
	}
	if found > 1 && run.texts <= run.rules.batch {
		run.text(joined, true)
	}
	return found
}

// chosen counts the operations of ?batchOperations=[a,b], with which Hot Chocolate carries out
// several of the same text.
func (run *graphqlRun) chosen(raw string) {
	for _, list := range queryValues(raw, func(name string) bool { return strings.EqualFold(name, "batchOperations") }) {
		run.entries = max(run.entries, 1+strings.Count(list, ","))
	}
}

func foldsToAny(name string, names []string) bool {
	for _, n := range names {
		if strings.EqualFold(name, n) {
			return true
		}
	}
	return false
}

// any judges a text that is JSON or GraphQL. The first characters tell: a selection cannot
// begin with a quote, and JSON cannot begin with a name. Some readers of JSON take names
// without quotes, so then both are tried.
func (run *graphqlRun) any(text []byte, another bool) {
	w := &jsonWalk{text: text}
	if !w.more() {
		return
	}
	switch text[w.i] {
	case '[':
		run.json(text, another)
	case '{':
		w.i++
		if !w.more() || strings.IndexByte(`"'}/`, text[w.i]) >= 0 {
			run.json(text, another)
			return
		}
		run.text(text, another)
		run.json(text, true)
	default:
		run.text(text, another)
	}
}

// json judges one request {"query": "..."} or a list of them.
func (run *graphqlRun) json(text []byte, another bool) {
	w := &jsonWalk{text: text}
	if !w.more() {
		return
	}
	entries := 1
	if w.text[w.i] == '[' {
		entries = 0
		for w.i++; w.more() && w.text[w.i] != ']'; {
			switch w.text[w.i] {
			case ',':
				w.i++
			case '{':
				entries++
				w.object(func(key []byte) { entries += run.member(w, key, another) })
			default:
				entries++
				w.broken = true
				w.entry()
			}
		}
		w.broken = w.broken || w.i >= len(w.text)
	} else {
		w.object(func(key []byte) { entries += run.member(w, key, another) })
	}
	if !another {
		run.entries += entries
		if w.broken && run.broken == "" {
			run.broken = "it is not the JSON of a query"
		}
	}
}

// member reads one field of a request. more: the request stands for so many further ones.
func (run *graphqlRun) member(w *jsonWalk, key []byte, another bool) (more int) {
	if !w.more() {
		return 0
	}
	c := w.text[w.i]
	switch {
	case bytes.EqualFold(key, []byte("query")): // Go does not look at the case of a name
		if c == '"' || c == '\'' {
			run.text(w.word(), another)
			return 0
		}
		if !bytes.HasPrefix(w.text[w.i:], []byte("null")) {
			w.broken = true
		}
	case bytes.EqualFold(key, []byte("variables")) && c == '[':
		// The same query once for each entry; Hot Chocolate can do that.
		w.i++
		for w.more() && w.text[w.i] != ']' {
			if w.text[w.i] == ',' {
				w.i++
				continue
			}
			more++
			w.entry()
		}
		w.i++
		return max(0, more-1)
	}
	w.skip()
	return 0
}

// jsonWalk goes through JSON without insisting on correct JSON, so that whatever a forgiving
// reader accepts can be read here as well: comments, names without quotes, ' for ".
type jsonWalk struct {
	text   []byte
	i      int
	broken bool
}

// more goes to the next character that means something; false = there is none.
func (w *jsonWalk) more() bool {
	for w.i < len(w.text) {
		switch c := w.text[w.i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			w.i++
		case c == '#', c == '/' && w.i+1 < len(w.text) && w.text[w.i+1] == '/':
			for w.i < len(w.text) && w.text[w.i] != '\n' && w.text[w.i] != '\r' {
				w.i++
			}
		case c == '/' && w.i+1 < len(w.text) && w.text[w.i+1] == '*':
			end := bytes.Index(w.text[w.i+2:], []byte("*/"))
			if end < 0 {
				w.i = len(w.text)
				return false
			}
			w.i += end + 4
		default:
			return true
		}
	}
	return false
}

// object reads one that starts here. member is called where the value of each key starts, and
// has to read it.
func (w *jsonWalk) object(member func(key []byte)) {
	for w.i++; w.more(); {
		switch w.text[w.i] {
		case '}':
			w.i++
			return
		case ',':
			w.i++
		case ':', ']':
			w.broken = true
			w.i++
		case '{', '[':
			w.broken = true
			w.skip()
		default:
			key := w.word()
			if !w.more() || w.text[w.i] != ':' {
				w.broken = true
				continue
			}
			w.i++
			member(key)
		}
	}
	w.broken = true
}

// word reads a quoted text or what stands there without quotes.
func (w *jsonWalk) word() []byte {
	from := w.i
	if quote := w.text[w.i]; quote == '"' || quote == '\'' {
		escaped := false
		for w.i++; w.i < len(w.text) && w.text[w.i] != quote; w.i++ {
			if w.text[w.i] == '\\' {
				escaped = true
				w.i++
			}
		}
		if w.i >= len(w.text) {
			w.i, w.broken = len(w.text), true
			return unescapedJSON(w.text[from+1:], escaped)
		}
		w.i++
		return unescapedJSON(w.text[from+1:w.i-1], escaped)
	}
	for w.i++; w.i < len(w.text) && strings.IndexByte(" \t\r\n,:{}[]\"'/#", w.text[w.i]) < 0; {
		w.i++
	}
	return w.text[from:w.i]
}

// skip goes behind the value that starts here.
func (w *jsonWalk) skip() {
	for open := 0; w.more(); {
		switch w.text[w.i] {
		case '{', '[':
			open++
			w.i++
		case '}', ']':
			if open == 0 {
				w.broken = true // there is no value
				return
			}
			open--
			w.i++
		case ',', ':':
			if open == 0 {
				w.broken = true
				return
			}
			w.i++
		default:
			w.word()
		}
		if open == 0 {
			return
		}
	}
}

// entry is skip for a list, and always gets on.
func (w *jsonWalk) entry() {
	from := w.i
	if w.skip(); w.i == from {
		w.i++
	}
}

func unescapedJSON(text []byte, escaped bool) []byte {
	if !escaped {
		return text
	}
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		if text[i] != '\\' || i+1 == len(text) {
			out = append(out, text[i])
			continue
		}
		n := 2
		if text[i+1] == 'u' {
			n = min(6, len(text)-i)
		}
		out = appendUnescaped(out, text[i:i+n])
		i += n - 1
	}
	return out
}

// ---- The body ----------------------------------------------------------------------------

// graphqlBody is what was read of a body.
type graphqlBody struct {
	text    []byte
	charset string
	form    bool // name=value&name=value
	fields  []uploadField
}

func (b *graphqlBody) size() int {
	n := len(b.text)
	for _, f := range b.fields {
		n += len(f.text)
	}
	return n
}

const graphqlTooLarge = "a body of more than 4 MB, which cannot be checked"

// takeBody reads the body, or of a form with files what stands in front of them. An error
// means that it was not read for lack of memory.
func (run *graphqlRun) takeBody(r *http.Request) (b graphqlBody, err error) {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return b, nil
	}
	types := r.Header.Values("Content-Type")
	media, params := mediaType(r.Header.Get("Content-Type"))
	for _, other := range types[min(1, len(types)):] {
		if !strings.EqualFold(strings.TrimSpace(other), strings.TrimSpace(types[0])) {
			run.closed = "contradicting types of the body"
			return b, nil
		}
	}
	for _, line := range r.Header.Values("Content-Encoding") {
		if coding := strings.TrimSpace(line); coding != "" && !strings.EqualFold(coding, "identity") {
			run.closed = "a compressed body, which cannot be checked"
			return b, nil
		}
	}
	if strings.HasPrefix(media, "multipart/") {
		if params["boundary"] == "" {
			run.closed = "a form that cannot be read"
			return b, nil
		}
		b.fields = run.takeUpload(r, params["boundary"])
	} else {
		var whole bool
		b.text, whole = readBody(r, jsonCheckMax)
		b.charset, b.form = charsetOf(r.Header.Get("Content-Type")), media == "application/x-www-form-urlencoded"
		if len(b.text) > jsonCheckMax {
			run.closed = graphqlTooLarge
			return graphqlBody{}, nil
		} else if !whole {
			b = graphqlBody{} // it broke off, and whoever reads it next sees that
		}
	}
	if busy := bodyRefusal(r); busy != nil {
		return graphqlBody{}, busy
	}
	return b, nil
}

func (run *graphqlRun) readBody(b graphqlBody) {
	for _, f := range b.fields {
		if text, ok := readableText(f.text, f.charset); ok {
			run.any(text, false)
		} else {
			run.closed = graphqlCharset
		}
	}
	if len(b.text) == 0 {
		return
	}
	text, ok := readableText(b.text, b.charset)
	switch {
	case !ok:
		run.closed = graphqlCharset
	case b.form:
		// gqlgen takes a form that is none for the text of the query, older versions also one
		// that begins with "query=".
		if run.arguments(string(text), false, graphqlNames...) == 0 && bytes.HasPrefix(bytes.TrimLeft(text, " \t\r\n"), []byte("[")) {
			run.any(text, false)
		} else {
			run.any(bytes.TrimPrefix(text, []byte("query=")), true)
		}
	default:
		run.any(text, false)
		run.arguments(string(text), true, graphqlNames...) // a form that says it is something else
	}
}

const graphqlCharset = "a character set that cannot be checked"

// graphqlNames are the fields of a form in which servers look for a request.
var graphqlNames = []string{"query", "operations", "graphql"}

// charsetOf finds the character set also in a header that is badly formed.
func charsetOf(contentType string) string {
	_, params := mediaType(contentType)
	if set := params["charset"]; set != "" {
		return strings.ToLower(strings.TrimSpace(set))
	}
	_, rest, found := strings.Cut(strings.ToLower(contentType), "charset")
	if !found {
		return ""
	}
	set, _, _ := strings.Cut(strings.TrimLeft(rest, " ="), ";")
	return strings.Trim(set, " \t\"'")
}

// readableText returns the text as UTF-8. false: in this character set a quote may be other
// bytes than in ASCII. UTF-16 and UTF-32 are recognised by their first characters, as readers
// of JSON do, because those are always ASCII or a byte order mark.
func readableText(text []byte, charset string) ([]byte, bool) {
	if bytes.HasPrefix(text, utf8BOM) {
		return text[len(utf8BOM):], true
	}
	var head [4]byte
	copy(head[:], text)
	zeros := [4]bool{head[0] == 0, head[1] == 0, head[2] == 0, head[3] == 0}
	switch {
	case len(text) >= 4 && (head == [4]byte{0, 0, 0xfe, 0xff} || zeros == [4]bool{true, true, true, false}):
		return fromUnits(text, 4, true), true
	case len(text) >= 4 && (head == [4]byte{0xff, 0xfe, 0, 0} || zeros == [4]bool{false, true, true, true}):
		return fromUnits(text, 4, false), true
	case len(text) >= 2 && (head[0] == 0xfe && head[1] == 0xff || zeros[0] && !zeros[1]):
		return fromUnits(text, 2, true), true
	case len(text) >= 2 && (head[0] == 0xff && head[1] == 0xfe || !zeros[0] && zeros[1]):
		return fromUnits(text, 2, false), true
	}
	return text, readableCharsets[charset] || strings.HasPrefix(charset, "iso-8859-") || strings.HasPrefix(charset, "windows-125") ||
		strings.HasPrefix(charset, "utf-16") || strings.HasPrefix(charset, "utf-32") // it says so and is not
}

func fromUnits(text []byte, size int, bigEndian bool) []byte {
	out := make([]byte, 0, len(text)/size+len(text)/8)
	unit := func(i int) (n rune) {
		for k := range size {
			b := text[i+k]
			if !bigEndian {
				b = text[i+size-1-k]
			}
			n = n<<8 | rune(b)
		}
		return n
	}
	for i := 0; i+size <= len(text); i += size {
		c := unit(i)
		if size == 2 && utf16.IsSurrogate(c) && i+2*size <= len(text) {
			if pair := utf16.DecodeRune(c, unit(i+size)); pair != utf8.RuneError {
				c = pair
				i += size
			}
		}
		if c != 0xfeff || i > 0 {
			out = utf8.AppendRune(out, c)
		}
	}
	return out
}

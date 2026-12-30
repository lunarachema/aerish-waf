package main

// What a message in a WebSocket says, prepared for the rules.
//
// Text messages are read by their form and not by the announced protocol, because no server
// has to keep to that:
//   - JSON becomes named arguments with the names that a JSON body has (json.text), so the
//     exceptions of a site count for both. JSON inside of a value is read as well: ActionCable
//     and SockJS pack what the visitor wrote that way;
//   - a few words or numbers in front of JSON belong to a wrapper: 42["event",{...}] of
//     Socket.IO, 42/admin,17[...];
//   - the separator 0x1e of SignalR stands between messages of their own;
//   - a frame of STOMP has headers (websocket.destination) and a body, which may be JSON;
//   - everything else is one text with the name websocket.
//
// Nobody knows whether the application reads the message in the same way. So a value that is
// taken apart is dropped only when all of it was found again in its parts.
//
// Binary messages: MQTT, the MessagePack form of SignalR, Yjs, sound and pictures come this
// way, and what is no text cannot be judged by rules about text. But many servers read JSON
// also from a binary message (JSON.parse of Node.js, json.loads of Python, ReadJSON of
// gorilla/websocket), so a visitor who sends his attack as binary must not get through: what
// is text, or contains a whole JSON document, or is text for four fifths, is checked like
// text, also in UTF-16. The rest passes and is counted.

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/libinjection-go"
)

const (
	// messageRecords is how many messages in one are checked on their own. Further ones are
	// checked together.
	messageRecords = 16
	messageNested  = 3 // so often JSON in a value of JSON is taken apart
	stompHeaders   = 100
	recordEnd      = 0x1e

	mostDocuments = 5000  // in bytes that are no JSON; what follows is read as one
	documentDepth = 10000 // as in Go; Python reads less
	documentCut   = 64    // bytes of a document without an end that are no accident
)

// messageText is the name of a text that has none.
const messageText = "websocket"

// messageScan takes one message apart. It is not used again.
type messageScan struct {
	known *knownFields // of the connection
	parts []*fieldBatch
}

// readMessage returns what the rules have to look at. unread: this is no text.
func readMessage(known *knownFields, data []byte, binary bool) (parts []*fieldBatch, unread bool) {
	s := &messageScan{known: known}
	if !binary || plainMessage(data) && !shortKey(data) {
		s.text(data)
	} else {
		unread = !s.binary(data)
	}
	for _, b := range s.parts {
		openValues(b)
		tellApart(b)
	}
	return slices.DeleteFunc(s.parts, (*fieldBatch).empty), unread
}

// batch begins a record. The first values of each get the same attention.
func (s *messageScan) batch() *fieldBatch {
	if n := len(s.parts); n == messageRecords {
		return s.parts[n-1]
	}
	s.known.alone, s.known.suspicious = 0, 0
	b := &fieldBatch{known: s.known}
	s.parts = append(s.parts, b)
	return b
}

func (s *messageScan) text(data []byte) {
	if s.stomp(data) {
		return
	}
	for record := range bytes.SplitSeq(data, []byte{recordEnd}) {
		if record = bytes.TrimSpace(record); len(record) > 0 {
			readRecord(s.batch(), record)
		}
	}
	if len(s.parts) > 1 {
		s.together(data, false)
	}
}

// frontOfJSON is what wrappers put in front of JSON: numbers, names, paths.
var frontOfJSON = regexp.MustCompile(`^[\w./:,|@\s-]{1,200}$`)

// packetFront is that of Engine.IO and Socket.IO: 42, 451-, 42/admin,17
var packetFront = regexp.MustCompile(`^[0-9]+-?(?:/[^,\[{]*,)?[0-9]*$`)

func readRecord(b *fieldBatch, record []byte) {
	if record[0] == '"' && json.Valid(record) {
		scanJSON(b, "", record)
		return
	}
	at := bytes.IndexAny(record, "{[")
	if at < 0 {
		addText(b, string(record))
		return
	}
	front := bytes.TrimSpace(record[:at])
	if (len(front) == 0 || frontOfJSON.Match(front)) && json.Valid(record[at:]) {
		scanJSON(b, "", record[at:])
		if len(front) > 0 {
			addText(b, string(front))
		}
		return
	}
	// No wrapper writes that, so all of it counts as text, too.
	if len(front) == 0 || packetFront.Match(front) {
		scanJSON(b, "", record[at:]) // several documents, or one with mistakes that some readers overlook
	} else {
		for _, d := range documentsIn(record).docs {
			scanJSON(b, "", record[d.from:d.to])
		}
	}
	addText(b, string(record))
}

// span is a piece of a message.
type span struct{ from, to int }

// documents are the JSON documents with a text in them that stand between anything else.
type documents struct {
	docs []span
	open bool // one of them has no end yet
	deep bool // brackets lie in each other as nobody writes them by accident; not all were read
}

// documentsIn looks for their ends and not at what follows, because some readers stop there
// (json.Decoder of Go). What stands in front may have quotes in it, so that a document seems to
// lie in a text. That is why reading begins again at each bracket that was only seen in a text.
func documentsIn(data []byte) (found documents) {
	if !bytes.ContainsAny(data, "{[") {
		return found
	}
	work := 16*len(data) + 64<<10
	seen := make([]bool, len(data))
	var last span
	for i, c := range data {
		if c != '{' && c != '[' || seen[i] {
			continue
		}
		d := documentAt(data, i, seen)
		for _, one := range d.whole {
			if one.from >= last.from && one.to <= last.to || bytes.IndexByte(data[one.from:one.to], '"') < 0 {
				continue // a part of another one, or nothing to look at
			}
			last = one
			if found.docs = append(found.docs, one); len(found.docs) == mostDocuments {
				found.docs[mostDocuments-1].to = len(data)
				return found
			}
		}
		if d.cut && len(data)-i >= documentCut && bytes.IndexByte(data[i:], '"') >= 0 {
			found.open = true
		}
		if work -= d.read; work < 0 || d.deep {
			found.deep = true
			return found
		}
	}
	return found
}

// document is what was found at a bracket.
type document struct {
	whole []span // itself, or those in it when it is none
	read  int
	cut   bool // it has no end
	deep  bool
}

// documentAt is more generous than the grammar: words may stand everywhere. So everything that
// some reader takes for JSON is found. It notes in seen which brackets it took for brackets.
func documentAt(data []byte, from int, seen []bool) (d document) {
	var open []int
	quoted := false
	for i := from; i < len(data); i++ {
		c := data[i]
		d.read++
		if quoted {
			switch {
			case c == '\\':
				i++
			case c == '"':
				quoted = false
			case c < ' ':
				return d
			}
			continue
		}
		switch {
		case c == '"':
			quoted = true
		case c == '{' || c == '[':
			seen[i] = true
			if open = append(open, i); len(open) > documentDepth {
				d.deep = true
				return d
			}
		case c == '}' || c == ']':
			start := open[len(open)-1]
			if data[start] != c-2 { // both pairs are that far apart
				return d
			}
			open = open[:len(open)-1]
			for len(d.whole) > 0 && d.whole[len(d.whole)-1].from > start {
				d.whole = d.whole[:len(d.whole)-1]
			}
			d.whole = append(d.whole, span{start, i + 1})
			if len(open) == 0 {
				return d
			}
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == ':' || c == '+' || c == '-' || c == '.':
		case 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9':
		default:
			return d
		}
	}
	d.cut = true
	return d
}

// scanJSON adds the values of a document. parent is the name of the value that it is.
func scanJSON(b *fieldBatch, parent string, document []byte) {
	s := &jsonScanner{levels: []jsonLevel{{name: "json", kind: "json"}}}
	if parent != "" {
		s.levels = append(s.levels, jsonLevel{name: parent, kind: parent})
	}
	before := byte(0)
	for _, c := range document {
		if (c == '}' || c == ']') && (before == '{' || before == '[') && !s.quoted {
			top := s.levels[len(s.levels)-1]
			b.add(top.name, top.kind, "") // nothing in it, so nobody else would look at its name
		}
		s.take(b, c)
		if c > ' ' {
			before = c
		}
	}
	s.end(b)
}

// openValues takes the values apart that are JSON or a frame of STOMP themselves. Their names
// stay. An application may also put JSON as it stands into a query or a page, and there its
// parts belong together again: then the whole is checked, too.
func openValues(b *fieldBatch) {
	for from, i := 0, 0; i < messageNested && from < len(b.args); i++ {
		for end := len(b.args); from < end; from++ {
			name, value := b.args[from].name, b.args[from].value
			text := strings.TrimSpace(value)
			all, parts := false, len(b.args)
			if len(text) > 1 && (text[0] == '{' || text[0] == '[') && json.Valid([]byte(text)) {
				scanJSON(b, name, []byte(text))
				all = true
			} else {
				_, all = stomp(func() *fieldBatch { return b }, []byte(value))
			}
			if all && !(strings.ContainsAny(value, "'`") && looksLikeInjection(value)) && !scriptInPieces(value, b.args[parts:]) {
				b.args[from].value = ""
			}
		}
	}
}

// scriptInPieces: a script that only the whole has and none of its parts.
func scriptInPieces(value string, parts []field) bool {
	return strings.Contains(value, "<") && libinjection.IsXSS(value) &&
		!slices.ContainsFunc(parts, func(f field) bool { return libinjection.IsXSS(f.value) })
}

// tellApart gives values with the same name different ones. Rules for requests take two of
// them for an attempt to deceive the application (921180), but here they come from the way in
// which a message is read: twice, or as several records.
func tellApart(b *fieldBatch) {
	if len(b.args) < 2 {
		return
	}
	have := make(map[string]int, len(b.args))
	for i := range b.args {
		name := b.args[i].name
		for n := have[name]; have[b.args[i].name] > 0; {
			n++
			have[name] = n
			b.args[i].name = name + "." + strconv.Itoa(n)
		}
		have[b.args[i].name] = 1
	}
}

func addText(b *fieldBatch, text string) { addNamed(b, messageText, text) }

func addNamed(b *fieldBatch, name, text string) {
	for len(text) > valueWindow+valueOverlap {
		b.add(name, name, text[:valueWindow+valueOverlap])
		text = text[valueWindow:]
	}
	b.add(name, name, text)
}

// ---- Binary messages ---------------------------------------------------------------------

// plainMessage: text that somebody sent as a binary message.
func plainMessage(data []byte) bool {
	return utf8.Valid(data) && bytes.IndexFunc(data, func(c rune) bool { return isControl(c) && c != recordEnd }) < 0
}

// textual: not plain, but a server may take it for text.
func textual(data []byte) bool {
	start := bytes.TrimLeft(data, " \t\r\n")
	return mostlyText(data) || len(start) > 0 && (start[0] == '{' || start[0] == '[') && utf8.Valid(data)
}

// wideJSON returns JSON in UTF-16 or UTF-32 as UTF-8, and JSON in UTF-8 without its byte order
// mark. Python reads both. nil = this is none.
func wideJSON(data []byte) []byte {
	text, _ := readableText(data, "")
	if len(text) == len(data) || !textual(text) {
		return nil
	}
	if text = bytes.TrimSpace(text); len(text) == 0 || !bytes.ContainsRune([]byte(`{["`), rune(text[0])) {
		return nil
	}
	return text
}

// binary returns false when there is no text to be checked.
func (s *messageScan) binary(data []byte) bool {
	if text := wideJSON(data); text != nil {
		s.text(text)
		return true
	}
	if s.stomp(data) {
		return true
	}
	found := documentsIn(data)
	switch {
	case found.deep:
		s.batch().problem(problemDepth)
	case len(found.docs) > 0:
	case textual(data):
		if data = bytes.TrimSpace([]byte(readable(data))); len(data) > 0 {
			readRecord(s.batch(), data)
		}
		return true
	default:
		return false
	}
	b, whole, end := s.batch(), data, 0
	beside := func(to int) {
		if to <= end || addBeside(b, data[end:to]) {
			return
		}
		if &whole[0] == &data[0] {
			whole = bytes.Clone(data)
		}
		for i := end; i < to; i++ {
			whole[i] = ' '
		}
	}
	for _, d := range found.docs {
		doc := data[d.from:d.to]
		scanJSON(b, "", doc)
		if !json.Valid(doc) {
			addAround(b, doc, mostlyText(doc))
		}
		beside(d.from)
		end = max(end, d.to)
	}
	beside(len(data))
	if mostlyText(data) {
		s.together(whole, false)
	}
	return true
}

const (
	// shortBeside: a length, a number or the key of a message in front of its JSON. By chance most
	// of it can be letters and signs, so there every byte has to be text.
	shortBeside = 64
	// leastBeside: no attack fits into less. Four signs by chance looked like one every 3,000 times.
	leastBeside = 8
)

// shortKey: a binary message that is one document with a few bytes at its side, which are
// letters and signs only by chance.
func shortKey(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	first, last := data[0], data[len(data)-1]
	if (first == '{' || first == '[') && (last == '}' || last == ']') {
		return false
	}
	docs := documentsIn(data).docs
	return len(docs) == 1 && docs[0].from < leastBeside && len(data)-docs[0].to < leastBeside && json.Valid(data[docs[0].from:docs[0].to])
}

// addBeside takes what stands around a document. false = it is no text.
func addBeside(b *fieldBatch, data []byte) bool {
	text := mostlyText(data) && (len(data) >= shortBeside || plainMessage(data))
	if len(data) >= leastBeside {
		addAround(b, data, text)
	}
	return text
}

// addAround: in numbers, sound or pictures the rules would see attacks everywhere, so there only
// longer pieces of text count, and only what is an injection by itself.
func addAround(b *fieldBatch, data []byte, isText bool) {
	if isText {
		if text := strings.TrimSpace(readable(data)); text != "" {
			addText(b, text)
		}
		return
	}
	least := textPiece
	if len(data) < shortBeside {
		least = leastBeside
	}
	for _, piece := range textPieces(data, least) {
		if looksLikeInjection(piece) {
			addText(b, piece)
		}
	}
}

// couldBeText says of the beginning of a binary message whether the whole could be text, or
// a document that has not ended yet.
func couldBeText(start []byte) bool {
	start = start[:lastWholeRune(start)]
	if plainMessage(start) || textual(start) || wideJSON(start) != nil {
		return true
	}
	found := documentsIn(start)
	return found.open || found.deep
}

// ---- STOMP -------------------------------------------------------------------------------

var stompCommand = regexp.MustCompile(`^(?:CONNECT|STOMP|SEND|SUBSCRIBE|UNSUBSCRIBE|ACK|NACK|BEGIN|COMMIT|ABORT|DISCONNECT)\r?\n`)

var stompEscapes = strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\c`, ":", `\\`, `\`)

// secretHeader are headers of STOMP with a password or a key.
var secretHeader = regexp.MustCompile(`^passcode$|authorization$|token$|secret$|api-?key$`)

// stomp reads frames of STOMP, each into the batch that next returns. found = false: these are
// none, and nothing was added. all = false: something in them has not the form that it should
// have, so the whole has to be checked as text as well.
func stomp(next func() *fieldBatch, data []byte) (found, all bool) {
	data = bytes.TrimLeft(data, "\r\n")
	if !stompCommand.Match(data) {
		return false, false
	}
	for all = true; len(data) > 0; found = true {
		f := readStomp(data)
		if !f.ends && !found {
			break
		}
		b := next()
		if !f.ends {
			f.body = data // something else behind the first one
		}
		all = all && !f.odd
		for _, h := range f.headers {
			addNamed(b, h.name, h.value)
		}
		if body := bytes.TrimSpace(bytes.ToValidUTF8(f.body, []byte(" "))); len(body) > 0 {
			readRecord(b, body)
		}
		data = bytes.TrimLeft(f.rest, "\r\n")
	}
	return found, found && all
}

func (s *messageScan) stomp(data []byte) bool {
	found, all := stomp(s.batch, data)
	if found {
		s.together(data, !all)
	}
	return found
}

// together adds the whole of a message that was cut into pieces, when it has to be checked.
func (s *messageScan) together(data []byte, must bool) {
	var pieces []field
	for _, b := range s.parts {
		pieces = append(pieces, b.args...)
	}
	if must || scriptInPieces(string(data), pieces) {
		addText(s.parts[0], strings.TrimSpace(readable(data)))
	}
}

type stompFrame struct {
	headers    []field
	body, rest []byte
	ends       bool // the headers do; otherwise this is no frame
	odd        bool // a line among the headers is none
}

func readStomp(data []byte) (f stompFrame) {
	command := stompCommand.Find(data)
	if command == nil {
		return f
	}
	data = data[len(command):]
	for {
		line, after, more := bytes.Cut(data, []byte("\n"))
		if !more {
			return f
		}
		data = after
		if line = bytes.TrimSuffix(line, []byte("\r")); len(line) == 0 {
			break
		}
		name, value, found := strings.Cut(string(line), ":")
		if !found || len(name) > longestName || len(f.headers) == stompHeaders {
			f.odd = true
			continue
		}
		name = messageText + "." + strings.ToLower(stompEscapes.Replace(name))
		if secretHeader.MatchString(strings.TrimPrefix(name, messageText+".")) {
			name += ".password" // some rules leave fields with this name alone, see secretFields
		}
		f.headers = append(f.headers, field{name, stompEscapes.Replace(value)})
	}
	// content-length only matters for a body with a zero byte in it. Then what is behind that
	// is checked as text.
	f.body, f.rest, _ = bytes.Cut(data, []byte{0})
	f.ends = true
	return f
}

// ---- Messages that no rule cares about ---------------------------------------------------

// saysNothing reports whether no rule can match anything in b, by the questions of
// quickrules.go. Such a message costs a few microseconds instead of a millisecond, and most
// messages are of this kind: a name, a number, a few words.
func (w *siteWAF) saysNothing(b *fieldBatch) bool {
	if len(b.problems)+len(b.headers)+len(b.files)+len(b.form)+b.joined.Len()+b.asked.total > 0 || len(b.args) > fewValues {
		return false
	}
	var names [fewValues]string
	look := new(quickLook)
	for i, a := range b.args {
		php := phpName(a.name)
		names[i] = lowerKey(php)
		if slices.Contains(names[:i], names[i]) || !isPlain(a.name) || a.value != "" && !isPlain(noQuestion.Replace(a.value)) ||
			w.isSecret(a.name) || !w.quick.silentName(look, a.name, php) || !w.quick.silent(look, a.value, false, false) {
			return false
		}
	}
	return true
}

const fewValues = 32

// noQuestion: isPlain does not know these two, but no step of plainSteps changes them either.
var noQuestion = strings.NewReplacer("?", "", "!", "")

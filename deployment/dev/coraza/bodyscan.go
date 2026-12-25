package main

// Which reader fits a body, and the readers for forms, JSON, XML and plain text.
// Multipart bodies are in bodyscan_multipart.go.

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Bodies that the rules cannot judge. Each has a rule of its own, so that the mode of the
// site and exceptions apply to them as to every other rule.
const (
	problemDepth       = "json-depth"
	problemContentType = "content-type"
	problemCharset     = "part-charset"
	problemMultipart   = "multipart"
	problemArguments   = "arguments"
	problemGRPCSize    = "grpc-size"
	problemGRPCPacked  = "grpc-compression"
	problemGRPCShape   = "grpc-message"
)

// problemArg is the variable that carries the problem to its rule.
const problemArg = "__aerish_body_problem"

var bodyProblems = []struct{ id, name, message string }{
	{"10000030", problemDepth, "JSON nested too deeply"},
	{"10000031", problemContentType, "contradicting Content-Type headers"},
	{"10000032", problemCharset, "character set that hides the text of a form field"},
	{"10000033", problemMultipart, "multipart body that cannot be read"},
	{"10000034", problemArguments, "too many arguments in the address"},
	{"10000035", problemGRPCSize, "gRPC message that is too large to be checked"},
	{"10000036", problemGRPCPacked, "gRPC message with a compression that cannot be read"},
	{"10000037", problemGRPCShape, "gRPC message that cannot be read"},
}

func bodyProblemRules() []string {
	var lines []string
	for _, p := range bodyProblems {
		lines = append(lines, `SecRule ARGS_POST:`+problemArg+` "@streq `+p.name+`" "id:`+p.id+`,phase:2,deny,status:403,log,t:none,msg:'Aerish: `+
			p.message+`',severity:'CRITICAL',tag:'aerish-body',tag:'attack-protocol'"`)
	}
	return lines
}

type bodyKind int

const (
	bodyFile bodyKind = iota // no text: nothing to read
	bodyForm
	bodyJSON
	bodyXML
	bodyText
	bodyMultipart
)

// mediaType returns the type and its parameters, also when the header is badly formed.
func mediaType(contentType string) (string, map[string]string) {
	kind, params, err := mime.ParseMediaType(contentType)
	if err != nil && !errors.Is(err, mime.ErrInvalidMediaParameter) {
		kind, _, _ = strings.Cut(contentType, ";")
		params = nil
	}
	return strings.ToLower(strings.TrimSpace(kind)), params
}

// kindOfBody decides by the announced type, and by the first bytes when that says little:
// Next.js sends JSON as text/plain, and some clients send no type at all.
func kindOfBody(media string, start []byte) bodyKind {
	switch {
	case media == "application/x-www-form-urlencoded":
		return bodyForm
	case strings.HasPrefix(media, "multipart/"):
		return bodyMultipart
	case strings.Contains(media, "json"):
		return bodyJSON
	case media == "application/xml" || media == "text/xml" || strings.HasSuffix(media, "+xml") && !strings.HasPrefix(media, "image/"):
		return bodyXML
	}
	for _, prefix := range []string{"image/", "audio/", "video/", "font/"} {
		if strings.HasPrefix(media, prefix) {
			return bodyFile
		}
	}
	start = bytes.TrimLeft(bytes.TrimPrefix(start, utf8BOM), " \t\r\n")
	switch {
	case bytes.IndexByte(start, 0) >= 0 || !utf8.Valid(start[:max(0, len(start)-utf8.UTFMax)]):
		return bodyFile
	case bytes.HasPrefix(start, []byte("{")), bytes.HasPrefix(start, []byte("[")):
		return bodyJSON
	case bytes.HasPrefix(start, []byte("<?xml")):
		return bodyXML
	case media == "" && formLike.Match(start):
		return bodyForm
	}
	return bodyText
}

var formLike = regexp.MustCompile(`^[^\s=&]{1,100}=\S*$`)

var utf8BOM = []byte("\xef\xbb\xbf")

func scannerFor(r *http.Request, g *bodyGuard) bodyScanner {
	types := r.Header.Values("Content-Type")
	for _, other := range types[min(1, len(types)):] {
		if !strings.EqualFold(strings.TrimSpace(other), strings.TrimSpace(types[0])) {
			g.fields.problem(problemContentType)
		}
	}
	media, params := mediaType(r.Header.Get("Content-Type"))
	if strings.HasPrefix(media, "multipart/") {
		return newMultipartScanner(visitorSide{g}, params["boundary"])
	}
	in := bufio.NewReaderSize(visitorSide{g}, valueWindow)
	start, _ := in.Peek(512)
	switch kindOfBody(media, start) {
	case bodyForm:
		return &formScanner{in: in, own: media == ""}
	case bodyJSON:
		return newJSONScanner(in)
	case bodyXML:
		if strings.HasSuffix(media, "xml") {
			return &xmlScanner{in: in}
		}
		text := newTextScanner(in, "body")
		text.xml, text.value.noFiles = true, true
		return text
	case bodyText:
		return newTextScanner(in, "body")
	}
	if onGRPCRoute(r) {
		g.fields.notes = nil // each message is a document of its own, and may break off
		return newGRPCScanner(in, r)
	}
	if g.srcErr == nil && len(g.fields.problems) == 0 {
		g.src = &prefixedBody{Reader: io.MultiReader(bytes.NewReader(g.held), g.src), Closer: g.src}
		g.held = nil
		return nil
	}
	return passScanner{}
}

type prefixedBody struct {
	io.Reader
	io.Closer
}

// passScanner is for a short body without text.
type passScanner struct{}

func (passScanner) next(*fieldBatch) (int, error) { return 0, io.EOF }

// ---- Forms -------------------------------------------------------------------------------

// formScanner reads name=value&name=value. A small form is left to Coraza, because some
// rules look at the raw text.
type formScanner struct {
	in      *bufio.Reader
	own     bool // Coraza will not read it, or was asked already
	inValue bool
	name    []byte
	value   longValue
	json    *fileValue // the whole body, when it is JSON with the type of a form; read apart
	raw     []byte
}

func (s *formScanner) next(b *fieldBatch) (int, error) {
	if !s.own {
		s.own = true
		all, err := s.in.Peek(valueWindow)
		if b.notes != nil && startsJSON.Match(all) {
			s.json = b.notes.apart().value("body")
		}
		if err != nil && bytes.Count(all, []byte("&")) < fieldsAlone && !(len(all) > 64 && bytes.Contains(all, []byte("base64"))) {
			b.form = bytes.Clone(all)
			b.notes.form(b, all)
			if s.json != nil {
				s.json.take(b, string(all), true)
			}
			b.size += len(all)
			return 0, err
		}
	}
	for range valueWindow {
		c, err := s.in.ReadByte()
		if err != nil {
			s.finish(b)
			s.takeJSON(b, true)
			return 0, err
		}
		if s.json != nil {
			s.raw = append(s.raw, c)
		}
		switch {
		case c == '&':
			s.finish(b)
		case c == '=' && !s.inValue:
			s.begin()
		case s.inValue:
			s.value.text = append(s.value.text, c)
			s.value.hand(b, decodeForm)
		default:
			if s.name = append(s.name, c); len(s.name) == valueWindow {
				s.begin() // no field has such a long name: check it as a value
				s.value.text = append(s.value.text, s.name...)
				s.name = s.name[:0]
			}
		}
	}
	s.takeJSON(b, false)
	return s.in.Buffered(), nil
}

func (s *formScanner) takeJSON(b *fieldBatch, last bool) {
	if s.json != nil {
		s.json.take(b, string(s.raw), last)
		s.raw = s.raw[:0]
	}
}

func (s *formScanner) begin() {
	name := decodeForm(s.name)
	if len(name) > longestName {
		name = name[:longestName]
	}
	s.value.start(name, name)
	s.inValue = true
}

func (s *formScanner) finish(b *fieldBatch) {
	if !s.inValue && len(s.name) > 0 {
		s.begin()
	}
	if s.inValue {
		if len(s.name) > longestName {
			b.add("name", "name", decodeForm(s.name))
		}
		s.value.finish(b, decodeForm)
	}
	s.name, s.inValue = s.name[:0], false
}

func decodeForm(b []byte) string { return decodePercent(string(b), true) }

// ---- Plain text --------------------------------------------------------------------------

type textScanner struct {
	in    *bufio.Reader
	value longValue
	xml   bool
}

func newTextScanner(in *bufio.Reader, name string) *textScanner {
	s := &textScanner{in: in}
	s.value.start(name, name)
	return s
}

func (s *textScanner) next(b *fieldBatch) (int, error) {
	chunk, err := s.in.Peek(s.in.Size() / 2)
	s.value.text = append(s.value.text, chunk...)
	_, _ = s.in.Discard(len(chunk))
	if s.xml && xmlEntityDeclaration.Match(bytes.ReplaceAll(s.value.text, []byte{0}, nil)) {
		b.args = append(b.args, field{nativeXMLGuardArg, "external-entity"})
	}
	if err != nil {
		s.value.finish(b, plainText)
		return 0, err
	}
	s.value.hand(b, plainText)
	return s.in.Buffered(), nil
}

// ---- XML ---------------------------------------------------------------------------------

const nativeXMLGuardArg = "__aerish_native_xml_guard"

var xmlEntityDeclaration = regexp.MustCompile(`(?i)<!\s*(?:doctype|entity)\b`)

var (
	xmlDoctype  = regexp.MustCompile(`(?is)<!\s*doctype[^\[>]*(?:\[.*?\]\s*)?>`)
	xmlOwnNames = regexp.MustCompile(`&[A-Za-z_:][\w:.-]*;`)
)

// withoutEntities removes the declarations and the use of entities. Coraza refuses such a
// document as unreadable (200002), before rule 10041 can say what is wrong with it. What
// is still unreadable after this stays refused.
func withoutEntities(doc []byte) []byte {
	return xmlOwnNames.ReplaceAllFunc(xmlDoctype.ReplaceAll(doc, nil), func(name []byte) []byte {
		switch string(name) {
		case "&lt;", "&gt;", "&amp;", "&apos;", "&quot;":
			return name
		}
		return nil
	})
}

// xmlScanner leaves documents of up to 1 MiB to Coraza. Declarations of entities are
// searched here and told to rule 10041.
type xmlScanner struct {
	in   *bufio.Reader
	text []byte
	rest *textScanner
}

func (s *xmlScanner) next(b *fieldBatch) (int, error) {
	if s.rest != nil {
		return s.rest.next(b)
	}
	chunk, err := s.in.Peek(s.in.Size() / 2)
	s.text = append(s.text, chunk...)
	_, _ = s.in.Discard(len(chunk))
	if err != nil {
		if xmlEntityDeclaration.Match(bytes.ReplaceAll(s.text, []byte{0}, nil)) {
			b.args = append(b.args, field{nativeXMLGuardArg, "external-entity"})
			s.text = withoutEntities(s.text)
		}
		b.form, b.xml = []byte(shortenBase64(string(s.text))), true
		b.size += len(s.text)
		return 0, err
	}
	if len(s.text) >= firstPart-2*valueWindow {
		s.rest = newTextScanner(s.in, "body")
		s.rest.xml, s.rest.value.noFiles = true, true
		s.rest.value.text = s.text
		s.text = nil
		for len(s.rest.value.text) >= valueWindow+valueOverlap {
			s.rest.handPart(b)
		}
		return s.in.Buffered(), nil
	}
	return s.in.Buffered() + len(s.text), nil
}

// handPart hands over the first window of a text that is already longer than one.
func (s *textScanner) handPart(b *fieldBatch) {
	s.value.look(b, s.value.text[:valueWindow], plainText, false)
	b.add(s.value.name, s.value.kind, string(s.value.text[:valueWindow+valueOverlap]))
	s.value.text = s.value.text[valueWindow:]
	s.value.cut, s.value.seen = true, valueOverlap
}

// ---- JSON --------------------------------------------------------------------------------

const longestName = 200

// jsonScanner reads JSON without insisting on correct JSON: every text in the body is
// handed over, also comments, words without quotes and names that occur twice. So it does
// not matter how forgiving the origin's reader is.
type jsonScanner struct {
	in     *bufio.Reader
	levels []jsonLevel
	deeper int // levels beyond jsonDepth
	quoted bool
	key    bool // the quoted text is a name
	escape []byte
	value  longValue
	bare   []byte
	inside bool // the document is a value itself
}

type jsonLevel struct {
	name, kind string
	list       bool
	index      int
	key        string // of the value that is being read
	wantKey    bool
}

func newJSONScanner(in *bufio.Reader) *jsonScanner {
	if start, _ := in.Peek(len(utf8BOM)); bytes.Equal(start, utf8BOM) {
		_, _ = in.Discard(len(utf8BOM))
	}
	return &jsonScanner{in: in, levels: []jsonLevel{{name: "json", kind: "json"}}}
}

func (s *jsonScanner) next(b *fieldBatch) (int, error) {
	for range valueWindow {
		c, err := s.in.ReadByte()
		if err != nil {
			s.end(b)
			return 0, err
		}
		s.take(b, c)
	}
	return s.in.Buffered(), nil
}

func (s *jsonScanner) take(b *fieldBatch, c byte) {
	if s.quoted {
		s.quotedByte(b, c)
	} else {
		s.plainByte(b, c)
	}
}

func (s *jsonScanner) end(b *fieldBatch) {
	if s.quoted {
		s.endQuoted(b)
	}
	s.endBare(b)
}

// takeText reads a document that is a value, only for the files in it: the rules see the
// value as it is.
func (s *jsonScanner) takeText(b *fieldBatch, notes *fileNotes, text string, last bool) {
	files := &fieldBatch{notes: notes}
	for i := 0; i < len(text); i++ {
		s.take(files, text[i])
	}
	if last {
		s.end(files)
	}
	b.refuse(files.upload)
}

func (s *jsonScanner) quotedByte(b *fieldBatch, c byte) {
	switch {
	case len(s.escape) > 0:
		s.escape = append(s.escape, c)
		if s.escape[1] != 'u' || len(s.escape) == 6 {
			s.value.text = appendUnescaped(s.value.text, s.escape)
			s.escape = s.escape[:0]
			s.value.hand(b, plainText)
		}
	case c == '\\':
		s.escape = append(s.escape, c)
	case c == '"':
		s.endQuoted(b)
	default:
		s.value.text = append(s.value.text, c)
		s.value.hand(b, plainText)
	}
}

func appendUnescaped(text, escape []byte) []byte {
	if i := strings.IndexByte(`"\/bfnrt`, escape[1]); i >= 0 {
		return append(text, "\"\\/\b\f\n\r\t"[i])
	}
	if len(escape) == 6 {
		if n, err := strconv.ParseUint(string(escape[2:]), 16, 16); err == nil {
			return utf8.AppendRune(text, rune(n))
		}
	}
	return append(text, escape...)
}

func (s *jsonScanner) plainByte(b *fieldBatch, c byte) {
	top := &s.levels[len(s.levels)-1]
	switch c {
	case '"':
		s.endBare(b)
		s.quoted, s.key = true, top.wantKey
		if s.key {
			s.value.start("name", "name")
		} else {
			s.value.start(top.nameHere())
		}
	case '{', '[':
		s.endBare(b)
		s.down(b, c == '[')
	case '}', ']':
		s.endBare(b)
		s.up(b)
	case ':':
		s.endBare(b)
		top.wantKey = false
	case ',':
		s.endBare(b)
		top.index++
		top.wantKey = !top.list && len(s.levels) > 1
	default:
		if s.bare = append(s.bare, c); len(s.bare) >= valueWindow {
			s.endBare(b)
		}
	}
}

func (s *jsonScanner) endQuoted(b *fieldBatch) {
	s.quoted = false
	if len(s.escape) > 0 {
		s.value.text = append(s.value.text, s.escape...)
		s.escape = s.escape[:0]
	}
	if !s.key {
		s.value.finish(b, plainText)
		return
	}
	key := s.value.text
	if len(key) > longestName || s.value.cut {
		s.value.finish(b, plainText)
		key = key[:min(len(key), longestName)]
	}
	s.levels[len(s.levels)-1].key = string(key)
}

func (s *jsonScanner) endBare(b *fieldBatch) {
	if text := bytes.TrimSpace(s.bare); len(text) > 0 {
		name, kind := s.levels[len(s.levels)-1].nameHere()
		b.add(name, kind, string(text))
		b.notes.number(kind, string(text))
	}
	s.bare = s.bare[:0]
}

func (s *jsonScanner) down(b *fieldBatch, list bool) {
	if len(s.levels) > jsonDepth {
		s.deeper++
		b.problem(problemDepth)
		return
	}
	level := jsonLevel{list: list, wantKey: !list}
	if level.name, level.kind = s.levels[len(s.levels)-1].nameHere(); len(s.levels) == 1 {
		level.name, level.kind = "json", "json"
	}
	if len(level.name) > 2*longestName {
		level.name, level.kind = level.name[:2*longestName], level.kind[:min(len(level.kind), 2*longestName)]
	}
	s.levels = append(s.levels, level)
	if !list {
		b.notes.open(len(s.levels) == 2 && !s.inside || s.levels[len(s.levels)-2].list)
	}
}

func (s *jsonScanner) up(b *fieldBatch) {
	if s.deeper > 0 {
		s.deeper--
		return
	}
	if len(s.levels) > 1 {
		if !s.levels[len(s.levels)-1].list {
			b.notes.close(b)
		}
		s.levels = s.levels[:len(s.levels)-1]
	}
}

// nameHere is the name of the next value, like Coraza writes it: json.items.0.price.
func (l *jsonLevel) nameHere() (name, kind string) {
	switch {
	case l.list:
		return l.name + "." + strconv.Itoa(l.index), l.kind + ".#"
	case l.key == "":
		return l.name, l.kind
	}
	return l.name + "." + l.key, l.kind + "." + l.key
}

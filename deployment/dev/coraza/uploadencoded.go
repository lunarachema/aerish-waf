package main

// Files that are written in base64 into a value of a form or of JSON, also as
// data:image/jpeg;base64,... and in JSON that is itself a value.
//
// Most values are no file, and a short word is correct base64 as well. So a value only
// counts as a file when it says so itself (data:), when it decodes to a known format or to
// a script, or when it is called like a file and decodes to a text or is long and nothing
// but base64.
//
// Programs do not agree on how to read base64 that is not clean: they skip a blank or a
// dash or take it for a letter, and cut at the first or at the last comma. Every such
// reading is judged, and the worst one counts.

import (
	"bytes"
	"regexp"
	"strings"
)

const (
	// shortestFile is the shortest base64 text that is decoded.
	shortestFile = 24
	// beforeComma: what stands before the file, such as data:image/jpeg;base64.
	beforeComma = 1 << 10
	// lettersOfStart are enough for the first 64 KB of a file.
	lettersOfStart = fileStart/3*4 + 8
	// mostInside is how deep JSON is read that is a value of JSON.
	mostInside = 3

	base64Mark = "base64,"
)

// fileValue follows one value while it streams through.
type fileValue struct {
	notes    *fileNotes
	kind     string // the name of the field, see fieldBatch.add
	started  bool
	judged   bool
	head     []byte      // until it is started
	readings []*fileText // the value as a file
	tail     string      // the end of the last piece, when a mark may go on in the next
	inText   *fileText   // a data: address in the middle that is still open
	json     *jsonScanner
	level    int  // the object with this value
	url      bool // it is an address: https://...
}

func (n *fileNotes) value(kind string) *fileValue {
	return &fileValue{notes: n, kind: kind, level: len(n.levels) - 1}
}

// whole takes a value in one go.
func (n *fileNotes) whole(b *fieldBatch, kind, text string) {
	if n != nil {
		n.value(kind).take(b, text, true)
	}
}

// form looks at a short form that Coraza reads itself.
func (n *fileNotes) form(b *fieldBatch, text []byte) {
	if n == nil {
		return
	}
	for pair := range bytes.SplitSeq(text, []byte("&")) {
		name, value, _ := bytes.Cut(pair, []byte("="))
		n.whole(b, decodeForm(name), decodeForm(value))
	}
}

func (v *fileValue) take(b *fieldBatch, piece string, last bool) {
	if !v.started {
		if last && len(v.head) == 0 && v.short(piece) {
			return
		}
		// Blanks in front do not count, and the start has to be long enough to see the comma.
		if v.head = append(v.head, piece...); len(v.head) > 0 {
			v.head = bytes.TrimLeft(v.head, " \t\r\n")
		}
		if len(v.head) < beforeComma && !last {
			return
		}
		piece, v.head, v.started = string(v.head), nil, true
		v.start(piece)
	}
	for _, t := range v.readings {
		t.take(piece[min(len(piece), t.skip):])
		t.skip = 0
	}
	if v.json != nil {
		v.json.takeText(b, v.notes, piece, last)
	} else {
		v.addresses(b, piece, last)
	}
	if !v.judged && (last || v.full()) {
		v.judge(b)
	}
	if last && v.json != nil {
		for len(v.notes.levels) > v.level+1 {
			v.notes.close(b)
		}
		v.notes.inside--
	}
}

// short takes a value that says something about a file, and those that can be none.
func (v *fileValue) short(text string) (done bool) {
	field := v.notes.about(v.kind)
	if field.url && strings.Contains(text, "/") {
		v.object().stored = true
	}
	if field.piece && numbersLaterPiece(field.key, text) {
		v.notes.later = true
		return true
	}
	if claim, ok := field.claimOf(text); ok {
		v.object().claim(claim)
		v.counted()
		return true
	}
	return len(text) < shortestFile && !strings.ContainsAny(text, "{[")
}

var startsURL = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

func (v *fileValue) start(head string) {
	v.url = startsURL.MatchString(head)
	if startsJSON.MatchString(head) && v.notes.inside < mostInside {
		v.notes.inside++
		v.json = &jsonScanner{levels: []jsonLevel{{name: "json", kind: "json"}}, inside: true}
	}
	first := strings.IndexByte(head[:min(len(head), beforeComma)], ',')
	if first < 0 || !hasPrefixFold(head, "data:") {
		v.readings = append(v.readings, &fileText{})
	}
	if first < 0 {
		return
	}
	last := strings.LastIndexByte(head[:min(len(head), beforeComma)], ',')
	for _, comma := range []int{first, last} {
		t := &fileText{skip: comma + 1}
		before := strings.TrimRight(head[:comma], " \t\r\n")
		if at, media := dataURIBefore(before); at >= 0 && hasPrefixFold(before[max(0, len(before)-len("base64")):], "base64") {
			t.address, t.declared = true, claimOfType(media)
		}
		if v.readings = append(v.readings, t); first == last {
			break
		}
	}
}

func (v *fileValue) full() bool {
	for _, t := range v.readings {
		if !t.full() {
			return false
		}
	}
	return true
}

// judge decides whether the value is a file, and which one.
func (v *fileValue) judge(b *fieldBatch) {
	v.judged = true
	field := *v.notes.about(v.kind)
	named := neverText[lastExtension(v.kind)]                                 // {"foto.jpg": "/9j/4AAQ..."}
	called, opaque := field.holds || named, (field.opaque || named) && !v.url // a signed address has only such letters
	var found *content
	for _, t := range v.readings {
		c, ok := t.content(called, opaque)
		if !ok || v.json != nil && !c.known() {
			continue // brackets and quotes can hide between the letters
		}
		if t.address {
			v.refuse(b, c, t.declared, false)
		}
		if found == nil || c.weight() > found.weight() {
			found = &c
		}
	}
	v.readings = nil
	if found == nil {
		return
	}
	packed := found.real != nil && found.real.name == "gz"
	if packed && field.state {
		return // javax.faces.ViewState
	}
	// Packed records are no uploaded archive, unless a name makes them one. A page that runs
	// programs of its visitors gets them as source_code.
	if !(packed && !field.upload || field.key == "sourcecode" && found.isSource()) {
		declared := ""
		if ext := lastExtension(v.kind); neverText[ext] {
			declared = ext
		}
		v.refuse(b, *found, declared, false)
	}
	v.object().file(besideFile{content: *found, field: fieldOfFile(field.key), row: field.row, upload: field.upload, general: !hasWord(field.key, wordsForContent) && !named})
	v.counted()
}

// refuse judges a file by itself. Only the first piece of a large file has to start like
// one, and the number of the piece can come later.
func (v *fileValue) refuse(b *fieldBatch, c content, declared string, inText bool) {
	no := v.notes.rules.encoded(c, declared, inText)
	if no != nil && c.middle([]string{declared}) {
		v.notes.unlessPiece(no)
		return
	}
	b.refuse(no)
}

func (v *fileValue) object() *fileLevel { return &v.notes.levels[v.level] }

// counted remembers a field of a JSON object. Lists and forms have equal names honestly.
func (v *fileValue) counted() {
	l := v.object()
	switch {
	case v.level == 0, strings.HasSuffix(v.kind, "#"):
	case contains(l.keys, v.kind):
		l.twice = true
	case len(l.keys) < mostClaims:
		l.keys = append(l.keys, v.kind)
	}
}

// weight: what is worst when a value can be read in several ways.
func (c content) weight() int {
	switch {
	case c.script, c.real != nil && c.real.kind == kindProgram:
		return 4
	case c.known() && !c.harmless():
		return 3
	case c.known():
		return 2
	case c.text:
		return 1
	}
	return 0
}

// encoded judges one file by itself. inText: it is a part of a longer text.
func (u *uploadRules) encoded(c content, declared string, inText bool) *uploadProblem {
	if no := u.program(nil, nil, c.real); no != nil {
		return no
	}
	if u.blockArchives && c.real != nil && c.real.kind == kindArchive {
		return &uploadProblem{uploadRulePrefix + "not_allowed", "archive (" + c.real.name + ")"}
	}
	if declared != "" && !c.fits(declared) {
		return wrongContent(c, declared)
	}
	// A page in a field is the text of a page, and a picture in a text belongs to the text.
	if u.allow != nil && c.real != nil && c.real.kind != kindPage && !(inText && c.real.kind == kindImage) && !u.lists(c.real) {
		return &uploadProblem{uploadRulePrefix + "not_allowed", c.String()}
	}
	return nil
}

// ---- Addresses in a text -----------------------------------------------------------------

// endOfAddress are bytes that no data: address in a text has.
const endOfAddress = "\"'<>):&\\"

// addresses finds data:image/png;base64,... in the middle of a value: an editor sends the
// pictures inside a text that way.
func (v *fileValue) addresses(b *fieldBatch, piece string, last bool) {
	from, text := 0, v.tail+piece
	for {
		if v.inText != nil {
			end := strings.IndexAny(text[from:], endOfAddress)
			if end < 0 {
				v.inText.take(text[from:])
				from = len(text)
				if !last {
					break
				}
				end = 0
			}
			v.inText.take(text[from : from+end])
			from += end
			if c, ok := v.inText.content(true, true); ok {
				v.refuse(b, c, v.inText.declared, true)
			}
			v.inText = nil
		}
		at := indexFold(text[from:], base64Mark)
		if at < 0 {
			break
		}
		at += from
		from = at + len(base64Mark)
		if start, media := dataURIBefore(text[:at]); start >= 0 && !strings.ContainsAny(text[start+len("data:"):at], endOfAddress+",") {
			v.inText = &fileText{address: true, declared: claimOfType(media)}
		}
	}
	if v.tail = ""; v.inText == nil {
		v.tail = strings.Clone(text[max(from, len(text)-longestName-len(base64Mark)):])
	}
}

// dataURIBefore finds "data:image/png;" at the end of s.
func dataURIBefore(s string) (start int, media string) {
	from := max(0, len(s)-longestName)
	at := lastIndexFold(s[from:], "data:")
	if at < 0 {
		return -1, ""
	}
	media, _, _ = strings.Cut(s[from+at+len("data:"):], ";")
	return from + at, strings.ToLower(strings.TrimSpace(media))
}

func hasPrefixFold(s, word string) bool {
	return len(s) >= len(word) && strings.EqualFold(s[:len(word)], word)
}

// indexFold: word ends with a byte that is no letter.
func indexFold(s, word string) int {
	for i := 0; i+len(word) <= len(s); i++ {
		end := strings.IndexByte(s[i+len(word)-1:], word[len(word)-1])
		if end < 0 {
			return -1
		}
		if i += end; strings.EqualFold(s[i:i+len(word)], word) {
			return i
		}
	}
	return -1
}

func lastIndexFold(s, word string) int {
	for i := len(s) - len(word); i >= 0; i-- {
		if strings.EqualFold(s[i:i+len(word)], word) {
			return i
		}
	}
	return -1
}

// ---- Base64 ------------------------------------------------------------------------------

// fileText collects the start of a text that may be base64.
type fileText struct {
	skip     int    // so many bytes stand before it
	address  bool   // it is announced as base64
	declared string // the extension of the type in the address
	letters  []byte // without what belongs to no base64 text
	seen     int
	blanks   int
	foreign  int
	signs    int // - and _
	hex      int
}

func (t *fileText) full() bool { return len(t.letters) >= lettersOfStart }

func (t *fileText) take(s string) {
	for i := 0; i < len(s) && !t.full(); i++ {
		c := s[i]
		t.seen++
		switch {
		case c == '=', c == '\r', c == '\n':
			continue
		case base64Usual[c] == 0xff:
			t.foreign++
			continue
		case c == ' ':
			t.blanks++
		case c == '-', c == '_':
			t.signs++
		case isHex(c):
			t.hex++
		}
		t.letters = append(t.letters, c)
	}
}

// isBase64: hardly anything else is between the letters. Blanks are only accepted in the
// place of a plus, so that a sentence does not count. A long number in hexadecimal has the
// same letters.
func (t *fileText) isBase64() bool {
	return t.hex < len(t.letters) && t.blanks <= t.seen/24 && t.foreign <= t.seen/64
}

// content decodes the text in every way that programs do and returns the worst reading.
// called: the field is called like one that can hold a file. opaque: bytes that nobody
// knows count as well.
func (t *fileText) content(called, opaque bool) (found content, ok bool) {
	if len(t.letters) < shortestFile {
		return found, false
	}
	clean := len(t.letters) >= longBase64 && t.isBase64()
	var before []byte
	for i, table := range []*[256]byte{base64Usual, base64NoBlanks, base64NoSigns} {
		if i == 1 && t.blanks == 0 || i == 2 && t.signs == 0 {
			continue
		}
		if head := decodeBase64(t.letters, 48, table); !t.address && !clean && fileTypeOf(head) == nil && !mostlyText(head) && len(bytes.Trim(head, "\x00")) > 0 {
			continue // a word or a sentence
		}
		start := decodeBase64(t.letters, fileStart, table)
		if len(start) < smallFile || bytes.Equal(start, before) {
			continue
		}
		before = start
		c := contentOf(start)
		if c.real != nil && !surely(c.real, start) {
			c = content{}
		}
		file := opaque && clean && !c.empty && !startsJSON.Match(start) // no signed token
		switch {
		case c.real != nil, c.pdf && !c.text, t.address:
			file = true
		case c.text:
			file = (called || c.script) && (t.isBase64() || textShare(start) >= 95) && (c.script || !startsJSON.Match(start))
		}
		if file && (!ok || c.weight() > found.weight()) {
			found, ok = c, true
		}
	}
	return found, ok
}

// surely leaves out types that a random token has now and then.
func surely(t *fileType, start []byte) bool {
	switch t.name {
	case "exe":
		at := 0
		if len(start) >= 64 {
			at = int(start[60]) | int(start[61])<<8 | int(start[62])<<16 | int(start[63])<<24
		}
		return at >= 64 && at < len(start)-1 && hasAnyPrefix(string(start[at:min(len(start), at+2)]), "PE", "NE", "LE", "LX")
	case "mp3":
		return bytes.HasPrefix(start, []byte("ID3"))
	case "aac":
		return false
	case "php", "jsp", "sh", "html", "svg":
		return mostlyText(start[:min(len(start), 32)])
	}
	return true
}

func base64Table(skip string) *[256]byte {
	t := new([256]byte)
	for i := range t {
		t[i] = 0xff
	}
	for i, c := range []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") {
		t[c] = byte(i)
	}
	t['-'], t['_'] = 62, 63
	t[' '] = 62 // a plus that nobody escaped in a form
	for _, c := range []byte(skip) {
		t[c] = 0xff
	}
	return t
}

// The tables have 0xff for bytes that are skipped.
var (
	base64Usual    = base64Table("")
	base64NoBlanks = base64Table(" ")
	base64NoSigns  = base64Table(" -_")
)

// decodeBase64 returns at most most bytes.
func decodeBase64[T string | []byte](s T, most int, table *[256]byte) []byte {
	out := make([]byte, 0, min(most, len(s)/4*3+3))
	bits, have := uint32(0), 0
	for i := 0; i < len(s) && len(out) < most; i++ {
		v := table[s[i]]
		if v == 0xff {
			continue
		}
		bits = bits<<6 | uint32(v)
		if have += 6; have >= 8 {
			have -= 8
			out = append(out, byte(bits>>have))
		}
	}
	return out
}

// textShare is how many of a hundred bytes can be read.
func textShare(b []byte) int {
	b = b[:min(len(b), 4<<10)]
	n := 0
	for _, c := range b {
		if isASCIIText(c) {
			n++
		}
	}
	return n * 100 / max(1, len(b))
}

// isPureBase64: letters and line ends only, so that nobody can read the text as anything
// else.
func isPureBase64(s string) bool {
	hex, letters := 0, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '=', c == '\r', c == '\n':
			continue
		case c == ' ', base64Usual[c] == 0xff:
			return false
		case isHex(c):
			hex++
		}
		letters++
	}
	return letters > hex
}

// encodedFile returns the start of the file that a text contains in base64, or nil when
// the text is only a text.
func encodedFile(text []byte) []byte {
	s := strings.TrimSpace(string(bytes.TrimPrefix(text, utf8BOM)))
	if hasPrefixFold(s, "data:") {
		if at := indexFold(s[:min(len(s), longestName)], base64Mark); at >= 0 {
			s = s[at+len(base64Mark):]
		}
	}
	if len(s) < shortestFile || !isPureBase64(s) {
		return nil
	}
	start := decodeBase64(s, fileStart, base64Usual)
	if c := contentOf(start); c.real != nil && surely(c.real, start) {
		return start
	}
	return nil
}

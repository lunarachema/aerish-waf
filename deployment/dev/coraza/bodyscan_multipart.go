package main

// Forms with uploads (multipart/form-data): text fields are read completely, files stream.

import (
	"bufio"
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"net/textproto"
	"path"
	"regexp"
	"strings"
)

type multipartScanner struct {
	src      visitorSide
	boundary string
	reader   *multipart.Reader
	part     *partReader // nil = the next part starts
	tail     *textScanner
	buf      []byte
	related  bool // multipart/related: a part is a document and no field
	levels   int  // [..] in the names of all file fields, see countLevels
}

type partReader struct {
	*multipart.Part
	text     bool // the content is a text field
	document bool // unless it is a picture or the like, see take
	value    longValue
	picture  *scriptSearch // nil = the content is not searched for scripts
	file     *uploadedFile // nil = the type of the file is not checked, or known already
}

func newMultipartScanner(src visitorSide, boundary string) *multipartScanner {
	return &multipartScanner{src: src, boundary: boundary, reader: multipart.NewReader(src, boundary), buf: make([]byte, 32<<10)}
}

// lookahead is more than multipart.Reader reads in advance.
func (s *multipartScanner) lookahead() int { return 8<<10 + len(s.boundary) }

func (s *multipartScanner) next(b *fieldBatch) (int, error) {
	switch {
	case s.boundary == "":
		return 0, s.withoutBoundary()
	case s.tail != nil:
		return s.tail.next(b)
	case s.part == nil:
		return s.open(b)
	}
	n, err := s.part.Read(s.buf)
	s.part.take(b, s.buf[:n])
	if err == io.EOF {
		s.part.end(b)
		s.part = nil
		err = nil
	}
	return s.lookahead() + s.part.undecided(), err
}

func (s *multipartScanner) withoutBoundary() error {
	if n, _ := io.ReadFull(s.src, s.buf[:1]); n == 0 {
		return io.EOF
	}
	return errHeldTooMuch
}

func (s *multipartScanner) open(b *fieldBatch) (int, error) {
	part, err := s.reader.NextRawPart()
	if err == io.EOF {
		return s.lookahead(), s.openTail(b)
	}
	if err != nil && len(s.src.held) == 0 {
		return 0, io.EOF // no body at all, some programs send the header with every request
	}
	if err != nil {
		return 0, err
	}
	s.part = newPartReader(part, b, s.src.uploads)
	s.part.document = s.related && part.Header.Get("Content-Disposition") == ""
	s.countLevels(b)
	return s.lookahead(), nil
}

// mostFileLevels: PHP makes six lists of lists for each file field, also without a file, and
// CVE-2026-109618 needs its memory to be full. Three levels in 100 fields are more than any form
// of rows with pictures has. Fields such as foto[] do not count, somebody may send 500 pictures.
const mostFileLevels = 300

// countLevels reads the header itself: PHP finds a name there that the parser does not, as in
// name='..', name==.., a second name or attachment; name="..".
func (s *multipartScanner) countLevels(b *fieldBatch) {
	disposition := s.part.Header.Get("Content-Disposition")
	name := valueOfFileName.ReplaceAllLiteralString(disposition, "")
	if len(name) > longestPHPName {
		b.problem(problemLongName)
	}
	if levels := strings.Count(name, "["); levels > 1 && len(name) < len(disposition) {
		if s.levels += levels; s.levels > mostFileLevels {
			b.problem(problemFileNames)
		}
	}
}

// valueOfFileName ends at the first quote, never later than PHP ends it.
var valueOfFileName = regexp.MustCompile(`(?i)(?:^|[;\s])filename(?:\*[0-9]*\*?)?\s*=[\s=]*(?:"[^"]*"?|'[^']*'?|[^;]*)`)

// openTail: what follows the last boundary belongs to no field, but somebody may have put
// it there because other readers see it.
func (s *multipartScanner) openTail(*fieldBatch) error {
	held := append([]byte("\n"), s.src.held...)
	last := []byte("\n--" + s.boundary + "--")
	at := bytes.Index(held, last)
	if at < 0 {
		return errHeldTooMuch
	}
	after := bytes.TrimLeft(held[at+len(last):], " \t\r\n") // not on the right, where more may follow
	in := io.MultiReader(bytes.NewReader(after), s.src)
	s.tail = newTextScanner(bufio.NewReaderSize(in, valueWindow), "multipart.rest")
	return nil
}

func newPartReader(part *multipart.Part, b *fieldBatch, uploads *uploadRules) *partReader {
	name := part.FormName()
	for key, lines := range part.Header {
		for _, line := range lines {
			b.header(name, key+": "+line)
		}
	}
	if hidingCharset(part.Header) {
		b.problem(problemCharset)
	}
	names, isFile := fileNames(part.Header.Get("Content-Disposition"))
	if uploads != nil {
		names = otherReadings(names)
	}
	for _, file := range names {
		b.file(name, file)
	}
	p := &partReader{Part: part, text: !isFile}
	p.value.start(name, name)
	if len(names) > 0 && maybePicture(names, part.Header.Get("Content-Type")) {
		p.picture = &scriptSearch{}
	}
	media, _ := mediaType(part.Header.Get("Content-Type"))
	if uploads != nil && (len(names) > 0 || isFileMedia(media)) {
		p.file = &uploadedFile{
			rules: uploads, names: names, contentType: part.Header.Get("Content-Type"), later: b.notes != nil && b.notes.later,
			base64: strings.EqualFold(strings.TrimSpace(part.Header.Get("Content-Transfer-Encoding")), "base64"),
		}
	}
	return p
}

// undecided is how much of the file has to wait until its type is known.
func (p *partReader) undecided() int {
	if p == nil || p.file == nil {
		return 0
	}
	return len(p.file.start)
}

func (p *partReader) take(b *fieldBatch, data []byte) {
	if p.document && len(data) > 0 { // as kindOfBody decides about a body that is not in parts
		p.document = false
		p.text = bytes.IndexByte(data[:min(512, len(data))], 0) < 0
	}
	if p.text {
		p.value.text = append(p.value.text, data...)
		p.value.hand(b, plainText)
	}
	if p.picture != nil && p.picture.found(data, false) {
		p.report(b)
	}
	if p.file != nil && p.file.take(data) {
		p.judge(b)
	}
}

func (p *partReader) judge(b *fieldBatch) {
	no := p.file.judge()
	if no != nil && b.notes != nil && !p.file.later {
		if p.file.later = true; p.file.judge() == nil {
			b.notes.unlessPiece(no)
			no = nil
		}
	}
	b.refuse(no)
	if inside := encodedFile(p.file.start); inside != nil {
		p.file.start = inside
	}
	c := contentOf(p.file.start)
	switch {
	case b.notes == nil:
	case !p.file.unnamed(c):
		b.notes.part(c)
	case p.text && c.text && !c.script: // a field, which value reads
	default:
		field := b.notes.about(p.FormName()) // a field beside it may have the name
		b.notes.levels[0].file(besideFile{content: c, field: fieldOfFile(field.key), row: field.row, upload: field.upload})
	}
	p.file = nil
}

func (p *partReader) end(b *fieldBatch) {
	if p.file != nil {
		p.judge(b)
	}
	if p.text {
		p.value.finish(b, plainText)
	}
	if p.picture != nil && p.picture.found(nil, true) {
		p.report(b)
	}
}

const nativeUploadGuardArg = "__aerish_native_upload_guard"

// report tells rule 10043 about a script in a picture.
func (p *partReader) report(b *fieldBatch) {
	b.args = append(b.args, field{nativeUploadGuardArg, "server-script-in-image"})
	p.picture = nil
}

// ---- Headers of a part -------------------------------------------------------------------

// readableCharsets are those in which <, ' and the like are the same bytes as in ASCII.
var readableCharsets = map[string]bool{
	"": true, "utf-8": true, "utf8": true, "us-ascii": true, "iso-8859-1": true, "iso-8859-15": true, "windows-1252": true,
}

func hidingCharset(h textproto.MIMEHeader) bool {
	for _, line := range h.Values("Content-Type") {
		_, params, err := mime.ParseMediaType(line)
		charset := strings.ToLower(params["charset"])
		if err != nil {
			if _, rest, found := strings.Cut(strings.ToLower(line), "charset"); found {
				charset, _, _ = strings.Cut(strings.Trim(rest, " =\"'"), ";")
				charset = strings.Trim(charset, " \"'")
			}
		}
		if !readableCharsets[charset] {
			return true
		}
	}
	return false
}

var (
	plainFileName    = regexp.MustCompile(`(?i)[;\s]filename\s*=\s*("(?:[^"\\]|\\.)*"|[^;]*)`)
	extendedFileName = regexp.MustCompile(`(?i)[;\s]filename\*[0-9]*\*?\s*=\s*([^;]*)`)
)

// fileNames returns every name that a reader might see. isFile is false when some readers
// take the part for a text field: then the content is checked like one.
func fileNames(disposition string) (names []string, isFile bool) {
	add := func(name string) {
		if name != "" && !contains(names, name) {
			names = append(names, name)
		}
	}
	_, params, err := mime.ParseMediaType(disposition)
	add(params["filename"])
	plain := false
	for _, m := range plainFileName.FindAllStringSubmatch(disposition, -1) {
		name := strings.Trim(strings.TrimSpace(m[1]), `"`)
		plain = plain || name != ""
		add(name)
	}
	for _, m := range extendedFileName.FindAllStringSubmatch(disposition, -1) {
		name := strings.Trim(strings.TrimSpace(m[1]), `"`)
		if parts := strings.SplitN(name, "'", 3); len(parts) == 3 {
			name = parts[2]
		}
		add(decodePercent(name, false))
	}
	return names, plain && err == nil
}

func maybePicture(names []string, contentType string) bool {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "image/") {
		return true
	}
	for _, name := range names {
		switch strings.ToLower(path.Ext(name)) {
		case ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".tif", ".tiff", ".ico", ".svg", ".heic", ".avif":
			return true
		}
	}
	return false
}

// scriptSearch looks for server scripts in a picture that streams through.
type scriptSearch struct {
	started bool
	binary  bool
	window  []byte
}

const (
	scriptWindow  = 64 << 10
	scriptOverlap = 4 << 10
)

func (s *scriptSearch) found(data []byte, last bool) bool {
	s.window = append(s.window, data...)
	if !last && len(s.window) < scriptWindow {
		return false
	}
	if !s.started {
		s.started, s.binary = true, binaryImageSignature(s.window)
	}
	if hasServerScript(s.window, s.binary, last) {
		return true
	}
	s.window = append(s.window[:0], s.window[max(0, len(s.window)-scriptOverlap):]...)
	return false
}

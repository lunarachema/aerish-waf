package main

// GraphQL requests with files (multipart/form-data, "GraphQL multipart request"): the field
// "operations" holds the query, and by the rules of that format it comes before the files.
//
// So the form is read up to the first file, judged, and then the rest goes on to the origin
// while it is sent. A photo of 20 MB is never held back or refused for its size. But servers
// differ in which field they take when two have the same name (PHP the last one), so the rest
// is followed: when another "operations" turns up behind a file, the upload is broken off, and
// the origin never has a complete request.

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/textproto"
	"regexp"
	"strings"
)

const uploadHeaders = 16 << 10 // of one part

// uploadField is a field in which a server may look for the query.
type uploadField struct {
	text    []byte
	charset string
}

// graphqlUpload is the body behind what was read in advance.
type graphqlUpload struct {
	io.ReadCloser
	q     *reqInfo
	block bool

	mark   []byte // "\n--" and the boundary: a part ends here
	place  uploadPlace
	buf    []byte       // not looked at yet
	seen   int          // of buf, while the end of the headers is looked for
	field  *uploadField // the one that is being read; nil = nobody looks at this part
	fields []uploadField
	files  int
	passed bool   // the origin gets what comes now
	closed string // why the form cannot be checked
	err    error
}

type uploadPlace int

const (
	inContent   uploadPlace = iota // or in front of the first part
	inDelimiter                    // behind the boundary, until the end of the line
	inHeaders
)

// takeUpload reads a form until its first file. What was read is put back.
func (run *graphqlRun) takeUpload(r *http.Request, boundary string) []uploadField {
	u := &graphqlUpload{ReadCloser: r.Body, q: reqFrom(r.Context()), block: run.rules.block, mark: []byte("\n--" + boundary)}
	u.buf = append(u.buf, '\n') // the first boundary may be the first line
	in, held, chunk := countedBody(r), []byte(nil), make([]byte, 16<<10)
	var err error
	for err == nil && u.closed == "" && (u.files == 0 || len(u.fields) == 0) {
		if len(held) > jsonCheckMax {
			if u.field != nil {
				u.closed = graphqlTooLarge
			}
			break // nothing so far; what comes later is found on the way
		}
		var n int
		n, err = in.Read(chunk)
		held = append(held, chunk[:n]...)
		u.follow(chunk[:n])
	}
	rest := io.Reader(u)
	if err != nil {
		if u.field != nil && err == io.EOF {
			u.endPart(u.buf)
		}
		rest = failedReader{err}
	}
	if start := bytes.TrimLeft(held, " \t\r\n"); u.closed == "" && len(start) > 0 && start[0] != '-' {
		u.closed = "a form that servers read in different ways" // JSON that only says it is a form
	}
	run.closed = u.closed
	u.passed, u.buf = true, bytes.Clone(u.buf)
	fields := u.fields
	u.fields, u.field = nil, nil
	r.Body = &peekedBody{io.MultiReader(bytes.NewReader(held), rest), r.Body, held[:min(len(held), maxFieldBody)]}
	if err != nil && err != io.EOF || run.closed != "" {
		return nil
	}
	return fields
}

// Read passes the rest on and follows it.
func (u *graphqlUpload) Read(p []byte) (int, error) {
	if u.err != nil {
		return 0, u.err
	}
	n, err := u.ReadCloser.Read(p)
	if u.closed != "" {
		return n, err // reported already
	}
	if u.follow(p[:n]); u.closed == "" {
		return n, err
	}
	no := refuse("graphql", "GraphQL: "+u.closed)
	if u.q != nil {
		u.q.late.Store(&lateRefusal{refusal: no, block: u.block})
	}
	if u.block {
		u.err = attackInBody{no.status}
		return 0, u.err
	}
	return n, err
}

// follow looks at the next bytes of the form.
func (u *graphqlUpload) follow(data []byte) {
	u.buf = append(u.buf, data...)
	rest := u.buf
	for again := true; again && u.closed == ""; {
		rest, again = u.step(rest)
	}
	u.buf = u.buf[:copy(u.buf, rest)]
}

// step reads up to the next change of place. again = false: it needs more bytes.
func (u *graphqlUpload) step(b []byte) (rest []byte, again bool) {
	switch u.place {
	case inContent:
		at := bytes.Index(b, u.mark)
		if at < 0 {
			keep := min(len(b), len(u.mark)) // and a \r in front of it
			u.take(b[:len(b)-keep])
			return b[len(b)-keep:], false
		}
		u.endPart(b[:at])
		u.place = inDelimiter
		return b[at+len(u.mark):], true
	case inDelimiter:
		end := bytes.IndexByte(b, '\n')
		if end < 0 && len(b) < uploadHeaders {
			return b, false
		}
		switch line := bytes.TrimSpace(b[:max(0, end)]); {
		case end < 0, len(line) > 0 && !bytes.HasPrefix(line, []byte("--")):
			// PHP takes every line that begins like this for the end of a part, others do not.
			u.closed = "a form that servers read in different ways"
		case len(line) > 0:
			u.place = inContent // the last one
		default:
			u.place = inHeaders
		}
		return b[max(0, end):], true
	}
	// b begins with the end of the line before.
	end, size := u.headersEnd(b)
	if end >= uploadHeaders || end < 0 && len(b) > uploadHeaders+1 {
		u.closed = "a form that cannot be read"
		return b, false
	}
	if end < 0 {
		return b, false
	}
	u.seen = 0
	u.openPart(b[1:min(len(b), max(1, end+1))])
	u.place = inContent
	return b[end+size-1:], true // the \n may be the first one of the next boundary
}

// headersEnd finds the empty line behind the headers and its length, or -1. It stops there and
// goes on where it was, so a form of very many parts, or one that comes byte by byte, costs no
// more than its length.
func (u *graphqlUpload) headersEnd(b []byte) (end, size int) {
	for {
		next := bytes.IndexByte(b[u.seen:], '\n')
		if next < 0 {
			u.seen = len(b)
			return -1, 0
		}
		u.seen += next
		switch line := b[u.seen+1:]; {
		case bytes.HasPrefix(line, []byte("\n")):
			return u.seen, 2
		case bytes.HasPrefix(line, []byte("\r\n")):
			return u.seen, 3
		case len(line) == 0, len(line) == 1 && line[0] == '\r':
			return -1, 0 // the next bytes say it
		}
		u.seen++
	}
}

func (u *graphqlUpload) take(content []byte) {
	if u.field == nil {
		return
	}
	if u.field.text = append(u.field.text, content...); len(u.field.text) > jsonCheckMax+2 {
		u.closed = graphqlTooLarge
	}
}

func (u *graphqlUpload) endPart(content []byte) {
	if u.take(content); u.field != nil {
		// The first \n belongs to the headers, a \r at the end to the boundary.
		text := bytes.TrimSuffix(bytes.TrimPrefix(u.field.text, []byte("\n")), []byte("\r"))
		u.fields = append(u.fields, uploadField{text, u.field.charset})
		u.field = nil
	}
}

const mostUploadFields = 1000 // with the name of a query

func (u *graphqlUpload) openPart(headers []byte) {
	if len(headers) == 0 {
		return // without a name
	}
	lines := io.MultiReader(bytes.NewReader(headers), strings.NewReader("\r\n"))
	h, err := textproto.NewReader(bufio.NewReaderSize(lines, len(headers)+2)).ReadMIMEHeader() // the usual 4 KB would be for every part
	if err != nil && !errors.Is(err, io.EOF) {
		u.closed = "a form that cannot be read"
		return
	}
	query, isFile := false, false
	for _, line := range h["Content-Disposition"] {
		if strings.Contains(line, "=?") {
			u.closed = "a field with an encoded name" // some servers in Java decode it
			return
		}
		names, _ := fileNames(line)
		isFile = isFile || len(names) > 0
		fields, ok := fieldNames(line)
		if !ok {
			u.closed = "a form that cannot be read"
			return
		}
		for _, name := range fields {
			query = query || foldsToAny(name, graphqlNames)
		}
	}
	switch encoding := strings.TrimSpace(h.Get("Content-Transfer-Encoding")); {
	case !query:
		if isFile {
			u.files++
		}
	case u.passed:
		u.closed = "a query behind the files, where it cannot be checked"
	case encoding != "" && !foldsToAny(encoding, []string{"7bit", "8bit", "binary"}):
		u.closed = "an encoded field, which cannot be checked" // Django decodes base64
	case len(u.fields) == mostUploadFields:
		u.closed = "too many fields with a query"
	default:
		u.field = &uploadField{charset: charsetOf(h.Get("Content-Type"))}
	}
}

var (
	plainFieldName    = regexp.MustCompile(`(?i)(?:^|[;\s])name\s*=\s*("(?:[^"\\]|\\.)*"|[^;]*)`)
	extendedFieldName = regexp.MustCompile(`(?i)(?:^|[;\s])name\*[0-9]*\*?\s*=\s*([^;]*)`)
)

const mostNameParts = 20 // name*0=, name*1=, ...

// fieldNames returns every name that a reader might see. false: there are too many to look at.
func fieldNames(disposition string) (names []string, ok bool) {
	add := func(name string) {
		name, _, _ = strings.Cut(name, "[") // PHP reads query[] as query
		names = append(names, strings.Trim(name, " \x00"))
	}
	plain := plainFieldName.FindAllStringSubmatch(disposition, mostNameParts+1)
	extended := extendedFieldName.FindAllStringSubmatch(disposition, mostNameParts+1)
	if len(plain) > mostNameParts || len(extended) > mostNameParts {
		return nil, false
	}
	for _, m := range plain {
		name := strings.TrimSpace(m[1])
		add(strings.Trim(name, `"'`))
		add(strings.ReplaceAll(strings.Trim(name, `"'`), `\`, ""))
	}
	whole := ""
	for _, m := range extended {
		name := strings.Trim(strings.TrimSpace(m[1]), `"`)
		if parts := strings.SplitN(name, "'", 3); len(parts) == 3 {
			name = parts[2]
		}
		name = decodePercent(name, false)
		add(name)
		whole += name // name*0="oper"; name*1="ations"
		add(whole)
	}
	return names, true
}

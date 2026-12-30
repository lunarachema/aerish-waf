package main

// The attack inspection of gRPC calls.
//
// Path, headers and metadata are checked before the application hears of the call. The body
// cannot be: it is a stream that may never end, and in many calls the application speaks
// first. So the call is passed on at once, and each message is held back until all of it
// was checked. After an attack nothing more is passed on and the call is broken off, so the
// application never has the message.
//
// Messages are read without knowing their types. protobuf writes numbers, not names, and
// text, bytes and messages inside of messages all look alike, so what a field is has to be
// told from its content; in doubt it is checked as both. Fields are called by their numbers:
// grpc.2.1 is field 1 of the message in field 2. An exception for a field uses that name.
//
// Limits:
//   - A message of more than 4 MiB, packed or unpacked, is refused (rule 10000035). That is
//     also what most gRPC libraries accept at most.
//   - Compression other than gzip and deflate is refused (rule 10000036).
//   - Bytes that are neither text nor a message (pictures, encrypted data, formats other
//     than protobuf and JSON) are searched only for longer pieces of text.
//   - Answers of the application are not inspected.
// These rules can be excepted like all others; then such messages pass unchecked.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

const (
	// protoDepth is how deep messages may lie in each other, as in C++ and Java.
	protoDepth = 100
	// protoGroups is the same for groups, the old form of messages. Go allows the most.
	protoGroups = 10000
	// grpcRemembered bounds what a stream keeps in memory about values it has seen.
	grpcRemembered = 5000
	// textPiece is the shortest text that is looked for in bytes that are no text.
	textPiece = 16
)

// readCall checks what is there before the first message and puts a guard before the rest.
// It is a part of the turn in which the headers are checked.
func (in *inspection) readCall(tx types.Transaction) {
	first := newFieldBatch()
	metadataFields(first, in.r.Header)
	if strings.Count(in.r.URL.RawQuery, "&") >= queryArguments {
		first.problem(problemArguments)
	}
	in.checkFields(tx, first)
	if tx.Interruption() != nil || in.r.Body == nil || in.r.Body == http.NoBody {
		return
	}
	g := &grpcGuard{src: in.r.Body, codec: codecOf(in.r.Header), known: fieldBatchFor(in.waf).known, waf: in.waf, room: chargeFor(in.r), check: in.checkLaterPart}
	g.codec.room = chargeFor(in.r)
	g.broken = func(err error) {
		var attack attackInBody
		var busy *busyError
		if q := reqFrom(in.r.Context()); q != nil {
			switch {
			case errors.As(err, &attack):
				q.breakCall(attack.status)
			case errors.As(err, &busy):
				q.breakCall(http.StatusServiceUnavailable)
			}
		}
	}
	in.r.Body = g
}

// metadataFields: metadata whose name ends in "-bin" is base64, which the rules for headers
// cannot read. The application gets it decoded.
func metadataFields(b *fieldBatch, h http.Header) {
	for name, values := range h {
		name = strings.ToLower(name)
		if !strings.HasSuffix(name, "-bin") {
			continue
		}
		for _, value := range strings.Split(strings.Join(values, ","), ",") {
			raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(value), "="))
			if err == nil && len(raw) > 0 {
				newProtoScan(b, len(raw)).value("grpc.metadata."+name[:min(len(name), longestName)], raw, 0)
			}
		}
	}
}

// ---- The stream ------------------------------------------------------------------------

// grpcGuard is the body of a call as the application gets it: whole messages, each checked.
type grpcGuard struct {
	src   io.ReadCloser
	codec grpcCodec
	known *knownFields
	waf   coraza.WAF    // for known
	room  *memoryCharge // for the message that is held back, see bodymemory.go
	check func(*fieldBatch) error
	// broken hears why the call has to be broken off.
	broken func(error)

	mu    sync.Mutex // the proxy may still read while the call ends
	buf   bytes.Buffer
	ready []byte // of buf: checked and not yet passed on
	free  int64  // so many bytes after ready pass unchecked, because a rule is off or only watches
	err   error
}

func (g *grpcGuard) Close() error { return g.src.Close() }

// Read is outside the reach of catchPanic, as bodyGuard.Read is.
func (g *grpcGuard) Read(p []byte) (n int, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer func() {
		if bug := recover(); bug != nil {
			log.Printf("[aerish-coraza] bug while reading a gRPC message: %v\n%s", bug, debug.Stack())
			g.ready, g.free, g.err = nil, 0, errBugInReader
			n, err = 0, g.err
		}
	}()
	if len(p) == 0 {
		return 0, nil
	}
	for {
		switch {
		case len(g.ready) > 0:
			n = copy(p, g.ready)
			g.ready = g.ready[n:]
			return n, nil
		case g.err != nil:
			return 0, g.err
		case g.free > 0:
			n, err = g.src.Read(p[:min(int64(len(p)), g.free)])
			g.free -= int64(n)
			g.err = err
			return n, err
		}
		g.next()
	}
}

// next reads one message and checks it. Afterwards ready, free or err is set.
func (g *grpcGuard) next() {
	// A stream may be quiet for hours, and nobody ends it for that. So it keeps little, and
	// nothing when many do.
	plenty := g.room.plenty()
	if g.buf.Cap() > valueWindow || !plenty {
		g.buf = bytes.Buffer{}
	}
	if len(g.known.seen) > grpcRemembered || !plenty {
		g.known = fieldBatchFor(g.waf).known
	}
	g.buf.Reset()
	if !g.has(g.buf.Cap()) {
		return
	}
	if _, err := io.CopyN(&g.buf, g.src, grpcHead); err != nil {
		g.brokenOff(err)
		return
	}
	packed, size := g.buf.Bytes()[0], int64(binary.BigEndian.Uint32(g.buf.Bytes()[1:]))
	b := g.batch()
	switch {
	case packed > 1:
		b.problem(problemGRPCShape)
		if g.passes(b) {
			g.free = 1 << 62 // nobody can say where the next message begins
		}
		return
	case size > mostHeld:
		b.problem(problemGRPCSize)
		if g.passes(b) {
			g.free = size
		}
		return
	}
	// What is taken apart of it takes about as much again.
	full := false
	err := copyMessage(&g.buf, g.src, size, func(n int) error { full = !g.has(2 * n); return g.err })
	switch {
	case full:
		return
	case err != nil:
		g.brokenOff(err)
		return
	}
	err = g.codec.fields(b, packed == 1, g.buf.Bytes()[grpcHead:])
	if err != nil {
		g.refuse(err)
		return
	}
	g.passes(b)
	_ = g.codec.room.set(0)
}

// copyMessage reads a message in pieces, and says after each how much memory it takes.
func copyMessage(to *bytes.Buffer, from io.Reader, size int64, takes func(int) error) error {
	for left := size; left > 0; {
		n, err := io.CopyN(to, from, min(left, valueWindow))
		if err == nil {
			err = takes(to.Cap())
		}
		if left -= n; err != nil {
			return err
		}
	}
	return nil
}

// has says how much the guard keeps, and whether there is room for it.
func (g *grpcGuard) has(n int) bool {
	if err := g.room.set(n + 40*len(g.known.seen)); err != nil {
		g.refuse(err)
		return false
	}
	return true
}

func (g *grpcGuard) refuse(err error) {
	g.err = err
	if g.broken != nil {
		g.broken(err)
	}
}

// passes checks a batch and releases what is in buf.
func (g *grpcGuard) passes(b *fieldBatch) bool {
	if !b.empty() {
		if err := g.check(b); err != nil {
			g.refuse(err)
			return false
		}
	}
	g.ready = g.buf.Bytes()
	g.room.checked()
	return true
}

// brokenOff: the body ended. A piece of a message is of no use to anybody.
func (g *grpcGuard) brokenOff(err error) {
	if err == io.EOF && g.buf.Len() > 0 {
		b := g.batch()
		b.problem(problemGRPCShape)
		if !g.passes(b) {
			return
		}
	}
	g.refuse(err)
}

// batch remembers what was seen in the stream, but the first values of every message get
// the same attention.
func (g *grpcGuard) batch() *fieldBatch {
	g.known.alone, g.known.suspicious = 0, 0
	return &fieldBatch{known: g.known}
}

// grpcScanner reads messages that come under another name. Some gRPC libraries do not look
// at the Content-Type, and grpc-web has the same messages. What has not their form is a
// file, which nobody inspects.
type grpcScanner struct {
	in    *bufio.Reader
	codec grpcCodec
	room  *memoryCharge // for the message that is taken apart
	file  bool
	// said: the visitor calls it gRPC in a way that is no call for us: "application/grpc+",
	// the type twice, grpc-web. Then the same as in a call has to be readable.
	said bool
}

func newGRPCScanner(in *bufio.Reader, r *http.Request) *grpcScanner {
	s := &grpcScanner{in: in, codec: codecOf(r.Header), room: chargeFor(r)}
	s.codec.room = chargeFor(r)
	for _, t := range r.Header["Content-Type"] {
		t = strings.ToLower(strings.TrimSpace(t))
		// The text form is base64, which has no frames.
		s.said = s.said || strings.HasPrefix(t, "application/grpc") && !strings.HasPrefix(t, "application/grpc-web-text")
	}
	return s
}

// unreadable returns why a frame cannot be checked; "" = it can.
func (s *grpcScanner) unreadable(head []byte) string {
	switch {
	case head[0] > 1:
		return problemGRPCShape
	case binary.BigEndian.Uint32(head[1:]) > mostHeld:
		return problemGRPCSize
	case head[0] == 1 && !s.codec.unpacks():
		return problemGRPCPacked
	}
	return ""
}

func (s *grpcScanner) next(b *fieldBatch) (int, error) {
	if !s.file {
		head, err := s.in.Peek(grpcHead)
		if err != nil {
			_, _ = s.in.Discard(len(head))
			return 0, err
		}
		problem := s.unreadable(head)
		if s.file = problem != ""; s.file && s.said {
			b.problem(problem)
		}
		if !s.file {
			packed, size := head[0] == 1, binary.BigEndian.Uint32(head[1:])
			_, _ = s.in.Discard(grpcHead)
			var message bytes.Buffer
			err := copyMessage(&message, s.in, int64(size), func(n int) error {
				if no := s.room.set(2 * n); no != nil {
					return &unreadError{no}
				}
				return nil
			})
			if err != nil {
				return 0, err // no message, so nobody will read it as one
			}
			if err := s.codec.fields(b, packed, message.Bytes()); err != nil {
				return 0, err
			}
			_, _ = s.room.set(0), s.codec.room.set(0)
			return s.in.Buffered(), nil
		}
	}
	n, err := s.in.Discard(s.in.Size() / 2)
	if n > 0 && err == io.EOF {
		return 0, nil
	}
	return s.in.Buffered(), err
}

// ---- One message -----------------------------------------------------------------------

// grpcCodec is how the messages of a call are written.
type grpcCodec struct {
	compression string        // of messages that are marked as compressed
	json        bool          // the caller says that they are JSON
	room        *memoryCharge // for what is unpacked; nil = not counted
}

func codecOf(h http.Header) grpcCodec {
	c := grpcCodec{json: strings.Contains(strings.ToLower(h.Get("Content-Type")), "json")}
	for i, v := range h["Grpc-Encoding"] {
		v = strings.ToLower(strings.TrimSpace(v))
		if i > 0 && v != c.compression {
			v = "contradicting"
		}
		c.compression = v
	}
	return c
}

func (c grpcCodec) unpacks() bool { return c.compression == "gzip" || c.compression == "deflate" }

// fields puts what is in a message into the batch. An error means that it was not read,
// because there is no memory for it.
func (c grpcCodec) fields(b *fieldBatch, packed bool, message []byte) error {
	if packed {
		var problem string
		var err error
		if message, problem, err = c.unpack(message); err != nil {
			return err
		} else if problem != "" {
			b.problem(problem)
			return nil
		}
	}
	if len(message) == 0 {
		return nil
	}
	start := bytes.TrimLeft(message, " \t\r\n")
	isJSON := len(start) > 0 && (start[0] == '{' || start[0] == '[') && json.Valid(message)
	if isJSON || c.json {
		jsonFields(b, message)
	}
	if !isJSON { // also when the caller says so: many servers read protobuf whatever it is called
		newProtoScan(b, len(message)).whole(message)
	}
	return nil
}

func (c grpcCodec) unpack(message []byte) (plain []byte, problem string, busy error) {
	var z io.Reader
	var err error
	counted := &countedReader{charge: c.room}
	switch c.compression {
	case "gzip":
		z, err = gzip.NewReader(bytes.NewReader(message))
	case "deflate":
		z, err = zlib.NewReader(bytes.NewReader(message))
	default:
		return nil, problemGRPCPacked, nil
	}
	if err == nil {
		if c.room != nil {
			counted.in = z
			z = counted
		}
		plain, err = io.ReadAll(io.LimitReader(z, mostHeld+1))
	}
	switch {
	case counted.refused != nil:
		return nil, "", &unreadError{counted.refused}
	case len(plain) > mostHeld:
		return nil, problemGRPCSize, nil
	case err != nil:
		return nil, problemGRPCShape, nil
	}
	return plain, "", nil
}

func jsonFields(b *fieldBatch, message []byte) {
	s := newJSONScanner(bufio.NewReaderSize(bytes.NewReader(message), min(len(message)+16, valueWindow)))
	for {
		if _, err := s.next(b); err != nil {
			return
		}
	}
}

// protoScan takes one protobuf message apart.
type protoScan struct {
	b    *fieldBatch
	left int // bytes that may still be looked at; the same ones count again on every level
}

func newProtoScan(b *fieldBatch, size int) *protoScan { return &protoScan{b, 8*size + mostHeld} }

func (s *protoScan) whole(message []byte) {
	if ok, _ := readsAsMessage(message); ok {
		s.message("grpc", message, 0)
		return
	}
	s.value("grpc", message, 0)
}

func (s *protoScan) message(name string, message []byte, depth int) {
	for len(message) > 0 {
		f := nextProtoField(message)
		if f.wire == protoBytes && len(f.data) > 0 {
			inner := name
			if len(inner) < longestName {
				inner += "." + strconv.FormatUint(f.number, 10)
			}
			s.value(inner, f.data, depth+1)
		}
		message = message[f.size:]
	}
}

// value judges the content of one field: a text, a message, or other bytes. Text without
// control characters can be a message as well (a tag may look like a letter), so it is read
// as both.
func (s *protoScan) value(name string, v []byte, depth int) {
	if s.left -= len(v); s.left < 0 || depth > protoDepth {
		s.b.problem(problemGRPCShape)
		return
	}
	isText := utf8.Valid(v)
	plain := isText && bytes.IndexFunc(v, isControl) < 0
	message, hidesText := readsAsMessage(v)
	if message {
		s.message(name, v, depth)
	}
	switch {
	case plain, isText && !message:
		s.text(name, v)
	case isText:
		// Somebody could write a text so that it also reads as a message. Small numbers are
		// characters too (39 is a quote), but between them stand the control characters.
		if hidesText || hasTextRun(v, 6) && looksLikeInjection(readable(v)) {
			s.text(name, v)
		}
	case !message && (fileTypeOf(v) == nil || textType(v) != ""):
		if mostlyText(v) {
			s.text(name, v)
			return
		}
		for _, piece := range textPieces(v, textPiece) {
			if looksLikeInjection(piece) {
				s.b.add(name, name, piece)
			}
		}
	}
}

// webAddress is what the exceptions for fields with URLs are meant for (directives.go).
var webAddress = regexp.MustCompile("^https?://[A-Za-z0-9.-]+(:[0-9]+)?([/?#][^\\s<>\"'`\\\\]*)?$")

func (s *protoScan) text(name string, v []byte) {
	text := readable(v)
	if webAddress.MatchString(text) {
		name += ".url"
	}
	for len(text) > valueWindow+valueOverlap {
		s.b.add(name, name, text[:valueWindow+valueOverlap])
		text = text[valueWindow:]
	}
	s.b.add(name, name, text)
}

// isControl: characters that no text has. Rules refuse them, but in bytes they are normal.
func isControl(c rune) bool { return c < ' ' && c != '\t' && c != '\n' && c != '\r' || c == 0x7f }

// readable replaces what is no text by spaces.
func readable(v []byte) string {
	return strings.ToValidUTF8(strings.Map(func(c rune) rune {
		if isControl(c) || c == utf8.RuneError {
			return ' '
		}
		return c
	}, string(v)), " ")
}

func isASCIIText(c byte) bool { return c >= ' ' && c <= '~' || c == '\t' || c == '\n' || c == '\r' }

func allText(v []byte) bool {
	for _, c := range v {
		if !isASCIIText(c) {
			return false
		}
	}
	return true
}

func mostlyText(v []byte) bool {
	n := 0
	for _, c := range v {
		if isASCIIText(c) {
			n++
		}
	}
	return n*10 >= len(v)*8
}

// hasTextRun: at least n characters in a row. SQL and shells take \v and \f as spaces.
func hasTextRun(v []byte, n int) bool {
	run := 0
	for _, c := range v {
		if !isASCIIText(c) && c != '\v' && c != '\f' {
			run = 0
		} else if run++; run == n {
			return true
		}
	}
	return false
}

// textPieces are the texts in v with at least so many characters.
func textPieces(v []byte, least int) (out []string) {
	start := 0
	for i := 0; i <= len(v); i++ {
		if i < len(v) && isASCIIText(v[i]) {
			continue
		}
		if i-start >= least {
			out = append(out, string(v[start:i]))
		}
		start = i + 1
	}
	return out
}

// ---- The format of protobuf ------------------------------------------------------------

const (
	protoFixed64    = 1
	protoBytes      = 2
	protoGroupStart = 3
	protoGroupEnd   = 4
	protoFixed32    = 5
)

type protoField struct {
	number uint64
	wire   int
	data   []byte // content of protoBytes and of the fixed ones
	size   int    // with the tag; 0 = this is no field
}

func nextProtoField(b []byte) protoField {
	tag, at := binary.Uvarint(b)
	if at <= 0 {
		return protoField{}
	}
	f := protoField{number: tag >> 3, wire: int(tag & 7)}
	length := uint64(0)
	switch f.wire {
	case 0:
		_, n := binary.Uvarint(b[at:])
		if n <= 0 {
			return protoField{}
		}
		at += n
	case protoFixed64:
		length = 8
	case protoFixed32:
		length = 4
	case protoBytes:
		n := 0
		if length, n = binary.Uvarint(b[at:]); n <= 0 {
			return protoField{}
		}
		at += n
	case protoGroupStart, protoGroupEnd:
	default:
		return protoField{}
	}
	if length > uint64(len(b)-at) {
		return protoField{}
	}
	f.data, f.size = b[at:at+int(length)], at+int(length)
	return f
}

// readsAsMessage reports whether b is a list of fields up to its last byte. hidesText: a
// number in it consists of printable characters only, which real numbers hardly ever do.
func readsAsMessage(b []byte) (ok, hidesText bool) {
	var groups []uint64
	for len(b) > 0 {
		f := nextProtoField(b)
		if f.size == 0 {
			return false, false
		}
		switch f.wire {
		case protoFixed64, protoFixed32:
			hidesText = hidesText || allText(f.data)
		case protoGroupStart:
			if len(groups) == protoGroups {
				return false, false
			}
			groups = append(groups, f.number)
		case protoGroupEnd:
			if len(groups) == 0 || groups[len(groups)-1] != f.number {
				return false, false
			}
			groups = groups[:len(groups)-1]
		}
		b = b[f.size:]
	}
	return len(groups) == 0, hidesText
}

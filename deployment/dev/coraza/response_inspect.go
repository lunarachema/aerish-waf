package main

// Looks at answers for personal data (dlp.go) on their way to the visitor.
//
//   - monitor: the answer passes at once and unchanged, a copy is looked at.
//   - redact: the answer is masked while it passes, whatever its size. Only a number or
//     word that may continue in the next piece waits.
//   - block: the answer is held back up to max_kb. If something is found the visitor gets
//     the block page and nothing of the answer. An answer that takes longer than
//     answerHold, or an event stream, cannot be held back: it passes piece by piece and
//     the connection is broken before the first piece with personal data. What lies behind
//     max_kb passes unchecked.
//
// Only text is looked at. For block and redact the origin is asked for uncompressed
// answers; they are compressed again for the visitor, by compress.go when the site has that.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// answerHold is how long a visitor waits for the first byte in block mode when an answer
// comes slowly.
var answerHold = 2 * time.Second

// answerTail is how much of a long answer waits for the next piece, so that an own pattern
// is found when it lies across two pieces.
const answerTail = 256

var (
	errAnswerWithheld = errors.New("personal data in the answer: not sent")
	errAnswerPartial  = errors.New("only a part of the text: asking again for all of it")
)

// leakReport is what was found in one answer.
type leakReport struct {
	counts   map[string]int
	action   string // blocked | detected
	what     string // for the operator
	complete bool   // the whole answer was looked at
}

// vars lists kinds and numbers, never a value: "dlp:nik x3; dlp:email x1".
func (l *leakReport) vars(c *dlpRules) string {
	kinds := []string{"nik", "credit_card", "phone_id", "email"}
	for _, p := range c.custom {
		kinds = append(kinds, p.kind)
	}
	var out []string
	for _, kind := range kinds {
		if n := l.counts[kind]; n > 0 {
			out = append(out, "dlp:"+kind+" x"+itoa(n))
			delete(l.counts, kind) // two own patterns may have the same name
		}
	}
	return strings.Join(out, "; ")
}

// addTo puts the finding into the event. An attack that was found in the request stays
// the headline.
func (l *leakReport) addTo(ev *wafEvent, c *dlpRules) {
	if l == nil || len(l.counts) == 0 {
		return
	}
	vars := l.vars(c)
	if ev.MatchedVars != "" {
		vars = ev.MatchedVars + "; " + vars
	}
	ev.MatchedVars = vars
	if ev.unnamed() {
		ev.Threat, ev.Severity, ev.RuleID, ev.Detail = "data_leak", "warning", "", l.what
		if !l.complete {
			ev.Detail += "; only the first " + itoa(c.limit>>10) + " KB were checked"
		}
		ev.Action = l.action
	} else if l.action == "blocked" {
		ev.Action = l.action
	}
}

// inspectAnswers wraps the way to the origin. The finding is left in the request's info.
func inspectAnswers(next http.Handler, c *dlpRules) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A request with "Upgrade" is no exception: only the origin decides whether the
		// connection changes, and an ordinary answer has to be checked as well.
		if r.Method == http.MethodHead {
			next.ServeHTTP(w, r)
			return
		}
		out := r.Clone(r.Context())
		out.Body = r.Body
		if c.mode == "monitor" {
			out.Header.Set("Accept-Encoding", readableEncodings(r))
		} else {
			out.Header.Set("Accept-Encoding", "identity")
		}
		a := &answerInspector{w: w, r: r, rules: c, before: w.Header().Clone(), found: &leakReport{counts: map[string]int{}, action: "detected", complete: true}}
		aborted := serveThrough(next, a, out)
		if a.partial {
			// Pieces of a text could be asked for so small that nothing is recognised.
			out.Header.Del("Range")
			out.Header.Del("If-Range")
			resetHeader(w.Header(), a.before)
			a.partial, a.status = false, 0
			aborted = serveThrough(next, a, out)
		}
		a.finish(aborted)
		if q := reqFrom(r.Context()); q != nil {
			q.leak = a.found
		}
		if (aborted || a.err != nil) && !a.refused {
			panic(http.ErrAbortHandler)
		}
	})
}

// readableEncodings keeps of the visitor's wishes what this engine can unpack.
func readableEncodings(r *http.Request) string {
	if acceptsGzip(r) {
		return "gzip"
	}
	return "identity"
}

func acceptsGzip(r *http.Request) bool { return acceptsEncoding(r.Header, "gzip", true) }

// acceptsEncoding looks for name, or for "*" when any is true. What is said about the name
// itself counts more.
func acceptsEncoding(h http.Header, name string, any bool) bool {
	accepted := false
	for _, part := range strings.Split(strings.Join(h["Accept-Encoding"], ","), ",") {
		coding, params, _ := strings.Cut(strings.ToLower(part), ";")
		if coding = strings.TrimSpace(coding); coding != name && (coding != "*" || !any) {
			continue
		}
		q := strings.TrimSpace(params)
		wanted := q != "q=0" && q != "q=0.0" && q != "q=0.00" && q != "q=0.000"
		if coding == name {
			return wanted
		}
		accepted = wanted
	}
	return accepted
}

func resetHeader(h, to http.Header) {
	clear(h)
	for name, values := range to {
		h[name] = append([]string(nil), values...)
	}
}

type answerInspector struct {
	w      http.ResponseWriter
	r      *http.Request
	rules  *dlpRules
	before http.Header // as it was before the origin answered
	found  *leakReport

	mu      sync.Mutex // the hold timer and the unpacker run beside the handler
	status  int
	skip    bool // nothing to look at: everything passes
	html    bool
	partial bool // see errAnswerPartial
	refused bool // the block page was sent
	err     error

	encoding string    // monitor: how the copy is packed
	copied   []byte    // monitor: packed copy
	unpack   *unpacker // block and redact: the origin packed the answer anyway

	text    []byte // plain text that waits
	sent    int    // the beginning of text that was already sent; kept to look back at
	seen    int    // plain bytes so far
	holding bool   // block: nothing was sent yet
	timer   *time.Timer
	out     io.Writer // the visitor, or a gzip writer in front of him
	packer  *gzip.Writer
	started bool // the header was sent
}

func (a *answerInspector) Header() http.Header { return a.w.Header() }

func (a *answerInspector) WriteHeader(code int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.writeHeader(code)
}

func (a *answerInspector) writeHeader(code int) {
	if a.status != 0 {
		return
	}
	if code < 200 && code != http.StatusSwitchingProtocols {
		a.w.WriteHeader(code)
		return
	}
	a.status = code
	h := a.Header()
	kind := answerKind(h.Get("Content-Type"))
	q := reqFrom(a.r.Context())
	if code == http.StatusSwitchingProtocols || code == http.StatusNoContent || code == http.StatusNotModified || q != nil && q.ownPage {
		kind = ""
	}
	if code == http.StatusPartialContent {
		if a.rules.mode != "monitor" && (kind != "" || strings.HasPrefix(strings.ToLower(h.Get("Content-Type")), "multipart/")) {
			a.partial = true
			return
		}
	}
	encoding := strings.ToLower(strings.TrimSpace(h.Get("Content-Encoding")))
	if encoding == "identity" {
		encoding = ""
	}
	switch encoding {
	case "", "gzip", "x-gzip", "deflate":
	default:
		if kind != "" {
			logUnreadable(q, encoding)
		}
		kind = ""
	}
	a.skip, a.html, a.encoding = kind == "", kind == "html", encoding
	if a.skip || a.rules.mode == "monitor" {
		a.started, a.out = true, a.w
		a.w.WriteHeader(code)
		return
	}
	if encoding != "" {
		h.Del("Content-Encoding")
		h.Del("Content-Length")
		a.unpack = newUnpacker(encoding, a.takePlain)
	}
	for _, name := range []string{"Accept-Ranges", "Content-Md5", "Digest", "Content-Digest", "Repr-Digest"} {
		h.Del(name)
	}
	if a.rules.mode == "block" && kind != "events" {
		a.holding = true
		a.timer = time.AfterFunc(answerHold, a.waitedLong)
		return
	}
	a.start(kind != "events")
}

// answerKind: "" = not text, html, events, or text.
func answerKind(contentType string) string {
	t, _, _ := strings.Cut(strings.ToLower(contentType), ";")
	switch t = strings.TrimSpace(t); t {
	case "text/css":
		return ""
	case "text/html", "application/xhtml+xml":
		return "html"
	case "text/event-stream":
		return "events"
	case "application/json", "application/xml", "application/javascript", "application/x-javascript", "application/ecmascript",
		"application/csv", "application/x-ndjson", "application/ndjson", "application/x-www-form-urlencoded":
		return "text"
	}
	if strings.HasPrefix(t, "text/") || strings.HasSuffix(t, "+json") || strings.HasSuffix(t, "+xml") {
		return "text"
	}
	return ""
}

var unreadableLogged sync.Map // by site, so that a site is mentioned once

func logUnreadable(q *reqInfo, encoding string) {
	if q == nil || q.site == nil {
		return
	}
	if _, before := unreadableLogged.LoadOrStore(q.site.domain, true); !before {
		log.Printf("[aerish-coraza] %s: the origin sends %q although it was asked not to; such answers are not checked for personal data", q.site.domain, encoding)
	}
}

// start sends the header. Answers were asked for unpacked, so they are packed here.
func (a *answerInspector) start(pack bool) {
	a.started, a.holding, a.out = true, false, a.w
	h := a.Header()
	size, err := strconv.Atoi(h.Get("Content-Length"))
	if pack && !a.rules.leavesPacking && acceptsGzip(a.r) && (err != nil || size >= worthPacking) && !strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-transform") {
		h.Set("Content-Encoding", "gzip")
		h.Add("Vary", "Accept-Encoding")
		h.Del("Content-Length")
		if tag := h.Get("Etag"); tag != "" && !strings.HasPrefix(tag, "W/") {
			h.Set("Etag", "W/"+tag)
		}
		a.packer = packers.Get().(*gzip.Writer)
		a.packer.Reset(a.w)
		a.out = a.packer
	}
	a.w.WriteHeader(a.status)
}

var packers = sync.Pool{New: func() any {
	z, _ := gzip.NewWriterLevel(io.Discard, 5)
	return z
}}

func (a *answerInspector) Write(p []byte) (int, error) {
	a.mu.Lock()
	if a.status == 0 {
		if a.Header().Get("Content-Type") == "" {
			a.Header().Set("Content-Type", http.DetectContentType(p))
		}
		a.writeHeader(http.StatusOK)
	}
	switch {
	case a.partial:
		a.mu.Unlock()
		return 0, errAnswerPartial
	case a.err != nil:
		defer a.mu.Unlock()
		return 0, a.err
	case a.unpack != nil:
		unpack := a.unpack
		a.mu.Unlock() // the unpacker calls takePlain
		return unpack.Write(p)
	}
	defer a.mu.Unlock()
	if a.skip {
		return a.w.Write(p)
	}
	if a.rules.mode == "monitor" {
		n, err := a.w.Write(p)
		a.watch(p[:n])
		return n, err
	}
	if err := a.take(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (a *answerInspector) takePlain(p []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.take(p)
}

// watch looks at a copy in monitor mode. A packed answer is looked at when it is complete.
func (a *answerInspector) watch(p []byte) {
	if a.encoding != "" {
		if free := a.rules.limit - len(a.copied); len(p) > free {
			p, a.found.complete = p[:free], false
		}
		a.copied = append(a.copied, p...)
		return
	}
	if free := a.rules.limit - a.seen; len(p) > free {
		p, a.found.complete = p[:free], false
	}
	if len(p) > 0 {
		a.seen += len(p)
		a.text = append(a.text, p...)
		_ = a.pass(false)
	}
}

// take receives plain text in block and redact mode.
func (a *answerInspector) take(p []byte) error {
	if a.err != nil {
		return a.err
	}
	a.seen += len(p)
	if a.rules.mode == "block" && a.seen > a.rules.limit && !a.holding {
		// Everything that is checked was checked.
		a.found.complete = false
		if a.err = a.pass(true); a.err == nil {
			_, a.err = a.out.Write(p)
		}
		return a.err
	}
	a.text = append(a.text, p...)
	if !a.holding {
		a.err = a.pass(false)
		return a.err
	}
	if len(a.text) > a.rules.limit {
		a.found.complete = false
		a.err = a.release(false)
	}
	return a.err
}

func (a *answerInspector) waitedLong() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.holding && a.err == nil && len(a.text) > 0 {
		if a.err = a.release(false); a.err == nil {
			a.flush()
		}
	} else if a.holding && a.err == nil {
		a.timer.Reset(answerHold)
	}
}

// release ends the holding back: with the block page, or by sending what was held.
func (a *answerInspector) release(all bool) error {
	if hits := a.rules.find(a.text); len(hits) > 0 {
		a.count(hits)
		a.refuse()
		return errAnswerWithheld
	}
	a.start(true)
	end := len(a.text)
	if !all {
		end = a.certain()
	}
	return a.send(end)
}

func (a *answerInspector) refuse() {
	a.holding, a.refused, a.text = false, true, nil
	a.found.action, a.found.what = "blocked", "personal data in the answer: block page sent instead"
	resetHeader(a.Header(), a.before)
	writeBlock(a.w, a.r, http.StatusForbidden)
}

func (a *answerInspector) count(hits []dlpHit) {
	for _, h := range hits {
		a.found.counts[h.kind]++
	}
}

// pass looks at the waiting text and sends what is certain. all = nothing follows.
func (a *answerInspector) pass(all bool) error {
	end := len(a.text)
	if !all {
		end = max(a.sent, a.certain())
	}
	hits := a.rules.find(a.text)
	fresh := hits[:0]
	for _, h := range hits {
		if h.end <= a.sent || h.start < a.sent {
			continue // was looked at with the piece before
		}
		if h.end > end {
			end = max(a.sent, min(end, h.start)) // it may still grow
			break
		}
		fresh = append(fresh, h)
	}
	a.count(fresh)
	switch a.rules.mode {
	case "monitor":
		a.found.what = "personal data in the answer: sent unchanged"
	case "block":
		if len(fresh) > 0 {
			a.found.action, a.found.what = "blocked", "personal data in a long or slow answer: connection ended before it"
			return errAnswerWithheld
		}
	case "redact":
		a.found.what = "personal data in the answer: masked"
		for _, h := range fresh {
			h.mask(a.text, a.html)
		}
	}
	return a.send(end)
}

// send passes the text up to end on; in monitor mode it already went out.
func (a *answerInspector) send(end int) error {
	if a.rules.mode != "monitor" && end > a.sent {
		if _, err := a.out.Write(a.text[a.sent:end]); err != nil {
			return err
		}
	}
	// Keep a little of what was sent: the start of a word is judged by what is before it.
	drop := max(0, end-16)
	a.text = append(a.text[:0], a.text[drop:]...)
	a.sent = end - drop
	return nil
}

// certain returns how much of the text cannot change its meaning with the next piece: all
// but a last word or number, and in bulk transfers a little more for own patterns.
func (a *answerInspector) certain() int {
	n := len(a.text)
	least := max(0, n-answerTail)
	if len(a.rules.custom) > 0 && n-a.sent > 4096 {
		return least
	}
	i := n
	for i > least && (isMailByte(a.text[i-1]) || a.text[i-1] == '@') {
		i--
	}
	// "0812 3456" may go on with " 7890".
	for i > least+1 && (a.text[i-1] == ' ' && isDigit(a.text[i-2]) || isDigit(a.text[i-1]) || a.text[i-1] == '-' || a.text[i-1] == '+') {
		i--
	}
	return i
}

func (a *answerInspector) Flush() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.status == 0 {
		a.writeHeader(http.StatusOK)
	}
	a.flush()
}

func (a *answerInspector) flush() {
	if !a.started || a.err != nil {
		return
	}
	if a.packer != nil {
		_ = a.packer.Flush()
	}
	_ = http.NewResponseController(a.w).Flush()
}

func (a *answerInspector) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(a.w).Hijack()
}

func (a *answerInspector) Unwrap() http.ResponseWriter { return a.w }

// finish sends what still waits. Of an answer that broke off nothing more is sent.
func (a *answerInspector) finish(aborted bool) {
	if a.unpack != nil {
		err := a.unpack.close()
		a.mu.Lock()
		if a.err == nil {
			a.err = err
		}
		a.mu.Unlock()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.timer != nil {
		a.timer.Stop()
	}
	if a.status == 0 || a.skip || a.err != nil {
		return
	}
	switch {
	case a.rules.mode == "monitor":
		if a.encoding != "" {
			a.text = unpackAll(a.encoding, a.copied, a.rules.limit)
		}
		_ = a.pass(true)
		return
	case a.holding && aborted:
		a.err = http.ErrAbortHandler // also stops a timer that is just running
		return
	case a.holding:
		if a.err = a.release(true); a.err != nil {
			return
		}
	}
	if !aborted {
		if a.err = a.pass(true); a.err == nil && a.packer != nil {
			a.err = a.packer.Close()
			a.packer.Reset(io.Discard)
			packers.Put(a.packer)
			a.packer = nil
		}
	}
}

// ---- Unpacking ------------------------------------------------------------------------

func newUnpackReader(encoding string, r io.Reader) (io.ReadCloser, error) {
	if encoding == "deflate" {
		return zlib.NewReader(r)
	}
	return gzip.NewReader(r)
}

// unpackAll unpacks as much as is there; a cut-off end is no problem.
func unpackAll(encoding string, packed []byte, most int) []byte {
	z, err := newUnpackReader(encoding, bytes.NewReader(packed))
	if err != nil {
		return nil
	}
	plain, _ := io.ReadAll(io.LimitReader(z, int64(most)))
	return plain
}

// unpacker unpacks while the answer arrives.
type unpacker struct {
	in   *io.PipeWriter
	done chan error
}

func newUnpacker(encoding string, take func([]byte) error) *unpacker {
	r, w := io.Pipe()
	u := &unpacker{in: w, done: make(chan error, 1)}
	go func() {
		err := func() error {
			z, err := newUnpackReader(encoding, r)
			if err == io.EOF {
				return nil // no body at all
			}
			if err != nil {
				return err
			}
			buf := make([]byte, 32<<10)
			for {
				n, err := z.Read(buf)
				if n > 0 {
					if err := take(buf[:n]); err != nil {
						return err
					}
				}
				if err == io.EOF {
					return nil
				}
				if err != nil {
					return err
				}
			}
		}()
		if err != nil {
			_ = r.CloseWithError(err)
		} else {
			_, _ = io.Copy(io.Discard, r)
		}
		u.done <- err
	}()
	return u
}

func (u *unpacker) Write(p []byte) (int, error) { return u.in.Write(p) }

func (u *unpacker) close() error {
	_ = u.in.Close()
	return <-u.done
}

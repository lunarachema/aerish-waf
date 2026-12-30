package main

// The attack inspection of WebSocket connections: what the visitor sends to the application
// (websocket of a site, off unless set).
//
// The request that opens a connection is inspected like every other. Behind the answer 101
// the proxy copies bytes, and so it stays for everything the application sends. What the
// visitor sends is read frame by frame (websocket_frames.go), joined to messages and held
// back until the rules have seen the whole message (websocket_message.go). Then it goes on in
// one frame, or in pieces no larger than those that it came in. So the application reads
// exactly what was checked, whatever tricks the frames had.
//
//   - Ping and pong go on at once, also while a message is being judged. They have at most 125
//     bytes and no application gets to see them, so nobody reads them.
//   - Compression (permessage-deflate) is taken out of the request, because compressed
//     messages cannot be read. No other extension passes either: each may change the frames.
//   - A message may have max_message_kb. Binary messages that are no text pass in any size.
//   - Only a message that is being judged takes a turn (overload.go), and only one that is
//     larger than smallMessage counts in BODY_MEMORY_MB. A quiet connection keeps a few
//     kilobytes more than without the inspection and has no goroutine more.
//
// block ends the connection: the visitor gets a close frame that says why, the application an
// ordinary one. monitor lets everything through, also what cannot be read. It records up to
// socketEvents for each connection and minute and counts the rest.
//
// WebSockets over HTTP/2 (RFC 8441) do not exist here: net/http does not offer them, so
// browsers open a connection with HTTP/1.1 for each WebSocket.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3"
)

// websocketCfg is a site's websocket.
type websocketCfg struct {
	Mode         string `json:"mode"`           // off | monitor | block; missing = off
	MaxMessageKB int    `json:"max_message_kb"` // the largest text message; missing = 64
}

const (
	socketDefaultKB = 64
	socketMostKB    = mostHeld >> 10

	// socketThreat names what is refused because of its form. An attack has the name of its rule.
	socketThreat = "websocket"
	// socketDetail tells these events from those about the request that opened the connection.
	socketDetail = "in a WebSocket message"

	socketEvents     = 3               // recorded for each connection and minute
	socketRemembered = 256             // values that need no second look
	socketWaiting    = 16              // messages that wait for the one before them
	smallMessage     = memoryStep / 2  // smaller ones are not counted in BODY_MEMORY_MB
	socketGoodbye    = 2 * time.Second // for both sides to take the close frame
	smallestPiece    = 4 << 10         // of a message that came in pieces
)

// socketRules are the compiled settings.
type socketRules struct {
	block bool
	most  int // bytes of a message
}

func compileWebSocket(cfg websocketCfg, engine string, report reportFunc) *socketRules {
	s := &socketRules{most: socketDefaultKB << 10}
	switch strings.ToLower(strings.TrimSpace(cfg.Mode)) {
	case "", "off":
		return nil
	case "block":
		s.block = !strings.EqualFold(engine, "DetectionOnly")
	case "monitor":
	default:
		report("websocket.mode", "Unknown mode: "+cfg.Mode+". WebSocket messages are not checked.")
		return nil
	}
	switch kb := cfg.MaxMessageKB; {
	case kb < 0 || kb > socketMostKB:
		report("websocket.max_message_kb", "Not a size from 1 to "+strconv.Itoa(socketMostKB)+" KB: "+strconv.Itoa(kb)+". "+strconv.Itoa(socketDefaultKB)+" is used.")
	case kb > 0:
		s.most = kb << 10
	}
	if strings.EqualFold(engine, "Off") {
		report("websocket.mode", "The protection of this site is off, so WebSocket messages are not checked.")
		return nil
	}
	return s
}

// ---- Counting ----------------------------------------------------------------------------

type socketResult int

const (
	socketPassed socketResult = iota
	socketObserved
	socketRefused
	socketBinary
	socketTooLarge
	socketUnchecked
	socketResults
)

var socketResultNames = [socketResults]string{"passed", "observed", "refused", "binary", "too_large", "unchecked"}

// socketCounts are the messages of all connections since the start.
type socketCounts [socketResults]atomic.Int64

func (c *socketCounts) writeMetrics(m *metricWriter) {
	m.metric("websocket_messages_total", "counter", "Messages of visitors in WebSockets of sites that inspect them: passed, observed (a rule matched, passed on), refused, binary (no text, passed on), too_large (refused, or passed on while only watching), unchecked (passed on unread while only watching).")
	for i := range c {
		m.add(float64(c[i].Load()), "result", socketResultNames[i])
	}
}

// ---- One connection ----------------------------------------------------------------------

// closing is why a connection ends, for the visitor.
type closing struct {
	code   uint16 // RFC 6455, 7.4.1
	reason string // in both languages; with the reference it must stay below 124 bytes
}

var (
	closeAttack   = closing{1008, "Ditolak sistem keamanan situs ini / Refused by the security of this site"}
	closeTooLarge = closing{1009, "Pesan terlalu besar / Message too large"}
	closeBroken   = closing{1002, "Pesan tidak terbaca / Message not readable"}
	closeNoText   = closing{1007, "Pesan bukan teks UTF-8 / Message is not UTF-8"}
	closeBusy     = closing{1013, "Server sedang sibuk, coba lagi / Server is busy, try again"}
)

const closeNormal = 1000 // for the application, as when the visitor just leaves

var errSocketOver = errors.New("the WAF ended the WebSocket")

// socketRefusal ends the connection.
type socketRefusal struct {
	closing
	found *detectResult // for the event; nil = the engine had too much to do
}

// socketMessage is a message that the visitor sent, or the end of what he sends.
type socketMessage struct {
	op      byte // frameText, frameBinary or frameClose
	data    []byte
	largest int // piece in which it came
	pieces  bool
	room    memoryCharge
	no      *socketRefusal // refused already
}

func (m *socketMessage) forget() {
	m.room.lease.close()
	m.data = nil
}

// socketGuard stands between a visitor and the application. Three goroutines meet here: one
// copies from the visitor (fromVisitor), one to him (toVisitor), and while messages wait for
// their judgement there is one that judges them. The first two are those of the proxy.
type socketGuard struct {
	e     *engine
	q     *reqInfo
	rules *socketRules
	in    *inspection // of the request that opened the connection; keeps what was refused
	r     *http.Request
	end   context.CancelCauseFunc
	small *http.Request // what the rules see of the request in each message

	visitor net.Conn // nil = it never came to that
	app     io.ReadWriteCloser
	sender  *deadlineBody // the time limit inside of a message

	// Only for fromVisitor:
	head   [longestHead]byte
	have   int
	frame  frameHead
	left   uint64         // of the content of frame
	short  []byte         // content of a control frame, as it came
	msg    *socketMessage // that is being received; nil = none
	stream bool           // the rest of the message passes unread
	unread bool           // so does everything that follows
	done   bool           // a refusal is on its way: only the visitor's close frame still matters
	deaf   bool           // not even that

	over  atomic.Bool // refused: the application gets nothing more
	appMu sync.Mutex  // for writing to it

	mu       sync.Mutex
	changed  *sync.Cond // judging and queue
	judging  bool       // somebody does; known belongs to him
	queue    []*socketMessage
	waiting  int  // bytes in queue
	gone     bool // the connection has ended
	seen     int  // events, with those that were not recorded
	recorded int  // since minute
	minute   time.Time
	last     *time.Timer

	waf   coraza.WAF   // the rules that the last message was judged by
	known *knownFields // values that need no second look

	bye    atomic.Pointer[[]byte] // close frame that waits for the end of a frame of the application
	backMu sync.Mutex             // for writing to the visitor
	back   frameFollower
	quiet  bool // the visitor got it
}

// watchSocket returns the guard of a request that opens a WebSocket on a site that inspects
// messages; nil for all others.
func (e *engine) watchSocket(r *http.Request, q *reqInfo) *socketGuard {
	rules := q.site.sockets
	// The proxy lets the application answer with the same words only, so they need not be
	// exactly those of RFC 6455.
	if rules == nil || q.site.waf() == nil || !strings.Contains(strings.ToLower(r.Header.Get("Upgrade")), "websocket") {
		return nil
	}
	g := &socketGuard{e: e, q: q, rules: rules}
	g.changed = sync.NewCond(&g.mu)
	return g
}

// begin is called when the request may go to the application.
func (g *socketGuard) begin(in *inspection) {
	if g == nil {
		return
	}
	in.r.Header.Del("Sec-Websocket-Extensions")
	ctx, end := context.WithCancelCause(in.r.Context())
	g.in, g.r, g.end = in, in.r.WithContext(ctx), end
	// The headers were judged already. With them each message would cost more, and what a
	// harmless one says would be added to what they said.
	g.small = &http.Request{Method: in.r.Method, URL: &url.URL{Path: in.r.URL.Path, RawPath: in.r.URL.RawPath}, Proto: in.r.Proto, Host: messageText,
		RemoteAddr: in.r.RemoteAddr, Header: http.Header{"User-Agent": {"Mozilla/5.0"}, "Accept": {"*/*"}}}
}

// opened is called with the answer 101. The application must not use an extension that
// nobody asked for: then its messages could not be read.
func (g *socketGuard) opened(res *http.Response) error {
	if g == nil || res.StatusCode != http.StatusSwitchingProtocols {
		return nil
	}
	body, ok := res.Body.(io.ReadWriteCloser)
	if !ok {
		return nil // the proxy refuses that
	}
	if ext := strings.Join(res.Header["Sec-Websocket-Extensions"], ""); strings.TrimSpace(ext) != "" {
		found := socketProblem("the application uses a WebSocket extension that was not asked for")
		if g.rules.block {
			found.Status = http.StatusBadGateway
			g.in.keep(found)
			return errSocketOver
		}
		g.e.sockets[socketUnchecked].Add(1)
		g.observe(found)
		g.unread = true
	}
	g.app = body
	res.Body = &socketApplication{ReadWriteCloser: body, g: g}
	return nil
}

// guard takes the connection to the visitor.
func (g *socketGuard) guard(conn net.Conn) net.Conn {
	if g == nil {
		return conn
	}
	g.visitor = conn
	g.sender = g.newSender()
	return &socketVisitor{Conn: conn, g: g}
}

func (g *socketGuard) newSender() *deadlineBody {
	limits := g.e.timeouts
	limits.minRate = 0 // it counts the bytes of many small messages, some of which come in two parts
	b := &deadlineBody{ReadCloser: g.visitor, limits: limits, size: -1, cancel: g.end, mayWait: g.nothingHeld}
	if !g.rules.block {
		b.cancel = func(error) {} // see passHeld
	}
	b.watch.expire = func() { _ = g.visitor.SetReadDeadline(time.Unix(1, 0)) }
	return b
}

// nothingHeld: the visitor may be silent for as long as he likes, but not inside of a message
// that waits for its rest.
func (g *socketGuard) nothingHeld() bool {
	return g.unread || g.stream || g.msg == nil && (!g.rules.block || g.have == 0 && g.left == 0)
}

// passHeld is for a site that only watches: when the rest of a message does not come in time,
// or its memory is needed, it goes on without a look, and the connection stays. The time limit
// begins anew.
func (g *socketGuard) passHeld() error {
	g.settle()
	g.mu.Lock()
	if g.gone {
		g.mu.Unlock()
		return errSocketOver
	}
	g.sender.watch.stop()
	g.sender = g.newSender()
	_ = g.visitor.SetReadDeadline(time.Time{})
	g.mu.Unlock()
	if g.msg == nil {
		return nil
	}
	g.e.sockets[socketUnchecked].Add(1)
	if g.left > 0 && !g.frame.control() {
		return g.passOn(nil)
	}
	g.stream = true
	return g.sendHeld()
}

// close waits until nobody works for the connection any more.
func (g *socketGuard) close() {
	if g == nil || g.end == nil {
		return
	}
	g.end(nil)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.gone = true
	g.changed.Broadcast()
	for g.judging {
		g.changed.Wait()
	}
	g.forgetQueue()
	if g.last != nil {
		g.last.Stop()
	}
	if g.sender != nil {
		g.sender.watch.stop()
	}
}

func (g *socketGuard) forgetQueue() {
	for _, m := range g.queue {
		m.forget()
	}
	g.queue, g.waiting = nil, 0
}

// socketVisitor is the connection to the visitor as the proxy gets it.
type socketVisitor struct {
	net.Conn
	g   *socketGuard
	end error // came with the last bytes, as TLS connections do it
}

func (v *socketVisitor) Read(p []byte) (n int, err error) {
	if err = v.end; err == nil {
		n, err = v.g.sender.Read(p)
		if !v.g.rules.block && (errors.Is(err, errClientStalled) || errors.As(err, new(*busyError))) {
			err = v.g.passHeld()
		}
	}
	if err != nil && n > 0 {
		v.end = err
		return n, nil
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return n, err // the one of relay; those of sender have another name
	}
	if err != nil {
		// What came before the end still belongs to the application.
		v.g.settle()
		v.g.leave()
		if errors.As(err, new(*busyError)) {
			v.g.in.breakOff()
		}
	}
	return n, err
}

func (v *socketVisitor) Write(p []byte) (int, error) {
	if !v.g.rules.block {
		return v.Conn.Write(p)
	}
	return v.g.toVisitor(p)
}

// WriteTo: see relay.
func (v *socketVisitor) WriteTo(w io.Writer) (int64, error) {
	var buffers *relayBuffers
	if c, ok := v.Conn.(*upgradedConn); ok {
		c.forgetBuffers()
		buffers = c.owner.buffers
	}
	return relay(w, v, v.Conn.SetReadDeadline, buffers)
}

func (v *socketVisitor) CloseWrite() error { return closeWrite(v.Conn) }

// socketApplication is the connection to the application as the proxy gets it.
type socketApplication struct {
	io.ReadWriteCloser
	g *socketGuard
}

// Write is called in a goroutine of the proxy, out of the reach of catchPanic.
func (a *socketApplication) Write(p []byte) (n int, err error) {
	defer func() {
		if bug := recover(); bug != nil {
			log.Printf("[aerish-coraza] bug while reading a WebSocket: %v\n%s", bug, debug.Stack())
			n, err = 0, errBugInReader
		}
		if err != nil {
			a.g.leave()
		}
	}()
	if err := a.g.fromVisitor(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (a *socketApplication) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, a.ReadWriteCloser) }

func (a *socketApplication) CloseWrite() error { return closeWrite(a.ReadWriteCloser) }

func closeWrite(c any) error {
	if half, ok := c.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.ErrUnsupported
}

// ---- From the visitor --------------------------------------------------------------------

func (g *socketGuard) fromVisitor(p []byte) error {
	for len(p) > 0 {
		switch {
		case g.deaf:
			return nil
		case g.unread:
			return g.write(p)
		case g.left > 0:
			n := int(min(g.left, uint64(len(p))))
			g.left -= uint64(n)
			if err := g.content(p[:n]); err != nil {
				return err
			}
			p = p[n:]
		default:
			n := copy(g.head[g.have:headSize(g.head[:g.have])], p)
			g.have += n
			p = p[n:]
			if g.have < headSize(g.head[:g.have]) {
				continue
			}
			g.frame = readHead(g.head[:g.have])
			g.left = g.frame.size
			err := g.beginFrame()
			g.have = 0
			if err != nil {
				return err
			}
		}
		if g.left == 0 && g.have == 0 && !g.unread && !g.deaf {
			if err := g.endFrame(); err != nil {
				return err
			}
		}
	}
	return nil
}

// leave is called when nothing more comes from the visitor.
func (g *socketGuard) leave() {
	g.drop()
	g.deaf = true
}

// brokenRule says which rule of RFC 6455 the head of a frame breaks.
func (g *socketGuard) brokenRule() string {
	h := &g.frame
	switch {
	case !h.masked:
		return "a WebSocket frame without a mask"
	case h.reserved:
		return "a WebSocket frame of an extension that was not agreed on"
	case h.op > frameBinary && h.op < frameClose || h.op > framePong:
		return "an unknown kind of WebSocket frame"
	case h.control() && (!h.last || h.size > longestControl):
		return "a WebSocket control frame that is too long or in pieces"
	case h.padded || h.size > 1<<63-1:
		return "a WebSocket frame with a wrong length"
	case h.op == frameMore && g.msg == nil && !g.stream:
		return "the middle of a WebSocket message without its beginning"
	case (h.op == frameText || h.op == frameBinary) && (g.msg != nil || g.stream):
		return "a WebSocket message inside of another"
	}
	return ""
}

// refused: nothing of the visitor goes on any more.
func (g *socketGuard) refused() bool { return g.done || g.over.Load() }

func (g *socketGuard) beginFrame() error {
	if g.refused() {
		return nil
	}
	if what := g.brokenRule(); what != "" {
		return g.unreadable(closeBroken, socketProblem(what))
	}
	h := &g.frame
	switch {
	case h.control():
		g.short = g.short[:0]
		return nil
	case g.stream:
		return g.write(g.head[:g.have])
	case g.msg == nil:
		g.msg = &socketMessage{op: h.op, pieces: !h.last}
	}
	g.msg.largest = int(max(uint64(g.msg.largest), min(h.size, mostHeld)))
	if g.msg.op == frameText && uint64(len(g.msg.data))+h.size > uint64(g.rules.most) {
		return g.tooLarge(nil)
	}
	return nil
}

// content takes the next piece of the content of a frame. left is already without it.
func (g *socketGuard) content(piece []byte) error {
	h, m := &g.frame, g.msg
	switch {
	case g.refused():
		return nil
	case h.control():
		g.short = append(g.short, piece...)
		return nil
	case g.stream:
		return g.write(piece)
	}
	take := piece[:min(len(piece), g.rules.most-len(m.data))]
	if err := g.hold(m, len(m.data)+len(take)); err != nil {
		return g.tooBusy(err, piece)
	}
	from := len(m.data)
	m.data = append(m.data, take...)
	mask(m.data[from:], shifted(h.key, h.size-g.left-uint64(len(piece))))
	switch rest := piece[len(take):]; {
	case len(rest) == 0:
		return nil
	case couldBeText(m.data): // only a binary message gets here
		return g.tooLarge(rest)
	default:
		return g.longBinary(rest)
	}
}

// longBinary: a binary message that is larger than the rules may see. Its rest passes, but a
// document at its beginning is judged first: that is how files come with a description.
func (g *socketGuard) longBinary(rest []byte) error {
	if !g.takeTurn() {
		return nil
	}
	if passes, err := g.judgeStart(); !passes {
		g.drop()
		return err
	}
	return g.passOn(rest)
}

func (g *socketGuard) judgeStart() (passes bool, err error) {
	defer g.next(false)
	look := g.read(g.msg)
	look.result = socketBinary // most of it
	return g.verdict(g.msg, look)
}

// hold counts what is kept of a message. A small one costs less than the connection does.
func (g *socketGuard) hold(m *socketMessage, n int) error {
	if n < smallMessage {
		return nil
	}
	if m.room.lease == nil {
		m.room.lease = g.q.capacity.bodies.leaseFor(g.r.Context(), g.e.trusted.shareOf(g.q.ip), g.sender)
	}
	// It is taken apart for the rules, which needs about as much again.
	return m.room.set(2 * max(n, cap(m.data)))
}

func (g *socketGuard) endFrame() error {
	h := &g.frame
	switch {
	case g.refused():
		if h.op != frameClose {
			return nil
		}
		g.settle()
		return errSocketOver // both have said goodbye
	case h.op == frameClose:
		mask(g.short, h.key)
		return g.goodbye()
	case h.control():
		return g.write(appendHead(nil, true, h.op, h.size, &h.key), g.short)
	case !h.last:
		return nil
	case g.stream:
		g.stream = false
		return nil
	}
	m := g.msg
	g.msg = nil
	return g.submit(m)
}

// goodbye: the visitor closes. That waits for its turn behind his messages, and what he sends
// after it nobody has to read. The reason can be a text of his own, so it is judged as well.
func (g *socketGuard) goodbye() error {
	data := bytes.Clone(g.short)
	if n := len(data); n == 1 || n > 1 && (!validCloseCode(binary.BigEndian.Uint16(data)) || !utf8.Valid(data[2:])) {
		found := socketProblem("a WebSocket close frame that cannot be read")
		if g.rules.block {
			g.e.sockets[socketRefused].Add(1)
			return g.refuseLater(closeBroken, found)
		}
		g.observe(found)
	}
	g.deaf = true
	return g.submit(&socketMessage{op: frameClose, data: data})
}

func validCloseCode(code uint16) bool {
	return code >= 1000 && code <= 1014 && code != 1004 && code != 1005 && code != 1006 || code >= 3000 && code <= 4999
}

// tooLarge is called when the rest of the message is still to come. piece as in passOn.
func (g *socketGuard) tooLarge(piece []byte) error {
	g.e.sockets[socketTooLarge].Add(1)
	found := socketProblem("a WebSocket message of more than " + strconv.Itoa(g.rules.most>>10) + " KB")
	if g.rules.block {
		return g.refuseLater(closeTooLarge, found)
	}
	g.observe(found)
	return g.passOn(piece)
}

// tooBusy: there is no memory for the message, or the connection has ended.
func (g *socketGuard) tooBusy(err error, piece []byte) error {
	if !errors.As(err, new(*busyError)) {
		return err
	}
	if g.rules.block {
		return g.refuseLater(closeBusy, nil)
	}
	g.e.sockets[socketUnchecked].Add(1)
	return g.passOn(piece)
}

// unreadable: nobody can say where the next frame begins.
func (g *socketGuard) unreadable(why closing, found *detectResult) error {
	if g.rules.block {
		g.e.sockets[socketRefused].Add(1)
		g.deaf = true
		return g.refuseLater(why, found)
	}
	g.e.sockets[socketUnchecked].Add(1)
	g.observe(found)
	g.settle()
	if err := g.sendHeld(); err != nil {
		return err
	}
	g.unread = true
	return g.write(g.head[:g.have])
}

// passOn sends what is held of the message and lets the rest of it pass. piece is content of
// the frame that was taken from the visitor and is in neither.
func (g *socketGuard) passOn(piece []byte) error {
	g.settle()
	op := g.msg.op
	if len(g.msg.data) > 0 || g.frame.op == frameMore {
		op = frameMore
		if err := g.sendHeld(); err != nil {
			return err
		}
	}
	g.drop()
	g.stream = true
	rest := g.left + uint64(len(piece))
	key := shifted(g.frame.key, g.frame.size-rest)
	return g.write(appendHead(nil, g.frame.last, op, rest, &key), piece)
}

// sendHeld sends the beginning of a message whose rest passes unread.
func (g *socketGuard) sendHeld() error {
	defer g.drop()
	if g.msg == nil {
		return nil
	}
	return g.send(false, g.msg.op, g.msg.data)
}

// drop forgets the message that is being received.
func (g *socketGuard) drop() {
	if g.msg != nil {
		g.msg.forget()
		g.msg = nil
	}
}

// refuseLater ends the connection after the messages before this one.
func (g *socketGuard) refuseLater(why closing, found *detectResult) error {
	g.drop()
	g.done = true
	return g.submit(&socketMessage{no: &socketRefusal{why, found}})
}

// ---- To the application ------------------------------------------------------------------

func (g *socketGuard) write(parts ...[]byte) error {
	g.appMu.Lock()
	defer g.appMu.Unlock()
	if g.over.Load() {
		return nil
	}
	return writeParts(g.app, parts)
}

func writeParts(w io.Writer, parts [][]byte) error {
	all := parts[0]
	if len(parts) > 1 && len(parts[1]) > 0 {
		all = append(all[:len(all):len(all)], parts[1]...) // one write is one packet
	}
	_, err := w.Write(all)
	return err
}

// send writes one frame. In between nobody else may write.
func (g *socketGuard) send(last bool, op byte, data []byte) error {
	g.appMu.Lock()
	defer g.appMu.Unlock()
	if g.over.Load() {
		return nil
	}
	return g.frameOut(last, op, data)
}

// frameOut needs appMu.
func (g *socketGuard) frameOut(last bool, op byte, data []byte) error {
	key := newKey()
	buf := copyBuffers.Get()
	defer copyBuffers.Put(buf)
	out := appendHead(buf[:0], last, op, uint64(len(data)), &key)
	for at := 0; ; {
		n := copy(buf[len(out):], data[at:])
		mask(buf[len(out):len(out)+n], shifted(key, uint64(at)))
		if _, err := g.app.Write(buf[:len(out)+n]); err != nil {
			return err
		}
		if at += n; at == len(data) {
			return nil
		}
		out = buf[:0]
	}
}

// deliver sends a message that was judged.
func (g *socketGuard) deliver(m *socketMessage) error {
	if m.op == frameClose || !m.pieces {
		return g.send(true, m.op, m.data)
	}
	// Some servers accept only small frames, so none is larger than the visitor made them.
	most := max(m.largest, smallestPiece)
	for op, at := m.op, 0; ; op = frameMore {
		n := min(most, len(m.data)-at)
		last := at+n == len(m.data)
		if err := g.send(last, op, m.data[at:at+n]); err != nil || last {
			return err
		}
		at += n
	}
}

// ---- To the visitor ----------------------------------------------------------------------

// toVisitor passes on what the application sends. It only follows where the frames end,
// because a close frame of ours may stand nowhere else.
func (g *socketGuard) toVisitor(p []byte) (int, error) {
	g.backMu.Lock()
	defer g.backMu.Unlock()
	if g.quiet {
		return len(p), nil
	}
	n := 0
	for n < len(p) && !(g.bye.Load() != nil && g.back.between()) {
		n += g.back.next(p[n:])
	}
	if n > 0 {
		if done, err := g.visitor.Write(p[:n]); err != nil {
			return done, err
		}
	}
	return len(p), g.sayBye()
}

// sayBye needs backMu.
func (g *socketGuard) sayBye() error {
	bye := g.bye.Load()
	if bye == nil || g.quiet || !g.back.between() {
		return nil
	}
	g.quiet = true
	if g.back.closed {
		return nil
	}
	_, err := g.visitor.Write(*bye)
	return err
}

// refuse ends the connection. Both sides get a close frame and a moment to take it.
func (g *socketGuard) refuse(no *socketRefusal) {
	if g.over.Swap(true) {
		return
	}
	if no.found != nil {
		g.in.keep(no.found)
	} else {
		g.in.breakOff()
	}
	soon := time.Now().Add(socketGoodbye)
	_ = g.visitor.SetReadDeadline(soon)
	_ = g.visitor.SetWriteDeadline(soon)
	g.mu.Lock()
	g.last = time.AfterFunc(socketGoodbye, func() { _, _ = g.app.Close(), g.visitor.Close() })
	g.mu.Unlock()
	text := no.reason + ". Ref: " + g.q.id
	bye := binary.BigEndian.AppendUint16(appendHead(nil, true, frameClose, uint64(2+len(text)), nil), no.code)
	bye = append(bye, text...)
	g.bye.Store(&bye) // before the application can answer with a close frame of its own
	g.appMu.Lock()
	_ = g.frameOut(true, frameClose, binary.BigEndian.AppendUint16(nil, closeNormal))
	g.appMu.Unlock()
	g.backMu.Lock()
	defer g.backMu.Unlock()
	_ = g.sayBye()
}

// ---- The judgement -----------------------------------------------------------------------

func socketProblem(detail string) *detectResult {
	return &detectResult{Action: "detected", Detected: true, Threat: socketThreat, Severity: "warning", Detail: detail}
}

// keep remembers what was refused, for the event of the connection.
func (in *inspection) keep(found *detectResult) {
	res := *found
	res.Action, res.Detected, res.Blocked = "blocked", false, true
	if res.Status == 0 {
		res.Status = http.StatusForbidden
	}
	in.mu.Lock()
	defer in.mu.Unlock()
	in.found = &res
}

// breakOff notes that the engine had too much to do.
func (in *inspection) breakOff() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.busy = true
}

// submit takes a complete message. A harmless one goes on at once, for the others there is
// a goroutine as long as some wait: the visitor must be heard meanwhile.
func (g *socketGuard) submit(m *socketMessage) error {
	g.mu.Lock()
	for len(g.queue) > 0 && (len(g.queue) >= socketWaiting || g.waiting+len(m.data) > smallMessage) && !g.gone && !g.over.Load() {
		g.changed.Wait()
	}
	if g.gone || g.over.Load() {
		g.mu.Unlock()
		m.forget()
		return nil
	}
	if g.judging {
		g.queue = append(g.queue, m)
		g.waiting += len(m.data)
		g.mu.Unlock()
		return nil
	}
	g.judging = true
	g.mu.Unlock()
	handed := false
	defer func() {
		if !handed { // also after a panic: close waits for it
			g.next(true)
		}
	}()
	look := g.read(m)
	if len(look.parts) == 0 && look.problem == nil && m.no == nil {
		return g.finish(m, look)
	}
	handed = true
	go g.judge(m, look)
	return nil
}

// settle waits until nothing is left that was not judged and sent.
func (g *socketGuard) settle() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.waitSettled()
}

// waitSettled needs mu.
func (g *socketGuard) waitSettled() {
	for (g.judging || len(g.queue) > 0) && !g.gone {
		g.changed.Wait()
	}
}

// takeTurn is settle for somebody who wants to judge himself, until he calls next. false = the
// connection is over.
func (g *socketGuard) takeTurn() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.waitSettled()
	if g.gone || g.over.Load() {
		return false
	}
	g.judging = true
	return true
}

func (g *socketGuard) judge(m *socketMessage, look socketLook) {
	defer func() {
		if bug := recover(); bug != nil {
			log.Printf("[aerish-coraza] bug while checking a WebSocket message: %v\n%s", bug, debug.Stack())
			g.over.Store(true)
			_, _ = g.app.Close(), g.visitor.Close()
			g.next(true)
		}
	}()
	for m != nil {
		err := g.finish(m, look)
		if err != nil {
			_ = g.app.Close() // the copying from there ends, and with it everything
		}
		if m = g.next(err != nil || g.over.Load()); m != nil {
			look = g.read(m)
		}
	}
}

// next returns the message that is to be judged now. nil = none, or it is over: then others
// may judge.
func (g *socketGuard) next(over bool) *socketMessage {
	g.mu.Lock()
	defer g.mu.Unlock()
	defer g.changed.Broadcast()
	if over || g.gone {
		g.forgetQueue()
	}
	if len(g.queue) == 0 {
		g.judging = false
		return nil
	}
	m := g.queue[0]
	g.queue[0], g.queue = nil, g.queue[1:]
	g.waiting -= len(m.data)
	return m
}

// socketLook is what the rules still have to look at in a message.
type socketLook struct {
	waf     coraza.WAF
	parts   []*fieldBatch
	result  socketResult
	problem *detectResult
	why     closing
}

func (g *socketGuard) read(m *socketMessage) (look socketLook) {
	data := m.data
	switch {
	case m.no != nil:
		return look
	case m.op == frameClose:
		if len(data) < 3 {
			return look
		}
		data = data[2:]
	case m.op == frameText && !utf8.Valid(data):
		look.problem, look.why = socketProblem("a WebSocket text message that is not UTF-8"), closeNoText
	}
	// Virtual patches that came meanwhile count from the next message on (vpatch.go).
	look.waf = g.q.site.waf()
	if g.known == nil || len(g.known.seen) > socketRemembered || look.waf != g.waf {
		g.known, g.waf = fieldBatchFor(look.waf).known, look.waf
	}
	parts, unread := readMessage(g.known, data, m.op == frameBinary)
	if unread {
		look.result = socketBinary
	}
	w, _ := look.waf.(*siteWAF)
	for _, b := range parts {
		if w == nil || !w.saysNothing(b) {
			look.parts = append(look.parts, b)
		}
	}
	return look
}

// finish has a message judged and sends it on, or ends the connection.
func (g *socketGuard) finish(m *socketMessage, look socketLook) error {
	defer m.forget()
	if m.no != nil {
		g.refuse(m.no)
		return nil
	}
	if passes, err := g.verdict(m, look); !passes {
		return err
	}
	return g.deliver(m)
}

// verdict has a message judged. When it does not pass, the connection ends.
func (g *socketGuard) verdict(m *socketMessage, look socketLook) (passes bool, err error) {
	if look.problem != nil && g.rules.block {
		g.e.sockets[socketRefused].Add(1)
		g.refuse(&socketRefusal{look.why, look.problem})
		return false, nil
	}
	found := look.problem
	for _, b := range look.parts {
		res, err := g.inspect(look.waf, b)
		switch {
		case errors.As(err, new(*busyError)) && g.rules.block:
			g.refuse(&socketRefusal{closing: closeBusy})
			return false, nil
		case errors.As(err, new(*busyError)):
			look.result, g.known = socketUnchecked, nil
			continue
		case err != nil:
			return false, err
		case !res.Blocked && !res.Detected:
			continue
		}
		g.known = nil // so what is remembered never was in a message with a match
		res.Detail = socketDetail
		if res.Blocked && g.rules.block {
			g.e.sockets[socketRefused].Add(1)
			g.refuse(&socketRefusal{closeAttack, &res})
			return false, nil
		}
		if found == nil {
			found = &res
		}
	}
	if found != nil {
		look.result = socketObserved
		g.observe(found)
	}
	if m.op != frameClose || look.result != socketPassed {
		g.e.sockets[look.result].Add(1)
	}
	return true, nil
}

// inspect runs the rules over a part of a message, when it is its turn.
func (g *socketGuard) inspect(waf coraza.WAF, b *fieldBatch) (res detectResult, err error) {
	in := &inspection{waf: waf, r: g.small, exceptions: g.q.site.exceptions.forRequest(g.r)}
	err = inTurn(g.r, turn{heavy: heavy(b.size, b.values()), begun: true}, func() {
		tx := in.newTransaction()
		defer endTransaction(tx)
		if in.readHeaders(tx) == nil {
			in.checkFields(tx, b)
		}
		if stop := tx.Interruption(); stop != nil {
			res = blockedResult(tx, stop)
		} else {
			res = detectedResult(tx)
		}
	})
	return res, err
}

// observe records something that passes all the same.
func (g *socketGuard) observe(found *detectResult) {
	now := time.Now()
	g.mu.Lock()
	if now.Sub(g.minute) >= time.Minute {
		g.minute, g.recorded = now, 0
	}
	g.seen++
	g.recorded++
	n, silent := g.seen, g.recorded > socketEvents
	g.mu.Unlock()
	if silent {
		return
	}
	ev := g.q.event(g.r, "detected", found.Threat, found.Severity, http.StatusSwitchingProtocols, found.Detail)
	ev.RequestID += "-" + strconv.Itoa(n) // the event of the connection has the number without this
	ev.RuleID, ev.MatchedVars = found.RuleID, found.MatchedVars
	ev.EventTime = now.UTC().Format(chTimeLayout)
	ev.Country = g.e.lists.countries.country(g.q.ip)
	g.e.events.stats.message(found.Threat)
	g.e.events.emit(ev)
}

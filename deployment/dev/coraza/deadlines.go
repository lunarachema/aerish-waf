package main

// Time limits while a request body or an answer is moving.
//
// net/http's own ReadTimeout and WriteTimeout count from the start of the request, so
// they cut every long upload, download and event stream. Here the clock runs only while
// a read or a write is waiting for the visitor, and starts again with every one. A
// transfer that moves may last for hours; a visitor who stops is disconnected. A gRPC call
// may be silent between two messages (grpc.go); over HTTP/2 a ping finds out whether the
// visitor is still there (server.go).

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type timeouts struct {
	header time.Duration // to receive the request line and headers
	idle   time.Duration // longest silence of the visitor inside a body or an answer
	// minRate is the slowest accepted upload in bytes per second, averaged from idle
	// after the start. Without it one byte per minute would hold a connection for ever.
	minRate  int64
	keep     time.Duration // open connection without a request
	drain    time.Duration // from "stop" until no new connections are accepted
	shutdown time.Duration // after that, for open requests and WebSockets
}

func timeoutsFromEnv() timeouts {
	return timeouts{
		header:   10 * time.Second,
		idle:     time.Duration(envAtLeastOne("CLIENT_IDLE_SECONDS", 60)) * time.Second,
		minRate:  int64(envLimit("CLIENT_MIN_BODY_RATE", 500)),
		keep:     120 * time.Second,
		drain:    time.Duration(envLimit("DRAIN_SECONDS", 5)) * time.Second,
		shutdown: time.Duration(envLimit("SHUTDOWN_TIMEOUT_SECONDS", 20)) * time.Second,
	}
}

// errClientStalled ends a request whose sender stopped or was far too slow. It is also
// the cause of the request's context, so no one blames the origin for it.
var errClientStalled = errors.New("the visitor stopped sending")

// writeChunk is the most that has to reach the visitor within one idle period.
const writeChunk = 16 << 10

func (e *engine) withDeadlines(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor >= 2 && r.ContentLength == 0 {
			// Over HTTP/2 every request has a body for net/http, also a page that is only asked for.
			// Its inspection then waited for two turns, and kept 80 KB until the second one came.
			// Data without an announcement would be -1, and more than was announced is an error.
			r.Body = http.NoBody
		}
		ctx, cancel := context.WithCancelCause(r.Context())
		defer cancel(nil)
		rc := http.NewResponseController(w)
		if r.ProtoMajor == 1 {
			_ = rc.SetWriteDeadline(time.Time{}) // the one left behind by the request before, see finish
		}
		dw := &deadlineWriter{ResponseWriter: w, rc: rc, idle: e.timeouts.idle, upgrades: e.upgrades, http1: r.ProtoMajor == 1}
		// A deadline in the past makes the waiting write fail at once.
		dw.watch.expire = func() { _ = rc.SetWriteDeadline(time.Unix(1, 0)) }

		r = r.WithContext(ctx)
		if r.Body != nil && r.Body != http.NoBody {
			body := &deadlineBody{ReadCloser: r.Body, limits: e.timeouts, size: r.ContentLength, cancel: cancel, answer: dw}
			body.watch.expire = func() { _ = rc.SetReadDeadline(time.Unix(1, 0)) }
			r.Body, dw.body = body, body
			r = r.WithContext(context.WithValue(ctx, deadlineKey{}, body))
		}
		defer dw.finish()
		next.ServeHTTP(dw, r)
	})
}

type deadlineWriter struct {
	http.ResponseWriter
	rc       *http.ResponseController
	idle     time.Duration
	watch    stallTimer
	pace     pace          // how fast the visitor takes the answer
	body     *deadlineBody // nil = the request has none
	upgrades *upgradedConns
	http1    bool
	started  bool
	hijacked bool
}

// begin runs before the headers go out. When the visitor is still sending (we refuse an
// upload, or the origin answered early), net/http would read up to 256 KB more before it
// writes the answer, without any time limit. "Connection: close" prevents that; what is
// left of the upload is read in finish.
func (d *deadlineWriter) begin() {
	if d.started {
		return
	}
	d.started = true
	if d.http1 && d.body != nil && !d.body.ended.Load() {
		d.Header().Set("Connection", "close")
	}
}

func (d *deadlineWriter) WriteHeader(code int) {
	if code >= 200 || code == http.StatusSwitchingProtocols {
		d.begin()
	}
	d.ResponseWriter.WriteHeader(code)
}

func (d *deadlineWriter) Write(p []byte) (int, error) {
	d.begin()
	written := 0
	for {
		chunk := p[written:min(len(p), written+writeChunk)]
		d.pace.begin()
		d.watch.begin(d.idle)
		n, err := d.ResponseWriter.Write(chunk)
		d.watch.end()
		d.pace.end(n)
		written += n
		if err != nil || written == len(p) {
			return written, err
		}
	}
}

func (d *deadlineWriter) Flush() { _ = d.FlushError() }

func (d *deadlineWriter) FlushError() error {
	d.begin()
	d.pace.begin()
	defer d.pace.end(0)
	d.watch.begin(d.idle)
	defer d.watch.end()
	return d.rc.Flush()
}

func (d *deadlineWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := d.rc.Hijack()
	if err != nil {
		return nil, nil, err
	}
	d.started, d.hijacked = true, true
	return d.upgrades.add(conn, rw), rw, nil
}

func (d *deadlineWriter) Unwrap() http.ResponseWriter { return d.ResponseWriter }

// finish runs when the handler is done. What is still buffered is written by net/http
// afterwards, so a last deadline covers that.
func (d *deadlineWriter) finish() {
	if d.hijacked {
		return
	}
	if d.http1 && d.started && d.body != nil && !d.body.ended.Load() {
		d.linger()
	}
	d.watch.stop()
	if d.body != nil {
		d.body.watch.stop()
	}
	_ = d.rc.SetWriteDeadline(time.Now().Add(d.idle))
}

// linger reads the rest of an upload that nobody wants, for a short time. Closing the
// connection while the visitor is sending would throw away the answer before a browser
// shows it.
func (d *deadlineWriter) linger() {
	const most, longest = 8 << 20, 5 * time.Second
	if d.FlushError() != nil {
		return
	}
	end := time.AfterFunc(min(longest, d.idle), d.body.watch.expire)
	defer end.Stop()
	_, _ = io.CopyN(io.Discard, d.body.ReadCloser, most)
}

// deadlineKey finds the *deadlineBody of a request in its context.
type deadlineKey struct{}

// deadlineBody is the visitor's upload.
type deadlineBody struct {
	io.ReadCloser
	limits timeouts
	size   int64 // Content-Length; -1 = unknown
	cancel context.CancelCauseFunc
	answer *deadlineWriter // to the same visitor
	watch  stallTimer
	// mayWait reports that the visitor owes nothing at the moment; nil = never.
	mayWait func() bool

	ended atomic.Bool // read to its end, or broken
	pace  pace
}

func (b *deadlineBody) Read(p []byte) (int, error) {
	if b.mayWait == nil || !b.mayWait() {
		b.pace.begin()
		b.watch.begin(b.limits.idle)
	}
	n, err := b.ReadCloser.Read(p)
	stalled := b.watch.end()
	total, waited, toldToGo := b.pace.end(n)
	if err != nil || total == b.size {
		b.ended.Store(true)
	}
	if toldToGo != nil {
		b.ended.Store(true)
		return n, toldToGo
	}
	if err == nil && waited > b.limits.idle && float64(total) < float64(b.limits.minRate)*waited.Seconds() {
		stalled = true
	}
	if stalled {
		b.ended.Store(true)
		b.cancel(errClientStalled)
		return n, errClientStalled
	}
	return n, err
}

// speed returns how many bytes per second the visitor sends, or takes of the answer. known:
// he is being waited for now, and was for at least 10 seconds.
func (b *deadlineBody) speed(now time.Time) (perSecond float64, known bool) {
	if b == nil {
		return 0, false
	}
	if perSecond, known = b.pace.speed(now); known || b.answer == nil {
		return perSecond, known
	}
	return b.answer.pace.speed(now)
}

// breakOff ends the upload, or the answer, if the visitor is being waited for. The caller has
// to call cut, without a lock: the other side of the connection may have to do something.
func (b *deadlineBody) breakOff(why error) (cut func()) {
	switch {
	case b.pace.tellToGo(why):
		return b.watch.expireNow
	case b.answer != nil && b.answer.pace.tellToGo(why):
		return b.answer.watch.expireNow
	}
	return nil
}

// pace is how fast a visitor sends or takes, over the last 10 to 20 seconds in which he was
// waited for: a slow origin is not his fault. The average since the start would allow somebody
// who began fast to be silent for half an hour.
type pace struct {
	mu           sync.Mutex
	since        time.Time // the wait that runs; zero = none
	waited       time.Duration
	total        int64
	older, newer paceMark // at least a window apart
	toldToGo     error
}

type paceMark struct {
	waited time.Duration
	total  int64
}

const paceWindow = 10 * time.Second

func (p *pace) begin() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.since = time.Now()
}

func (p *pace) end(n int) (total int64, waited time.Duration, toldToGo error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.since.IsZero() {
		p.waited += time.Since(p.since)
		p.since = time.Time{}
	}
	p.total += int64(n)
	if p.waited-p.newer.waited >= paceWindow {
		p.older, p.newer = p.newer, paceMark{p.waited, p.total}
	}
	return p.total, p.waited, p.toldToGo
}

func (p *pace) speed(now time.Time) (perSecond float64, known bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.since.IsZero() {
		return 0, false
	}
	if now.Sub(p.since) >= paceWindow {
		return 0, true // silent all the time, however much came before
	}
	waited, from := p.waited+now.Sub(p.since), p.older
	if waited-p.newer.waited >= paceWindow {
		from = p.newer
	}
	window := waited - from.waited
	return float64(p.total-from.total) / window.Seconds(), window >= paceWindow
}

func (p *pace) tellToGo(why error) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.since.IsZero() {
		return false
	}
	p.toldToGo = why
	return true
}

// stallTimer calls expire when a wait takes longer than allowed. After stop it never
// does: the connection may already belong to the next request. The timer underneath is
// left running between waits and looks at due when it fires, so that begin and end cost
// next to nothing for a transfer in thousands of pieces.
type stallTimer struct {
	expire func()

	mu      sync.Mutex
	timer   *time.Timer
	running bool // timer will fire
	waiting bool
	due     time.Time
	fired   bool
	done    bool
}

func (t *stallTimer) begin(limit time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done {
		return
	}
	t.waiting, t.due = true, time.Now().Add(limit)
	if t.running {
		return
	}
	t.running = true
	if t.timer == nil {
		t.timer = time.AfterFunc(limit, t.fire)
	} else {
		t.timer.Reset(limit)
	}
}

func (t *stallTimer) fire() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.running = false
	if t.done || !t.waiting {
		return
	}
	if left := time.Until(t.due); left > 0 {
		t.running = true
		t.timer.Reset(left)
		return
	}
	t.fired = true
	t.expire()
}

func (t *stallTimer) expireNow() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.done {
		t.expire()
	}
}

// end reports whether the wait was cut off.
func (t *stallTimer) end() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.waiting = false
	return t.fired
}

func (t *stallTimer) stop() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.done = true
	if t.timer != nil {
		t.timer.Stop()
	}
}

// ---- WebSockets and gRPC calls ------------------------------------------------------

// upgradedConns are what may stay open without end: the connections net/http no longer
// knows about after an upgrade, and the calls of gRPC.
type upgradedConns struct {
	mu    sync.Mutex
	conns map[io.Closer]time.Time // since when
	empty chan struct{}           // closed when the last one is gone; only while somebody waits
	gone  func(net.Conn)          // hears of the end of an upgraded connection; nil = nobody
	// buffers are for what goes over the connections.
	buffers *relayBuffers
}

type upgradedConn struct {
	net.Conn
	owner  *upgradedConns
	answer *bufio.ReadWriter // through which the answer 101 went; nil = its buffers are free
}

func newUpgradedConns() *upgradedConns {
	return &upgradedConns{conns: map[io.Closer]time.Time{}}
}

func (u *upgradedConns) add(c net.Conn, answer *bufio.ReadWriter) net.Conn {
	uc := &upgradedConn{Conn: c, owner: u, answer: answer}
	u.addCall(uc)
	return uc
}

func (u *upgradedConns) addCall(c io.Closer) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.conns[c] = time.Now()
}

func (u *upgradedConns) remove(c io.Closer) {
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.conns, c)
	if len(u.conns) == 0 && u.empty != nil {
		close(u.empty)
		u.empty = nil
	}
}

func (c *upgradedConn) Close() error {
	c.owner.remove(c)
	if c.owner.gone != nil {
		c.owner.gone(c.Conn)
	}
	return c.Conn.Close()
}

// CloseWrite lets one side of a WebSocket finish before the other.
func (c *upgradedConn) CloseWrite() error {
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.ErrUnsupported
}

// drain gives open connections up to limit to end by themselves and closes the rest one
// by one over that time, so that a fleet of devices does not reconnect all at once. The
// oldest go first: a call that has just begun will probably end by itself.
func (u *upgradedConns) drain(limit time.Duration) {
	u.mu.Lock()
	var open []io.Closer
	for c := range u.conns {
		open = append(open, c)
	}
	sort.Slice(open, func(i, j int) bool { return u.conns[open[i]].Before(u.conns[open[j]]) })
	if len(open) == 0 {
		u.mu.Unlock()
		return
	}
	empty := make(chan struct{})
	u.empty = empty
	u.mu.Unlock()

	start := time.Now()
	for i, c := range open {
		wait := time.Until(start.Add(limit * time.Duration(i+1) / time.Duration(len(open))))
		select {
		case <-empty:
			return
		case <-time.After(wait):
			_ = c.Close()
		}
	}
}

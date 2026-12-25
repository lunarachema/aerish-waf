package main

// One place where a finished request is reported to every sink: security log and
// ClickHouse (events.go), timing (latency.go), totals (stats.go).

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// track wraps the response before any layer writes to it and the request body before any
// layer reads it, to count bytes, the status and the time spent waiting for the visitor.
// Every wrapper above it must implement Unwrap for http.ResponseController.
func (e *engine) track(w http.ResponseWriter, r *http.Request, q *reqInfo) http.ResponseWriter {
	t := &tracked{ResponseWriter: w}
	q.tracked = t
	if r.Body != nil && r.Body != http.NoBody {
		t.body = trackedBody{ReadCloser: r.Body, t: t}
		r.Body = &t.body
	}
	return t
}

// tracked is the response of one request. The body may be read by another goroutine (the
// transport) even after the answer is complete, hence the atomics. A nil *tracked is
// valid and has measured nothing.
//
// Bytes are bodies only: no headers, no TLS, and nothing after a WebSocket upgrade.
type tracked struct {
	http.ResponseWriter
	body     trackedBody
	status   int
	started  time.Time // when the answer started
	stream   bool      // WebSocket, event stream or gRPC
	hijacked bool
	bytesOut int64

	bytesIn       atomic.Int64
	waited        atomic.Int64  // nanoseconds spent waiting for the visitor
	waitedAtStart time.Duration // the same when the answer started

	origin, originFirst time.Duration
}

type trackedBody struct {
	io.ReadCloser
	t *tracked
}

func (b *trackedBody) Read(p []byte) (int, error) {
	start := time.Now()
	n, err := b.ReadCloser.Read(p)
	b.t.waited.Add(int64(time.Since(start)))
	b.t.bytesIn.Add(int64(n))
	return n, err
}

func (t *tracked) begin(status int) {
	if t.status != 0 {
		return
	}
	t.status, t.started, t.waitedAtStart = status, time.Now(), t.waitedFor()
	contentType := t.Header().Get("Content-Type")
	const eventStream = "text/event-stream"
	t.stream = len(contentType) >= len(eventStream) && strings.EqualFold(contentType[:len(eventStream)], eventStream) || grpcType.MatchString(contentType)
}

func (t *tracked) WriteHeader(code int) {
	if code >= 200 || code == http.StatusSwitchingProtocols { // 100 to 103 only announce the answer
		t.begin(code)
	}
	t.ResponseWriter.WriteHeader(code)
}

func (t *tracked) Write(b []byte) (int, error) {
	t.begin(http.StatusOK)
	start := time.Now()
	n, err := t.ResponseWriter.Write(b)
	t.waited.Add(int64(time.Since(start)))
	t.bytesOut += int64(n)
	return n, err
}

// ReadFrom keeps the fast way for files (sendfile) when the writer below has one.
func (t *tracked) ReadFrom(src io.Reader) (int64, error) {
	rf, ok := t.ResponseWriter.(io.ReaderFrom)
	if !ok {
		return io.Copy(struct{ io.Writer }{t}, src)
	}
	t.begin(http.StatusOK)
	n, err := rf.ReadFrom(src)
	t.bytesOut += n
	return n, err
}

func (t *tracked) Flush() { _ = t.FlushError() }

func (t *tracked) FlushError() error {
	t.begin(http.StatusOK)
	return http.NewResponseController(t.ResponseWriter).Flush()
}

func (t *tracked) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(t.ResponseWriter).Hijack()
	if err == nil {
		t.begin(http.StatusSwitchingProtocols)
		t.stream, t.hijacked = true, true
	}
	return conn, rw, err
}

func (t *tracked) Unwrap() http.ResponseWriter { return t.ResponseWriter }

func (t *tracked) waitedFor() time.Duration {
	if t == nil {
		return 0
	}
	return time.Duration(t.waited.Load())
}

func (t *tracked) isStream() bool { return t != nil && t.stream }

func (t *tracked) addOrigin(total, first time.Duration) {
	if t != nil {
		t.origin, t.originFirst = total, first
	}
}

// measure splits the time of a request that started at start and is finished now.
func (t *tracked) measure(start time.Time) (latency, origin, waf time.Duration) {
	latency = time.Since(start)
	if t != nil {
		if t.stream {
			latency = t.started.Sub(start) - t.waitedAtStart
		} else {
			latency -= t.waitedFor()
		}
		origin = t.origin
	}
	// Reading and writing can wait at the same time; the sum may then be too large.
	latency = max(latency, origin, 0)
	return latency, origin, latency - origin
}

// finish reports the outcome of a request, exactly once per request. Call it with defer
// where the origin's answer is copied: when the visitor leaves in the middle, the proxy
// panics with http.ErrAbortHandler and the attack would otherwise go unrecorded.
// upstreamMs is upstreamTimer.ms, 0 when the request never got to the origin.
func (e *engine) finish(r *http.Request, q *reqInfo, ev wafEvent, upstreamMs int64) {
	latency, origin, waf := q.tracked.measure(q.start)
	if q.tracked == nil {
		origin = min(time.Duration(upstreamMs)*time.Millisecond, latency)
		waf = latency - origin
	}
	o := outcome{action: ev.Action, threat: ev.Threat, status: int(ev.StatusCode), latency: latency, origin: origin, waf: waf}
	if t := q.tracked; t != nil {
		if t.hijacked || ev.StatusCode == 0 {
			ev.StatusCode = uint16(t.status)
		}
		// A block in the response phase comes too late to change the status that was sent.
		if t.status != 0 {
			o.status = t.status
		}
		o.first, o.bytesIn, o.bytesOut = t.originFirst, t.bytesIn.Load(), t.bytesOut
	}
	ev.EventTime = time.Now().UTC().Format(chTimeLayout)
	ev.RequestTimeMs, ev.WafTimeMs = measuredMs(latency), measuredMs(waf)
	if ev.Country == "" && (isAttackAction(ev.Action) || e.events.rows != nil) {
		ev.Country = e.lists.countries.country(q.ip)
	}
	domain := ""
	if q.site != nil {
		domain = q.site.domain
	}
	e.events.stats.add(domain, &o)
	e.events.emit(ev)
	e.latency.emit(&ev)
}

// measuredMs is at least 1, because 0 in the database means "not measured".
func measuredMs(d time.Duration) uint32 { return uint32(max(1, roundMs(d))) }

// finishUnknownHost counts a request whose name belongs to no site. It is no event: the
// internet is full of scanners that ask an address without knowing a name.
func (e *engine) finishUnknownHost(q *reqInfo) {
	latency, _, waf := q.tracked.measure(q.start)
	o := outcome{action: "allowed", latency: latency, waf: waf}
	if t := q.tracked; t != nil {
		o.status, o.bytesIn, o.bytesOut = t.status, t.bytesIn.Load(), t.bytesOut
	}
	e.events.stats.add("", &o)
}

// sinks reports the state of the security log and of the ClickHouse pipeline (events and
// latency rows together) for /status.
func (e *engine) sinks() (securityLog, clickhouse sinkStatus) {
	clickhouse = e.events.rows.status()
	timing := e.latency.rows.status()
	clickhouse.Queued += timing.Queued
	clickhouse.Dropped += timing.Dropped
	for _, reason := range []string{timing.LastError, e.events.chError} {
		if clickhouse.LastError == "" {
			clickhouse.LastError = reason
		}
	}
	return e.events.security.status(), clickhouse
}

// closeTelemetry writes what is still in memory. It takes at most chShutdownTime when
// ClickHouse is away.
func (e *engine) closeTelemetry() {
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		e.latency.close(chShutdownTime)
	}()
	e.events.close(chShutdownTime)
	wg.Wait()
}

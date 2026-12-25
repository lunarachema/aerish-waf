package main

// Where the time of a request goes. Three things are kept apart:
//
//	waiting for the visitor   sending the body, taking the answer: not our time
//	origin                    from passing the request on until the answer is complete
//	WAF                       the rest
//
// A WebSocket or an event stream counts only until its answer starts; an open connection
// is not a slow request.

import (
	"bufio"
	"log"
	"net"
	"net/http"
	"time"
)

// latencyRow is one row of aerish.waf_latency, which the dashboard's percentiles read.
type latencyRow struct {
	EventTime     string `json:"event_time"`
	Host          string `json:"host"`
	Method        string `json:"method"`
	StatusCode    uint16 `json:"status_code"`
	ClientIP      string `json:"client_ip"`
	RequestTimeMs uint32 `json:"request_time_ms"`
	WafTimeMs     uint32 `json:"waf_time_ms"`
}

type latencyEmitter struct {
	rows *chSink // nil = no ClickHouse
}

func newLatencyEmitter() *latencyEmitter {
	target, err := chTargetFromEnv()
	if err != nil {
		log.Printf("[aerish-coraza] latency is not shipped: %v", err)
	}
	return &latencyEmitter{rows: newCHSink(target, "waf_latency", chBufferBytes()/4)}
}

func (e *latencyEmitter) emit(ev *wafEvent) {
	if e.rows == nil {
		return
	}
	e.rows.add(jsonLine(latencyRow{
		EventTime: ev.EventTime, Host: cutText(ev.Host, maxAuditHost),
		Method: cutText(ev.Method, maxAuditWord), StatusCode: ev.StatusCode, ClientIP: ev.ClientIP,
		RequestTimeMs: ev.RequestTimeMs, WafTimeMs: ev.WafTimeMs,
	}), false)
}

func (e *latencyEmitter) run()                      { e.rows.start() }
func (e *latencyEmitter) close(limit time.Duration) { e.rows.close(limit) }

// upstreamTimer holds the time one request spent at the origin.
type upstreamTimer struct {
	elapsed time.Duration
}

func (u *upstreamTimer) ms() int64 { return roundMs(u.elapsed) }

// timedProxy measures next, the proxy to the origin, into t and into the request's
// tracked response. It also measures when the origin fails or the visitor leaves
// (http.ErrAbortHandler).
func timedProxy(next http.Handler, t *upstreamTimer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var visitor *tracked
		if q := reqFrom(r.Context()); q != nil {
			visitor = q.tracked
		}
		start, waited := time.Now(), visitor.waitedFor()
		answer := &originAnswer{ResponseWriter: w, visitor: visitor}
		defer func() {
			total := time.Since(start) - (visitor.waitedFor() - waited)
			first := total
			if !answer.started.IsZero() {
				first = answer.started.Sub(start) - (answer.waited - waited)
			}
			if visitor.isStream() {
				total = first
			}
			t.elapsed += max(total, 0)
			visitor.addOrigin(t.elapsed, max(first, 0))
		}()
		next.ServeHTTP(answer, r)
	})
}

// originAnswer notes when the origin's answer starts. Layers above may hold the answer
// back to change it, so the visitor's side cannot tell.
type originAnswer struct {
	http.ResponseWriter
	visitor *tracked
	started time.Time
	waited  time.Duration // for the visitor, until started
}

func (a *originAnswer) begin() {
	if a.started.IsZero() {
		a.started, a.waited = time.Now(), a.visitor.waitedFor()
	}
}

func (a *originAnswer) WriteHeader(code int) {
	if code >= 200 || code == http.StatusSwitchingProtocols {
		a.begin()
	}
	a.ResponseWriter.WriteHeader(code)
}

func (a *originAnswer) Write(b []byte) (int, error) {
	a.begin()
	return a.ResponseWriter.Write(b)
}

func (a *originAnswer) Flush() { _ = a.FlushError() }
func (a *originAnswer) FlushError() error {
	return http.NewResponseController(a.ResponseWriter).Flush()
}
func (a *originAnswer) Unwrap() http.ResponseWriter { return a.ResponseWriter }

func (a *originAnswer) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	a.begin()
	return http.NewResponseController(a.ResponseWriter).Hijack()
}

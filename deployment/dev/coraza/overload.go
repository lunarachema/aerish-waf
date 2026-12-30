package main

// Overload: how much one engine takes on at the same time, and what happens when more comes.
//
// An inspection only computes. More of them at once than there are processors make nothing
// faster: they only take memory, and keep the control port, the origins and each other
// waiting. So inspections go in turn (turns). Nobody waits for long: when the turn of a
// request does not come, it gets a short 503 with Retry-After. It never goes to the origin
// unchecked.
//
// Many visitors at the same moment, say when a lesson begins, are no flood: their queue comes
// to an end, but 300 pupils with 40 files each are 20 seconds of work for one processor. So a
// queue that has just begun gets sixty times as long. Only when it does not end is there too much
// to do, and nobody waits longer than he has to.
//
// Turns go round the addresses that wait, so a flood from a few of them waits for itself. A
// school behind one address may take all places. When there are none left, whoever comes gets
// the one of the last in the longest line (makeRoom).
// Large headers are counted until they were inspected (bodymemory.go), because everybody who
// waits here keeps his.
//
// Expensive inspections, of large bodies or of very many values, have a queue of their own
// with half as many turns, and may wait longer. When 300 pupils hand in long answers in the same
// minute, that queue is patient as well, unless the memory for bodies becomes scarce: who waits
// keeps his.
//
// Go runs as many tasks at once as there are processors, and does not interrupt a small
// inspection. With 3000 visitors on one processor /healthz then waited 0.8 s behind them. So
// there is room for a few more tasks than inspections (roomBeside): the operating system
// shares the processors fairly, and /healthz answers in 1 ms.

import (
	"container/list"
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// overloadThreat is what a refusal because of load is called. It is no attack: it is
// counted, but not written to the security log.
const overloadThreat = "overload"

// busyError refuses a request because the engine has too much to do.
type busyError struct {
	reason     string // label of aerish_overload_refused_total
	retryAfter int    // seconds
}

func (b *busyError) Error() string { return "the WAF has too much to do: " + b.reason }

var (
	errNoTurn      = &busyError{"inspection", 1}
	errNoHeavyTurn = &busyError{"large_body", 5}
)

// capacity belongs to one engine. nil has no limits.
type capacity struct {
	turns   *turns
	bodies  *bodyMemory
	headers *bodyMemory // for large headers until they were inspected
	unfolds *unfolding  // before anybody can count them (unfolding.go)
	refused refusalCount
	relays  *relayBuffers // for WebSockets
}

func capacityFromEnv() *capacity {
	processors := runtime.GOMAXPROCS(0)
	most := envLimit("MAX_INSPECTIONS", processors)
	heavy := most
	if heavy == 0 {
		heavy = processors
	}
	c := &capacity{turns: newTurns(most, max(1, heavy/2),
		time.Duration(envLimit("INSPECTION_WAIT_MS", 1000))*time.Millisecond,
		time.Duration(envLimit("LARGE_BODY_WAIT_SECONDS", 5))*time.Second)}
	c.bodies = bodyMemoryFromEnv(&c.refused)
	c.turns.heavy.scarce = c.bodies.scarce
	c.headers = newBodyMemory(headerMemory(memoryLimit()), &c.refused)
	c.unfolds = newUnfolding(memoryLimit())
	c.relays = newRelayBuffers(memoryLimit())
	return c
}

// roomBeside lets Go run more tasks than the inspections that may run. Only the program calls
// it, once.
func (c *capacity) roomBeside() {
	if processors := runtime.GOMAXPROCS(0); c.turns.normal.most > 0 {
		runtime.GOMAXPROCS(max(processors, min(c.turns.normal.most+c.turns.heavy.most+1, 4*processors)))
	}
}

// envLimit reads a whole number of zero or more. Without one it is the default, and a value
// that is none is named in the log.
func envLimit(key string, def int) int { return envWhole(key, 0, def) }

func envAtLeastOne(key string, def int) int { return envWhole(key, 1, def) }

// More than a billion would no longer fit when it is counted in bytes or nanoseconds.
func envWhole(key string, least, def int) int {
	text := strings.TrimSpace(os.Getenv(key))
	n, err := strconv.Atoi(text)
	if err != nil || n < least || n > 1e9 {
		if text != "" {
			log.Printf("[aerish-coraza] %s is %q, not a whole number from %d to a billion. %d is used.", key, text, least, def)
		}
		return def
	}
	return n
}

// refusalCount counts refusals by reason. The reasons are ours, so there are only a few.
type refusalCount struct {
	mu sync.Mutex
	by map[string]int64
}

func (c *refusalCount) add(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.by == nil {
		c.by = map[string]int64{}
	}
	c.by[reason]++
}

func (c *refusalCount) write(m *metricWriter, reasons ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, reason := range reasons {
		m.add(float64(c.by[reason]), "reason", reason)
	}
}

func (c *capacity) writeMetrics(m *metricWriter) {
	running, waiting := c.turns.count()
	m.metric("inspections_running", "gauge", "Inspections that are being computed.")
	m.add(float64(running))
	m.metric("inspections_waiting", "gauge", "Requests that wait for the turn of their inspection.")
	m.add(float64(waiting))
	m.metric("http2_waiting", "gauge", "HTTP/2 connections whose data waits to be unpacked.")
	m.add(float64(c.unfolds.count()))
	m.metric("overload_refused_total", "counter", "Requests answered with 503 because the engine had too much to do.")
	c.refused.write(m, errNoTurn.reason, errNoHeavyTurn.reason, errMemoryFull.reason, errMemoryAddress.reason, errSlowBody.reason, errHeaderMemory.reason)
	c.bodies.writeMetrics(m)
}

// writeBusy answers with as little work as possible: a full page costs a good part of what
// the refusal saves. Who reads this may prefer either language.
func writeBusy(w http.ResponseWriter, r *http.Request, busy *busyError) {
	const text = "Server sedang sibuk. Silakan coba lagi sebentar lagi. / The server is busy. Please try again in a moment."
	h := w.Header()
	if q := reqFrom(r.Context()); q != nil {
		q.ownPage = true
		h.Set("X-Aerish-Request-Id", q.id)
	}
	h.Set("X-Aerish-WAF", "busy")
	h.Set("Retry-After", strconv.Itoa(busy.retryAfter))
	h.Set("Cache-Control", "no-store")
	if wantsJSON(r) {
		sendPage(w, r, http.StatusServiceUnavailable, "application/json; charset=utf-8", string(jsonLine(map[string]string{
			"error": "busy", "reference": h.Get("X-Aerish-Request-Id"), "message": text})))
		return
	}
	sendPage(w, r, http.StatusServiceUnavailable, "text/plain; charset=utf-8", text+"\n")
}

// busyResult is the outcome of such a request.
func busyResult() detectResult {
	return detectResult{Status: http.StatusServiceUnavailable, Action: "allowed", Threat: overloadThreat, Severity: "warning"}
}

// ---- Turns ---------------------------------------------------------------------------

// turn is what somebody waits for.
type turn struct {
	heavy bool // an expensive inspection
	// begun: the origin already has a part of the request, so more is lost by a refusal.
	begun bool
	// holding: an earlier part was inspected, and what the rules remember of it stays in memory
	// (80 KB and more), so it comes before the others of the same address.
	holding bool
}

// Checking one value costs about as much as 256 bytes of text, whatever its length.
const valueCost = 256

// heavy says whether an inspection of so many bytes and values is an expensive one. That is
// about 50 ms of computing.
func heavy(size, values int) bool { return size+values*valueCost > valueWindow }

// heavyHeaders is the same question for a request without its body. Half as much is a lot
// here: a browser sends a few kilobytes, and over HTTP/2 60 KB cost a visitor nothing. In the
// queue of the ordinary requests they kept everybody waiting.
func heavyHeaders(r *http.Request) bool {
	size, values := headerCost(r)
	return heavy(2*size, 2*values)
}

// headerCost counts the arguments and cookies of a request. The rules look at each of them.
func headerCost(r *http.Request) (size, values int) {
	if r.URL.RawQuery != "" {
		size, values = len(r.URL.RawQuery), 1+strings.Count(r.URL.RawQuery, "&")
	}
	for _, line := range r.Header["Cookie"] {
		size, values = size+len(line), values+1+strings.Count(line, ";")
	}
	return size, values
}

// inTurn does a piece of the inspection of r when it is its turn. After an error it was not
// done: the request has to be refused.
func inTurn(r *http.Request, t turn, work func()) error {
	q := reqFrom(r.Context())
	if q == nil || q.capacity == nil {
		work()
		return nil
	}
	err := q.capacity.turns.do(r.Context(), q.ip, t, work)
	var busy *busyError
	if errors.As(err, &busy) {
		q.capacity.refused.add(busy.reason)
	}
	return err
}

// turns gives out the right to compute.
type turns struct {
	mu            sync.Mutex
	normal, heavy queue
}

// queue is one kind of turns.
type queue struct {
	most      int // at the same time; 0 = no limit
	wait      time.Duration
	places    int // for those who wait
	refusal   *busyError
	running   int
	waiting   int
	lines     list.List // of *line, the next one first
	byAddress map[string]*list.Element
	byLength  []*list.List // of *line; one with n waiters is in byLength[n]
	longest   int

	burst  time.Duration // so long a queue may last before it is too much; 0 = no longer than wait
	scarce func() bool   // then nobody waits longer than wait; nil = never
	since  time.Time     // when somebody began to wait
	hurry  time.Time     // until then every queue is too much, because one was
}

type line struct {
	address string
	holding list.List  // of *waiter, the oldest first; they come before the others
	waiters list.List  // the same
	length  *list.List // where it is in queue.byLength
	at      *list.Element
}

func (l *line) len() int { return l.holding.Len() + l.waiters.Len() }

type waiter struct {
	turn   chan struct{} // closed when it has come, or when it will not
	pushed bool          // it will not: somebody else needed the place
	line   *list.Element
	in     *list.List    // of line
	at     *list.Element // in there; nil = no longer
}

// Places for those who wait. They only bound the memory, about 15 KB for each: who waits too
// long gives up anyway.
const (
	waitingNormal = 8000
	waitingHeavy  = 256 // for each heavy inspection that may run
)

const (
	burstWaits = 60 // times the wait: a minute, the patience of most proxies in front
	hurryWaits = 60
	// heavyBurst: times the wait for the expensive ones, also a minute.
	heavyBurst = 12
)

func newTurns(most, heavy int, wait, heavyWait time.Duration) *turns {
	t := &turns{}
	t.normal = queue{most: most, wait: wait, burst: burstWaits * wait, places: waitingNormal, refusal: errNoTurn, byAddress: map[string]*list.Element{}}
	t.heavy = queue{most: heavy, wait: heavyWait, burst: heavyBurst * heavyWait, places: waitingHeavy * heavy, refusal: errNoHeavyTurn, byAddress: map[string]*list.Element{}}
	return t
}

func (t *turns) count() (running, waiting int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.normal.running + t.heavy.running, t.normal.waiting + t.heavy.waiting
}

func (t *turns) do(ctx context.Context, ip net.IP, kind turn, work func()) error {
	q, wait := &t.normal, t.normal.wait
	if kind.heavy {
		q = &t.heavy
	}
	if kind.heavy || kind.begun {
		wait = t.heavy.wait
	}
	if err := t.take(ctx, q, ip, kind, wait); err != nil {
		return err
	}
	defer t.giveBack(q) // also when work panics
	work()
	return nil
}

func (q *queue) free() bool { return q.most <= 0 || q.running < q.most }

func (t *turns) take(ctx context.Context, q *queue, ip net.IP, kind turn, wait time.Duration) error {
	t.mu.Lock()
	if q.waiting == 0 && q.free() {
		q.running++
		t.mu.Unlock()
		return nil
	}
	w := q.join(addressKey(ip), kind.holding || kind.begun)
	t.mu.Unlock()
	if w == nil {
		return q.refusal
	}
	limit := time.NewTimer(wait)
	defer limit.Stop()
	for {
		var err error
		select {
		case <-w.turn:
			if w.pushed {
				return q.refusal
			}
			return nil
		case <-ctx.Done():
			err = ctx.Err()
		case <-limit.C:
			err = q.refusal
		}
		if err = t.giveUp(q, w, err); err != errStillPatient {
			return err
		}
		limit.Reset(wait)
	}
}

var errStillPatient = errors.New("the queue has just begun")

// giveUp ends the waiting of w with err, unless its turn came at the last moment or it may
// wait on.
func (t *turns) giveUp(q *queue, w *waiter, err error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if w.at == nil {
		if w.pushed {
			return q.refusal
		}
		return nil
	}
	if err == q.refusal {
		now := time.Now()
		if now.Before(q.since.Add(q.burst)) && now.After(q.hurry) {
			if q.scarce == nil || !q.scarce() {
				return errStillPatient
			}
		} else if q.burst > 0 {
			q.hurry = now.Add(q.burst / burstWaits * hurryWaits)
		}
	}
	q.leave(w)
	return err
}

func (t *turns) giveBack(q *queue) {
	t.mu.Lock()
	defer t.mu.Unlock()
	q.running--
	for q.waiting > 0 && q.free() {
		q.running++
		close(q.next().turn)
	}
}

// join returns nil when there is no place.
func (q *queue) join(address string, holding bool) *waiter {
	if q.waiting >= q.places && !q.makeRoom(address) {
		return nil
	}
	at := q.byAddress[address]
	if at == nil {
		at = q.lines.PushBack(&line{address: address})
		q.byAddress[address] = at
	}
	if q.waiting == 0 {
		q.since = time.Now()
	}
	l := at.Value.(*line)
	w := &waiter{turn: make(chan struct{}), line: at, in: &l.waiters}
	if holding {
		w.in = &l.holding
	}
	w.at = w.in.PushBack(w)
	q.waiting++
	q.measure(l)
	return w
}

// makeRoom sends the last one of the longest line away, when that is longer than the line of
// address would be.
func (q *queue) makeRoom(address string) bool {
	mine := 1
	if at := q.byAddress[address]; at != nil {
		mine += at.Value.(*line).len()
	}
	if q.longest <= mine {
		return false
	}
	crowd := q.byLength[q.longest].Front().Value.(*line)
	at := crowd.waiters.Back()
	if at == nil {
		at = crowd.holding.Back()
	}
	last := at.Value.(*waiter)
	last.pushed = true
	q.leave(last)
	close(last.turn)
	return true
}

// measure notes how long a line is, after every change.
func (q *queue) measure(l *line) {
	if l.length != nil {
		l.length.Remove(l.at)
		l.length = nil
	}
	n := l.len()
	for n >= len(q.byLength) {
		q.byLength = append(q.byLength, list.New())
	}
	if n > 0 {
		l.length = q.byLength[n]
		l.at = l.length.PushBack(l)
	}
	q.longest = max(q.longest, n)
	for q.longest > 0 && q.byLength[q.longest].Len() == 0 {
		q.longest-- // never far: a line changes by one
	}
}

func (q *queue) leave(w *waiter) {
	l := w.line.Value.(*line)
	w.in.Remove(w.at)
	w.at = nil
	q.waiting--
	q.measure(l)
	if l.len() == 0 {
		q.lines.Remove(w.line)
		delete(q.byAddress, l.address)
	}
}

// next takes the first one of the address whose turn it is.
func (q *queue) next() *waiter {
	at := q.lines.Front()
	first := at.Value.(*line).holding.Front()
	if first == nil {
		first = at.Value.(*line).waiters.Front()
	}
	w := first.Value.(*waiter)
	q.lines.MoveToBack(at)
	q.leave(w)
	return w
}

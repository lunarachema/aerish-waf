package main

// The memory that all request bodies may take together.
//
// Up to 1 MiB of a body is read before the origin hears of the request (bodyguard.go), and
// taken apart it needs up to four times as much. 300 visitors who sent such a body and did
// not finish it were enough to have the container killed. So every request says what it
// keeps in memory of its body, and there is a limit for all of them (BODY_MEMORY_MB).
//
// When the limit is reached:
//   - a visitor who sends slowly, or not at all, while others wait has to go, and so has one
//     who takes the answer so slowly while the rules still keep what he sent;
//   - whoever needs more waits for what others give back, up to 2 seconds altogether until
//     what he sent can be checked. A body grows in many steps, and with 2 seconds for each of
//     them hundreds of half uploads waited for each other for a minute;
//   - then the request gets a short 503. It never goes to the origin unchecked.
//
// One address may have a quarter of it as soon as it becomes scarce, or one body. Files that nobody
// inspects are not kept, so they cost nothing.

import (
	"container/list"
	"context"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"
)

var (
	errMemoryFull    = &busyError{"body_memory", 2}
	errMemoryAddress = &busyError{"body_memory_address", 2}
	errSlowBody      = &busyError{"slow_body", 2}
	errHeaderMemory  = &busyError{"header_memory", 2}
)

const (
	defaultBodyMemory  = 512 // MB, when nothing says how much memory there is
	smallestBodyMemory = 16  // MB: a single request may need 10
	bodyMemoryWait     = 2 * time.Second
	bodyMemoryWaiting  = 1000 // places for those who wait
	// memoryStep: amounts are rounded up, so that not every read has to ask. Less than half of
	// it is not counted.
	memoryStep = 16 << 10
	// slowSender is the speed in bytes per second below which a visitor has to go when others
	// need the memory.
	slowSender = 16 << 10
)

type bodyMemory struct {
	limit   int64 // 0 = none
	refused *refusalCount

	mu      sync.Mutex
	used    int64
	highest int64            // the most that used was since somebody looked; only the tests do
	sockets int64            // what the system keeps of bodies that nobody has read (watchSockets)
	by      map[string]int64 // of the addresses
	open    map[*memoryLease]bool
	waiters list.List // of *memoryWaiter, the oldest first
	looked  time.Time // for slow visitors
}

type memoryWaiter struct {
	lease *memoryLease
	need  int64
	ready chan struct{} // closed when it was given, or when the request has ended
	at    *list.Element // nil = no longer waiting
}

func bodyMemoryFromEnv(refused *refusalCount) *bodyMemory {
	def := defaultBodyMemory
	if limit := memoryLimit(); limit > 0 {
		def = max(smallestBodyMemory, int(limit>>20)/2)
	}
	mb := envLimit("BODY_MEMORY_MB", def)
	if mb > 0 && mb < smallestBodyMemory {
		log.Printf("[aerish-coraza] BODY_MEMORY_MB is %d, too little for one request. %d is used.", mb, smallestBodyMemory)
		mb = smallestBodyMemory
	}
	return newBodyMemory(int64(mb)<<20, refused)
}

func newBodyMemory(limit int64, refused *refusalCount) *bodyMemory {
	return &bodyMemory{limit: limit, refused: refused, by: map[string]int64{}, open: map[*memoryLease]bool{}}
}

// memoryLease is what one request keeps of its body. nil keeps no account.
type memoryLease struct {
	memory  *bodyMemory
	ctx     context.Context
	address string        // "" = a trusted proxy, behind which there may be anybody
	sender  *deadlineBody // nil = nobody to wait for

	// Guarded by memory.mu:
	held   int64
	waited time.Duration // for memory, since something was checked last
	over   bool          // the request has ended
	busy   *busyError    // why it has to be refused; it holds nothing then
	waiter *memoryWaiter // a body has one reader at a time
}

// ---- Large headers -----------------------------------------------------------------------

// largeHeaders are those that are counted. Browsers send less, so they are never refused here.
const largeHeaders = 8 << 10

// headerMemory is what large headers may take together until they were inspected.
func headerMemory(limit int64) int64 {
	if limit <= 0 {
		return 64 << 20
	}
	return max(8<<20, limit/16)
}

// headerSize is about what net/http keeps of the headers. Over HTTP/2 a visitor sends 60 KB of
// cookies with a few bytes that say "the same as before", and here they are written out.
func headerSize(r *http.Request) int {
	n := len(r.RequestURI)
	for name, values := range r.Header {
		n += len(name)
		for _, v := range values {
			n += len(v)
		}
	}
	return n
}

// dropLarge removes what is large. net/http keeps the headers of a request until the visitor
// has taken the end of the answer, long after we have forgotten him.
func dropLarge(h http.Header) {
	maps.DeleteFunc(h, func(_ string, values []string) bool {
		n := 0
		for _, v := range values {
			n += len(v)
		}
		return n > 1<<10
	})
}

// enter counts the headers of a request that comes in. Nobody waits here: the headers are in
// memory already. close has to end the account; nil = nothing to count.
func (m *bodyMemory) enter(r *http.Request, address string) (*memoryLease, *busyError) {
	size := headerSize(r)
	if m == nil || size < largeHeaders {
		return nil, nil
	}
	l := &memoryLease{memory: m, address: address}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fits(l, int64(size)) != nil {
		m.refused.add(errHeaderMemory.reason)
		dropLarge(r.Header)
		return nil, errHeaderMemory
	}
	m.add(l, int64(size))
	return l, nil
}

// lease begins the account of a request; close has to end it. nil when it has no body.
func (m *bodyMemory) lease(r *http.Request, address string) *memoryLease {
	if m == nil || r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	l := &memoryLease{memory: m, ctx: r.Context(), address: address}
	l.sender, _ = l.ctx.Value(deadlineKey{}).(*deadlineBody)
	return l
}

// leaseFor begins an account for something else that a visitor sends: a message in a WebSocket.
func (m *bodyMemory) leaseFor(ctx context.Context, address string, sender *deadlineBody) *memoryLease {
	if m == nil {
		return nil
	}
	return &memoryLease{memory: m, ctx: ctx, address: address, sender: sender}
}

// close gives everything back. The transport may still be reading the body: it gets no more.
func (l *memoryLease) close() {
	if l == nil {
		return
	}
	m := l.memory
	m.mu.Lock()
	defer m.mu.Unlock()
	l.over = true
	if w := l.waiter; w != nil {
		m.leave(w)
		close(w.ready)
	}
	m.add(l, -l.held)
	m.serve()
}

// refusal says why the body was not read to its end; nil = that was not for us.
func (l *memoryLease) refusal() *busyError {
	if l == nil {
		return nil
	}
	l.memory.mu.Lock()
	defer l.memory.mu.Unlock()
	return l.busy
}

// shareOf returns whose memory a request uses; "" = nobody's: behind a proxy that is listed
// as trusted and names no visitor there may be many.
func (t trustedProxies) shareOf(ip net.IP) string {
	if matchNet(t.peers, ip) || matchNet(t.web, ip) {
		return ""
	}
	return addressKey(ip)
}

// grow asks for more memory, or gives some back.
func (l *memoryLease) grow(by int64) error {
	m := l.memory
	m.mu.Lock()
	switch {
	case l.over:
		m.mu.Unlock()
		return context.Canceled
	case l.busy != nil:
		m.mu.Unlock()
		return l.busy
	case by <= 0:
		m.add(l, max(by, -l.held))
		m.serve()
		m.mu.Unlock()
		return nil
	case m.waiters.Len() == 0 && m.fits(l, by) == nil:
		m.add(l, by)
		m.mu.Unlock()
		return nil
	case m.waiters.Len() >= bodyMemoryWaiting:
		defer m.mu.Unlock()
		return m.refuse(l, errMemoryFull)
	}
	w := &memoryWaiter{lease: l, need: by, ready: make(chan struct{})}
	w.at, l.waiter = m.waiters.PushBack(w), w
	m.serve() // the others may only wait for their address
	m.mu.Unlock()
	return m.wait(w)
}

func (m *bodyMemory) wait(w *memoryWaiter) error {
	start := time.Now()
	limit, look := time.NewTimer(bodyMemoryWait-w.lease.waited), time.NewTicker(bodyMemoryWait/10)
	defer limit.Stop()
	defer look.Stop()
	var err error
	for err == nil {
		m.endSlow()
		select {
		case <-w.ready:
			err = context.Canceled // see below
		case <-w.lease.ctx.Done():
			err = context.Cause(w.lease.ctx)
		case <-limit.C:
			err = errMemoryFull
		case <-look.C:
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	w.lease.waited += time.Since(start)
	switch {
	case w.lease.over:
		return context.Canceled
	case w.at == nil:
		return nil // given, perhaps at the last moment
	}
	m.leave(w)
	if err == errMemoryFull {
		why := m.fits(w.lease, w.need)
		if why == nil {
			why = errMemoryFull
		}
		err = m.refuse(w.lease, why)
	}
	m.serve()
	return err
}

// scarce says whether an address may no longer have more than its quarter.
func (m *bodyMemory) scarce() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.limit > 0 && m.used+m.sockets > m.limit/10*7
}

// The methods below need m.mu.

func (m *bodyMemory) leave(w *memoryWaiter) {
	m.waiters.Remove(w.at)
	w.at, w.lease.waiter = nil, nil
}

// refuse gives back at once what the request holds, because it ends now. Many begin to wait
// at the same moment, and would all give up at the same moment although the place of one of
// them is enough for the others.
func (m *bodyMemory) refuse(l *memoryLease, why *busyError) error {
	if l.busy == nil {
		l.busy = why
		m.refused.add(why.reason)
		m.add(l, -l.held)
		m.serve()
	}
	return l.busy
}

func (m *bodyMemory) add(l *memoryLease, by int64) {
	l.held += by
	m.used += by
	m.highest = max(m.highest, m.used)
	if l.address != "" {
		if m.by[l.address] += by; m.by[l.address] == 0 {
			delete(m.by, l.address)
		}
	}
	if l.held > 0 {
		m.open[l] = true
	} else {
		delete(m.open, l)
	}
}

// fits returns why there is no room.
func (m *bodyMemory) fits(l *memoryLease, by int64) *busyError {
	if m.limit <= 0 {
		return nil
	}
	most := m.limit
	if l.held == 0 {
		// The last tenth is for requests that have begun. Otherwise many could wait for each
		// other, each with half of its body.
		most = m.limit / 10 * 9
	}
	switch after := m.used + m.sockets + by; {
	case after > most:
		return errMemoryFull
	case l.address != "" && after > m.limit/10*7 && m.by[l.address]+by > m.limit/4 && m.by[l.address] > l.held:
		return errMemoryAddress
	}
	return nil
}

// serve gives those who wait what there is, the oldest first. Who has to wait for his own
// address does not keep the others.
func (m *bodyMemory) serve() {
	for at := m.waiters.Front(); at != nil; {
		w := at.Value.(*memoryWaiter)
		next := at.Next()
		switch no := m.fits(w.lease, w.need); {
		case no == errMemoryFull && w.lease.held > 0:
			return
		case no != nil:
		default:
			m.leave(w)
			m.add(w.lease, w.need)
			close(w.ready)
		}
		at = next
	}
}

func (m *bodyMemory) endSlow() {
	m.mu.Lock()
	cuts := m.slowOnes(time.Now())
	m.mu.Unlock()
	for _, cut := range cuts {
		cut()
	}
}

// slowOnes tells the slowest visitors to go, as many as those who wait need. Who only waits
// because his own address has too much gets nothing from the others.
func (m *bodyMemory) slowOnes(now time.Time) (cuts []func()) {
	if now.Sub(m.looked) < bodyMemoryWait/20 {
		return nil
	}
	m.looked = now
	type slow struct {
		lease *memoryLease
		speed float64
	}
	var found []slow
	var need int64
	own := map[string]int64{}
	for at := m.waiters.Front(); at != nil; at = at.Next() {
		switch w := at.Value.(*memoryWaiter); m.fits(w.lease, w.need) {
		case errMemoryFull:
			need += w.need
		case errMemoryAddress:
			own[w.lease.address] += w.need
		}
	}
	for l := range m.open {
		if speed, known := l.sender.speed(now); known && speed < slowSender {
			found = append(found, slow{l, speed})
		}
	}
	sort.Slice(found, func(i, j int) bool { return found[i].speed < found[j].speed })
	for _, s := range found {
		if need <= 0 && own[s.lease.address] <= 0 {
			continue
		}
		if cut := s.lease.sender.breakOff(errSlowBody); cut != nil {
			cuts = append(cuts, cut)
			need -= s.lease.held
			own[s.lease.address] -= s.lease.held
			_ = m.refuse(s.lease, errSlowBody)
		}
	}
	return cuts
}

// ---- The account of one reader ---------------------------------------------------------

// memoryCharge is the part of one of those who read the body.
type memoryCharge struct {
	lease *memoryLease
	held  int64
}

func chargeFor(r *http.Request) *memoryCharge {
	q := reqFrom(r.Context())
	if q == nil {
		return &memoryCharge{}
	}
	return &memoryCharge{lease: q.memory}
}

// set says how much is kept now. After an error the reader must not go on.
func (c *memoryCharge) set(n int) error {
	if c.lease == nil {
		return nil
	}
	// A quarter more for what the garbage collector has not cleaned up yet.
	steps := (int64(n)*5/4 + memoryStep/2) / memoryStep
	by := steps*memoryStep - c.held
	if by == 0 {
		return nil
	}
	if err := c.lease.grow(by); err != nil {
		return err
	}
	c.held += by
	return nil
}

// checked says that what was collected so far is on its way, so the waiting starts anew.
func (c *memoryCharge) checked() {
	if c.lease != nil {
		c.lease.memory.mu.Lock()
		defer c.lease.memory.mu.Unlock()
		c.lease.waited = 0
	}
}

// plenty says whether so little is used that something may be kept only to save work.
func (c *memoryCharge) plenty() bool {
	if c.lease == nil {
		return true
	}
	m := c.lease.memory
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.limit <= 0 || m.used < m.limit/4
}

// bodyRefusal returns why the body of r was not read to its end; nil = that was not for us.
func bodyRefusal(r *http.Request) *busyError {
	if q := reqFrom(r.Context()); q != nil {
		return q.memory.refusal()
	}
	return nil
}

// countedBody is the body for somebody who reads it into memory before the inspection.
func countedBody(r *http.Request) io.Reader { return &countedReader{in: r.Body, charge: chargeFor(r)} }

type countedReader struct {
	in      io.Reader
	charge  *memoryCharge
	read    int
	refused error // there was no memory, or the request has ended
}

// unreadError ends a body that has arrived but could not be unpacked for lack of memory. It
// must not look like a mistake in the body.
type unreadError struct{ error }

func (u *unreadError) Unwrap() error { return u.error }

func (c *countedReader) Read(p []byte) (int, error) {
	n, err := c.in.Read(p)
	c.read += n
	if c.refused = c.charge.set(2 * c.read); c.refused != nil { // a buffer that grows is there twice
		return n, c.refused
	}
	return n, err
}

func (m *bodyMemory) writeMetrics(w *metricWriter) {
	m.mu.Lock()
	used := m.used
	m.mu.Unlock()
	w.metric("body_memory_bytes", "gauge", "Memory that request bodies take at the moment.")
	w.add(float64(used))
	w.metric("body_memory_limit_bytes", "gauge", "The most they may take together, 0 = no limit.")
	w.add(float64(m.limit))
}

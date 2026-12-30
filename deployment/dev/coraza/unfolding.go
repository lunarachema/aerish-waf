package main

// How many connections of HTTP/2 are unfolded at the same time.
//
// Over HTTP/2 a visitor sends 60 KB of cookies with a few bytes that say "the same as before".
// net/http writes them out and starts a task for the request. Only that task can count them
// (bodyMemory.enter), so with 400 connections that each send 128 such requests in one go, 3 GB
// could be there before anybody had counted anything, and the container was killed.
//
// So a connection takes a place before net/http gets to see what has arrived, and gives it
// back when net/http asks for more, because then all of that is unfolded. While very many
// tasks wait for a processor nobody gets a place: those may be requests that nobody has
// counted. What a visitor sends meanwhile stays in the network, where it costs nothing.
//
// Who sends much is read more slowly while the memory is nearly full (slowDown). net/http keeps what
// arrives for requests that have no task yet, up to 512 on each connection and also after they were
// given up, and nobody else can count that: 20 connections with bodies of 300 KB had the container
// killed in ten seconds.

import (
	"bytes"
	"container/list"
	"math"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// unfoldedMemory is about what one connection may have unfolded: 128 requests of 64 KB,
	// and as many again that it has given up and net/http still holds.
	unfoldedMemory = 16 << 20
	mostUnfolding  = 64
	leastUnfolding = 4
	// startingShare: this many tasks for each place may wait for a processor. With 64 KB each
	// that is as much memory as the places stand for.
	startingShare = unfoldedMemory / defaultHeaderSize
	// longUnfolding: a place that was not given back for so long is taken away, and who has
	// waited so long gets one although many tasks wait. Neither should happen, but nobody may
	// wait for ever because of a mistake here.
	longUnfolding = time.Second
	// unfoldingPause is between two of those who get a place that way.
	unfoldingPause = 50 * time.Millisecond
	// muchSent within muchSentIn makes a connection wait while the memory is full. Pages, forms and
	// sockets stay far below it, so a flood does not slow down the others.
	muchSent   = 256 << 10
	muchSentIn = 10 * time.Second
)

type unfolding struct {
	most     int           // connections at the same time
	starting func() uint64 // tasks that wait for a processor
	full     func() bool   // the memory is nearly full; nil = never

	mu       sync.Mutex
	taken    list.List // of *unfoldingConn, the oldest first
	waiting  list.List // of *unfoldingConn, the next one first
	polls    bool      // a task looks after those who wait
	asked    time.Time // when starting was asked
	starters uint64    // what it said
	fullAt   time.Time // when full was asked
	isFull   bool      // what it said
	excused  time.Time // when somebody got a place although many tasks wait
}

// newUnfolding is for a process with so much memory; 0 = not known.
func newUnfolding(limit int64) *unfolding {
	most := mostUnfolding
	if limit > 0 {
		most = min(most, max(leastUnfolding, int(limit/8/unfoldedMemory)))
	}
	return &unfolding{most: most, starting: tasksThatWait, full: memoryIsFull}
}

// memoryIsFull says whether more than half of what Go may take is really in use. What only waits to
// be cleaned up does not count, or it would be so all the time. That number is as old as the last
// collection, and until the next one the rest may fill, so there has to be much room above it.
func memoryIsFull() bool {
	limit := debug.SetMemoryLimit(-1)
	if limit == math.MaxInt64 {
		return false
	}
	sample := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(sample)
	return sample[0].Value.Kind() == metrics.KindUint64 && sample[0].Value.Uint64() > uint64(limit/2)
}

func tasksThatWait() uint64 {
	sample := []metrics.Sample{{Name: "/sched/goroutines/runnable:goroutines"}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return sample[0].Value.Uint64()
}

// unfoldingConn is the part of one connection. The zero value takes no places.
type unfoldingConn struct {
	of    *unfolding  // nil = no limit
	http2 atomic.Bool // it speaks HTTP/2, or may do so (tls.go)

	// Only for the task that reads:
	sent      int // bytes since sentSince
	sentSince time.Time

	// Guarded by of.mu:
	over  bool          // the connection is closed
	place *list.Element // in of.taken; nil = it has none
	at    *list.Element // in of.waiting; nil = it does not wait
	since time.Time     // when it began to wait, or got its place
	ready chan struct{} // closed when the waiting ends
}

// opensHTTP2 looks at the first bytes of a connection without TLS.
func opensHTTP2(first []byte) bool { return bytes.HasPrefix(first, []byte("PRI ")) }

// take is called when something has arrived, before net/http sees it. It waits for a place.
func (c *unfoldingConn) take() {
	if c.of == nil || !c.http2.Load() {
		return
	}
	u := c.of
	u.mu.Lock()
	if c.over || c.place != nil {
		u.mu.Unlock()
		return
	}
	c.since = time.Now()
	if u.waiting.Len() == 0 && u.free(c.since) {
		u.give(c, c.since)
		u.mu.Unlock()
		return
	}
	ready := make(chan struct{})
	c.ready, c.at = ready, u.waiting.PushBack(c)
	if !u.polls {
		u.polls = true
		go u.poll()
	}
	u.mu.Unlock()
	<-ready
}

// slowDown is called when n bytes have arrived, before take. Who has sent much waits while the
// memory is full, for a second at most: then these bytes go on, and nobody stands still for ever.
func (c *unfoldingConn) slowDown(n int) {
	if c.of == nil || c.of.full == nil || !c.http2.Load() {
		return
	}
	start := time.Now()
	if start.Sub(c.sentSince) > muchSentIn {
		c.sent, c.sentSince = 0, start
	}
	if c.sent += n; c.sent < muchSent {
		return
	}
	for c.of.memoryFull() && time.Since(start) < longUnfolding {
		time.Sleep(5 * time.Millisecond)
	}
}

func (u *unfolding) memoryFull() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if now := time.Now(); now.Sub(u.fullAt) >= time.Millisecond {
		u.fullAt, u.isFull = now, u.full()
	}
	return u.isFull
}

// giveBack is called when net/http has seen everything and wants more.
func (c *unfoldingConn) giveBack() {
	if c.of == nil || !c.http2.Load() {
		return
	}
	c.of.mu.Lock()
	defer c.of.mu.Unlock()
	c.of.end(c)
}

// close is called when the connection is closed.
func (c *unfoldingConn) close() {
	if c.of == nil {
		return
	}
	c.of.mu.Lock()
	defer c.of.mu.Unlock()
	c.over = true
	if c.at != nil {
		c.of.waiting.Remove(c.at)
		c.at = nil
		close(c.ready)
	}
	c.of.end(c)
}

// count returns how many connections wait.
func (u *unfolding) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.waiting.Len()
}

// poll looks whether the tasks that wait have become fewer. It ends when nobody waits here.
func (u *unfolding) poll() {
	for {
		time.Sleep(time.Millisecond)
		u.mu.Lock()
		now := time.Now()
		for at := u.taken.Front(); at != nil && now.Sub(at.Value.(*unfoldingConn).since) > longUnfolding; at = u.taken.Front() {
			at.Value.(*unfoldingConn).place = nil
			u.taken.Remove(at)
		}
		u.serve(now)
		if at := u.waiting.Front(); at != nil && u.taken.Len() < u.most && now.Sub(at.Value.(*unfoldingConn).since) > longUnfolding && now.Sub(u.excused) >= unfoldingPause {
			u.excused = now
			u.next(at, now)
		}
		if u.waiting.Len() == 0 {
			u.polls = false
			u.mu.Unlock()
			return
		}
		u.mu.Unlock()
	}
}

// The methods below need u.mu.

func (u *unfolding) free(now time.Time) bool {
	if u.taken.Len() >= u.most {
		return false
	}
	// In a millisecond only about twenty requests are unfolded.
	if now.Sub(u.asked) >= time.Millisecond {
		u.asked, u.starters = now, u.starting()
	}
	return u.starters <= uint64(u.most*startingShare)
}

func (u *unfolding) give(c *unfoldingConn, now time.Time) {
	c.since, c.place = now, u.taken.PushBack(c)
}

func (u *unfolding) next(at *list.Element, now time.Time) {
	c := u.waiting.Remove(at).(*unfoldingConn)
	c.at = nil
	u.give(c, now)
	close(c.ready)
}

func (u *unfolding) serve(now time.Time) {
	for at := u.waiting.Front(); at != nil && u.free(now); at = u.waiting.Front() {
		u.next(at, now)
	}
}

func (u *unfolding) end(c *unfoldingConn) {
	if c.place == nil {
		return
	}
	u.taken.Remove(c.place)
	c.place = nil
	if u.waiting.Len() > 0 {
		u.serve(time.Now())
	}
}

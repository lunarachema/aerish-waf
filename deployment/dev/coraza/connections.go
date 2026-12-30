package main

// How many connections of visitors may be open at the same time.
//
// A connection without a request takes about 50 KB and may stay for two minutes, so one
// computer could fill the memory with them. conn_limit of a site does not help: it counts
// requests (connlimit.go). MAX_CONNECTIONS is the limit for the whole engine:
//   - from 80% of it on, those that have waited the longest for a request are closed, down to
//     5 seconds. A browser just opens another one;
//   - at 100% an address with more than 10% gets no new one. For the others one of its own goes,
//     and without such an address new ones are closed at once.
//
// So a school behind one address may have all places as long as nobody else needs them.
//
// WebSockets get no more than 90%, so pages can always be read. Past that a new one takes the
// place of one from an address with more than 10%, or is refused. Their visitor counts here even
// when he came through a proxy: otherwise one of them could take all places.
//
// A WebSocket counts like the others. One that waits takes about as much, 37 to 44 KB; after
// large messages TLS keeps more, up to 95 KB with TLS on both sides. So even if all of them
// were of that kind they would take half of the memory (relay.go).
//
// Behind a proxy a request can stay open as well: a stream of events, long polling, a slow body.
// Its connection belongs to the proxy, so requests are counted for their visitor too, and from 80%
// on he gets no new one while 10% of the places are his. Those that run go on.
//
// One connection of HTTP/2 can bring 128 requests. Each of them that waits for its origin or for its
// visitor costs about as much as a connection, so there may be as many, with the same share of 10%
// for one visitor from 80% on.
//
// Nothing else that is in use is ever cut: running requests, WebSockets, gRPC calls. Connections
// of trusted proxies are not closed either while they wait: the proxy may be sending a request
// on one at that moment, and its visitor would see an error.

import (
	"container/list"
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"sync"
	"syscall"
	"time"
)

const (
	connectionMemory   = 50 << 10 // of one that waits
	leastConnections   = 1000
	defaultConnections = 20000 // when nothing says how much memory there is
	shortestWait       = 5 * time.Second
)

// Why a connection was refused, for aerish_connections_refused_total.
const (
	tooManyConnections = "limit"
	tooManyOfAddress   = "address"
)

// errNoSocket answers a visitor whose WebSocket or request finds no place. It is counted there too.
var errNoSocket = &busyError{"connections", 5}

type connections struct {
	most    int // 0 = no limit
	trusted trustedProxies
	refused refusalCount

	mu       sync.Mutex
	ended    []net.Conn                   // to be closed by unlock
	open     map[net.Conn]*openConnection // by the socket under all layers
	waiting  list.List                    // of *openConnection: without a request, the longest first
	by       map[string]*addressConnections
	crowds   map[*addressConnections]bool // those with more than 10%, so never more than nine
	running  map[string]int               // requests that came through a proxy or over HTTP/2, by visitor
	streams  int                          // those over HTTP/2, which are in no list above
	sockets  int
	closed   int64 // while they waited
	replaced int64 // in use, of a crowd
	loggedAt time.Time
}

// addressConnections are those of one address, the newest last.
type addressConnections struct{ sockets, others list.List }

func (a *addressConnections) count() int { return a.sockets.Len() + a.others.Len() }

type openConnection struct {
	conn    net.Conn // the socket
	address string   // "" = a trusted proxy, or not known yet
	proxy   bool     // of a trusted proxy that may send requests of many visitors
	socket  bool     // a WebSocket
	state   http.ConnState
	since   time.Time
	at      *list.Element // in waiting; nil = not there
	place   *list.Element // in the list of its address; nil = it has none
}

func connectionsFromEnv(trusted trustedProxies) *connections {
	return newConnections(envLimit("MAX_CONNECTIONS", connectionsFor(memoryLimit(), openFiles())), trusted)
}

// connectionsFor computes the default: a quarter of the memory, and half of the files that
// may be open, because every request needs another connection to its origin. 0 = unknown.
func connectionsFor(memory, files int64) int {
	most := int64(defaultConnections)
	if memory > 0 {
		most = max(leastConnections, memory/4/connectionMemory)
	}
	if files > 0 {
		most = min(most, max(1, files/2))
	}
	return int(most)
}

func openFiles() int64 {
	var limit syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit) != nil || limit.Cur > 1<<30 {
		return 0
	}
	return int64(limit.Cur)
}

func newConnections(most int, trusted trustedProxies) *connections {
	return &connections{most: most, trusted: trusted, open: map[net.Conn]*openConnection{}, by: map[string]*addressConnections{}, crowds: map[*addressConnections]bool{}, running: map[string]int{}}
}

// changed is the ConnState of the servers for visitors. For a new connection it runs in the
// loop that accepts them, so it must not wait for anything.
func (c *connections) changed(conn net.Conn, state http.ConnState) {
	conn = socketOf(conn)
	c.mu.Lock()
	defer c.unlock()
	o := c.open[conn]
	switch {
	case state == http.StateNew:
		c.add(conn)
	case o == nil: // it was closed here
	case state == http.StateClosed:
		c.remove(o)
	default:
		c.enter(o, state)
	}
}

// admits says whether a visitor may have another WebSocket. It is asked before the answer 101,
// while he can still be told. address "" = nobody knows whose it is.
func (c *connections) admits(address string) bool {
	if c == nil || c.most <= 0 {
		return true
	}
	c.mu.Lock()
	defer c.unlock()
	if c.sockets < c.most-c.most/10 {
		return true
	}
	if a := c.by[address]; a != nil && a.sockets.Len() >= c.tenth() {
		c.refuse(tooManyOfAddress, address)
		return false
	}
	if c.crowd(true) == nil {
		c.refuse(tooManyConnections, "")
		return false
	}
	return true
}

// upgraded notes that conn is a WebSocket of address from now on.
func (c *connections) upgraded(conn net.Conn, address string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.unlock()
	o := c.open[socketOf(conn)]
	if o == nil {
		return
	}
	c.leave(o)
	if o.address == "" {
		o.address = address
	}
	o.socket = true
	c.sockets++
	c.join(o)
	if c.most > 0 && c.sockets > c.most-c.most/10 {
		c.replace(true)
	}
}

// begins counts a request that a proxy sent for visitor, or refuses it. Every true needs one finished.
func (c *connections) begins(visitor string) bool {
	c.mu.Lock()
	defer c.unlock()
	if c.scarce() && c.running[visitor] >= c.tenth() {
		c.refuse(tooManyOfAddress, visitor)
		return false
	}
	c.running[visitor]++
	return true
}

// stream counts a request over HTTP/2 that goes to its origin, or refuses it. There may be as many as
// connections, so 128 on each of them do not fill the memory. Every true needs one finished.
func (c *connections) stream(visitor string) bool {
	c.mu.Lock()
	defer c.unlock()
	switch {
	case c.most <= 0:
	case c.streams >= c.most:
		c.refuse(tooManyConnections, "")
		return false
	case c.streams >= c.most/5*4 && visitor != "" && c.running[visitor] >= c.tenth():
		c.refuse(tooManyOfAddress, visitor)
		return false
	}
	c.running[visitor]++
	c.streams++
	return true
}

func (c *connections) finished(visitor string, stream bool) {
	c.mu.Lock()
	defer c.unlock()
	if stream {
		c.streams--
	}
	if c.running[visitor]--; c.running[visitor] <= 0 {
		delete(c.running, visitor)
	}
}

// gone is for a connection that net/http no longer knows about, after an upgrade.
func (c *connections) gone(conn net.Conn) {
	c.mu.Lock()
	defer c.unlock()
	if o := c.open[socketOf(conn)]; o != nil {
		c.remove(o)
	}
}

// announced takes the address of the visitor from the header of the PROXY protocol, as soon as
// it was read: a connection that never sends a request has an owner too. conn is the one below.
func (c *connections) announced(conn net.Conn, visitor net.IP) {
	if matchNet(c.trusted.web, visitor) {
		return // HTTP of a proxy
	}
	address := addressKey(visitor)
	c.mu.Lock()
	defer c.unlock()
	o := c.open[conn]
	if o == nil {
		return
	}
	if len(c.open) >= c.most && c.most > 0 && c.tooMany(address) {
		c.refuse(tooManyOfAddress, address)
		c.remove(o)
		c.end(conn)
		return
	}
	o.proxy, o.address = false, address
	c.join(o)
	c.enter(o, o.state)
}

// socketOf returns the connection under TLS and our own layers.
func socketOf(conn net.Conn) net.Conn {
	for {
		switch c := conn.(type) {
		case *tls.Conn:
			conn = c.NetConn()
		case *openingConn:
			conn = c.Conn
		case *proxyConn:
			conn = c.Conn
		default:
			return conn
		}
	}
}

// The methods below need c.mu.

func (c *connections) end(conn net.Conn) { c.ended = append(c.ended, conn) }

// unlock closes what has to go. That may wait for whoever reads from it at that moment.
func (c *connections) unlock() {
	ended := c.ended
	c.ended = nil
	c.mu.Unlock()
	for _, conn := range ended {
		_ = conn.Close()
	}
}

// add counts a new connection, or closes it when there is no place. Others may have to go for it.
func (c *connections) add(conn net.Conn) {
	peer := addrIP(conn.RemoteAddr().String())
	o := &openConnection{conn: conn, state: http.StateNew}
	if matchNet(c.trusted.peers, peer) || matchNet(c.trusted.web, peer) {
		o.proxy = true
	} else {
		o.address = addressKey(peer)
	}
	if c.scarce() {
		for at := c.waiting.Front(); at != nil && len(c.open) >= c.most/5*4; at = c.waiting.Front() {
			old := at.Value.(*openConnection)
			if time.Since(old.since) < shortestWait {
				break
			}
			c.remove(old)
			c.closed++
			c.end(old.conn)
		}
		if len(c.open) >= c.most && c.tooMany(o.address) {
			c.refuse(tooManyOfAddress, o.address)
			c.end(conn)
			return
		}
		if len(c.open) >= c.most {
			c.replace(false)
		}
		if len(c.open) >= c.most {
			c.refuse(tooManyConnections, "")
			c.end(conn)
			return
		}
	}
	c.open[conn] = o
	c.join(o)
	c.enter(o, http.StateNew)
}

func (c *connections) scarce() bool { return c.most > 0 && len(c.open) >= c.most/5*4 }

func (c *connections) tenth() int { return max(1, c.most/10) }

func (c *connections) tooMany(address string) bool {
	a := c.by[address]
	return a != nil && a.count() >= c.tenth()
}

// crowd returns the address with the most connections, or WebSockets, if it has more than 10%.
func (c *connections) crowd(sockets bool) *addressConnections {
	var largest *addressConnections
	most := c.tenth()
	for a := range c.crowds {
		n := a.count()
		if sockets {
			n = a.sockets.Len()
		}
		if n > most {
			largest, most = a, n
		}
	}
	return largest
}

// replace gives up one connection of the largest crowd, if there is one: the newest WebSocket,
// because older ones may be from the time before the crowd, or else the newest of the others.
func (c *connections) replace(sockets bool) {
	a := c.crowd(sockets)
	if a == nil {
		return
	}
	last := a.sockets.Back()
	if last == nil {
		last = a.others.Back()
	}
	o := last.Value.(*openConnection)
	if c.say() {
		log.Printf("[aerish-coraza] %d connections are open (MAX_CONNECTIONS=%d), %d of them of %s: some of its own are closed for other visitors", len(c.open), c.most, a.count(), o.address)
	}
	c.remove(o)
	c.replaced++
	c.end(o.conn)
}

// join adds o to the connections of its address.
func (c *connections) join(o *openConnection) {
	if o.address == "" {
		return
	}
	a := c.by[o.address]
	if a == nil {
		a = &addressConnections{}
		c.by[o.address] = a
	}
	if o.socket {
		o.place = a.sockets.PushBack(o)
	} else {
		o.place = a.others.PushBack(o)
	}
	if c.most > 0 && a.count() > c.tenth() {
		c.crowds[a] = true
	}
}

func (c *connections) leave(o *openConnection) {
	if o.place == nil {
		return
	}
	a := c.by[o.address]
	if o.socket {
		a.sockets.Remove(o.place)
	} else {
		a.others.Remove(o.place)
	}
	o.place = nil
	if a.count() <= c.tenth() {
		delete(c.crowds, a)
	}
	if a.count() == 0 {
		delete(c.by, o.address)
	}
}

func (c *connections) enter(o *openConnection, state http.ConnState) {
	o.state = state
	if o.at != nil {
		c.waiting.Remove(o.at)
		o.at = nil
	}
	if !o.proxy && (state == http.StateNew || state == http.StateIdle) {
		o.since = time.Now()
		o.at = c.waiting.PushBack(o)
	}
}

func (c *connections) remove(o *openConnection) {
	delete(c.open, o.conn)
	c.leave(o)
	if o.socket {
		c.sockets--
	}
	if o.at != nil {
		c.waiting.Remove(o.at)
	}
}

// refuse counts, and says so once a minute: somebody may have to raise the limit.
func (c *connections) refuse(reason, address string) {
	c.refused.add(reason)
	if !c.say() {
		return
	}
	if reason == tooManyOfAddress {
		has := c.running[address]
		if a := c.by[address]; a != nil {
			has += a.count()
		}
		log.Printf("[aerish-coraza] %d connections are open and %d requests run over HTTP/2 (MAX_CONNECTIONS=%d for each), more of %s are refused: it has %d", len(c.open), c.streams, c.most, address, has)
		return
	}
	log.Printf("[aerish-coraza] %d connections are open, %d of them WebSockets, and %d requests run over HTTP/2. New ones are refused (MAX_CONNECTIONS=%d for each)", len(c.open), c.sockets, c.streams, c.most)
}

func (c *connections) say() bool {
	if time.Since(c.loggedAt) < time.Minute {
		return false
	}
	c.loggedAt = time.Now()
	return true
}

func (c *connections) writeMetrics(m *metricWriter) {
	c.mu.Lock()
	counts := map[http.ConnState]int{}
	for _, o := range c.open {
		counts[o.state]++
	}
	closed, replaced := c.closed, c.replaced
	c.mu.Unlock()
	m.metric("connections", "gauge", "Open connections of visitors: new (no request yet), active, idle, upgraded (WebSockets).")
	for _, s := range []struct {
		state http.ConnState
		name  string
	}{{http.StateNew, "new"}, {http.StateActive, "active"}, {http.StateIdle, "idle"}, {http.StateHijacked, "upgraded"}} {
		m.add(float64(counts[s.state]), "state", s.name)
	}
	m.metric("connections_limit", "gauge", "The most that may be open, 0 = no limit.")
	m.add(float64(c.most))
	m.metric("connections_refused_total", "counter", "New connections that were closed at once, and WebSockets and requests that were refused: too many altogether (limit) or of one address (address).")
	c.refused.write(m, tooManyConnections, tooManyOfAddress)
	m.metric("connections_idle_closed_total", "counter", "Connections that were closed while they waited for a request, to make room for others.")
	m.add(float64(closed))
	m.metric("connections_replaced_total", "counter", "Connections in use, first WebSockets, that were closed because their address had more than a tenth while others found no place.")
	m.add(float64(replaced))
}

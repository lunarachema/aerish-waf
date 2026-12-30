package main

// Listeners and graceful shutdown.

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// streamsPerConn is how many requests one HTTP/2 connection may have open. Go allows 250;
// browsers use up to 100, and a visitor who needs more opens another connection.
const streamsPerConn = 128

// The rules look at every cookie and every header one by one, so large headers are the
// cheapest way to keep a processor busy. Browsers send a few kilobytes; signed-in visitors
// of large platforms up to about 30.
const (
	defaultHeaderSize  = 64 << 10
	smallestHeaderSize = 8 << 10
	largestHeaderSize  = 1 << 20
)

// maxHeaderSize is how large the request line and headers may be together. A larger request
// gets 431 from net/http, before anything looks at it.
func maxHeaderSize() int {
	text := env("CLIENT_MAX_HEADER_SIZE", "")
	if text == "" {
		return defaultHeaderSize
	}
	if n, ok := parseBodySize(text); ok && n >= smallestHeaderSize && n <= largestHeaderSize {
		return int(n)
	}
	log.Printf("[aerish-coraza] CLIENT_MAX_HEADER_SIZE is %q, not a size between 8k and 1m. 64k is used.", text)
	return defaultHeaderSize
}

// dataServer is a server for visitors. The time limits for bodies and answers are in
// deadlines.go, because those of net/http count from the start of a request.
func (e *engine) dataServer(addr string) *http.Server {
	s := &http.Server{
		Addr:              addr,
		Handler:           e.publicHandler(),
		ReadHeaderTimeout: e.timeouts.header,
		IdleTimeout:       e.timeouts.keep,
		MaxHeaderBytes:    maxHeaderSize(),
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if o, ok := c.(*openingConn); ok {
				c = o.Conn
			}
			return withConn(ctx, c)
		},
		ConnState: e.conns.changed,
		HTTP2: &http.HTTP2Config{
			MaxConcurrentStreams: streamsPerConn,
			// A gRPC call may be silent for hours. A visitor who is gone does not answer this
			// ping, and his calls end.
			SendPingTimeout: e.timeouts.idle,
			PingTimeout:     15 * time.Second,
		},
		Protocols: new(http.Protocols),
	}
	s.Protocols.SetHTTP1(true)
	s.Protocols.SetHTTP2(true)
	s.Protocols.SetUnencryptedHTTP2(e.cleartextHTTP2())
	return s
}

// cleartextHTTP2 says whether the port without TLS also takes HTTP/2 (h2c), as gRPC clients
// without TLS and load balancers that end TLS need it. HTTP2_CLEARTEXT is on or off.
// Without it the answer is yes for an ingress controller, because the Gateway API demands
// it, and else no: a proxy in front that only knows HTTP/1.1 could be talked into passing
// on the first bytes of HTTP/2, and what follows on that connection it would not see.
//
// Only HTTP/2 from the first byte of a connection counts. "Upgrade: h2c" is never followed.
func (e *engine) cleartextHTTP2() bool {
	switch v := strings.ToLower(strings.TrimSpace(env("HTTP2_CLEARTEXT", ""))); v {
	case "on", "true", "1":
		return true
	case "":
		return e.ingress != nil
	case "off", "false", "0":
	default:
		log.Printf("[aerish-coraza] HTTP2_CLEARTEXT is %q, not on or off. HTTP/2 without TLS stays off.", v)
	}
	return false
}

// plainListener is for the port without TLS.
func (e *engine) plainListener(ln net.Listener) net.Listener {
	ln = e.proxyListener(ln)
	if e.cleartextHTTP2() {
		ln = &openingListener{ln, e.timeouts.header}
	}
	return ln
}

// proxyListener reads the PROXY protocol of trusted peers.
func (e *engine) proxyListener(ln net.Listener) net.Listener {
	l := proxyProtoListener(ln, e.trusted.peers, e.capacity.unfolds).(*proxyListener)
	l.heard = e.conns.announced
	return l
}

// openingListener limits the wait for the first bytes of a connection. To find out whether
// they are HTTP/2, net/http waits for them without any limit.
type openingListener struct {
	net.Listener
	limit time.Duration
}

func (l *openingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &openingConn{Conn: c, limit: l.limit}, nil
}

// openingBytes is the length of what an HTTP/2 connection begins with.
const openingBytes = len("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")

type openingConn struct {
	net.Conn
	limit time.Duration
	begun bool        // the clock runs
	seen  int         // bytes read
	over  atomic.Bool // enough was read, or net/http sets its own limits (HTTP/1.1)
}

func (c *openingConn) Read(p []byte) (int, error) {
	if c.over.Load() {
		return c.Conn.Read(p)
	}
	if !c.begun {
		c.begun = true
		_ = c.Conn.RemoteAddr() // reads the PROXY header first, which sets and clears a limit of its own
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.limit))
	}
	n, err := c.Conn.Read(p)
	if c.seen += n; c.seen >= openingBytes && !c.over.Swap(true) {
		_ = c.Conn.SetReadDeadline(time.Time{})
	}
	return n, err
}

func (c *openingConn) SetReadDeadline(t time.Time) error {
	c.over.Store(true)
	return c.Conn.SetReadDeadline(t)
}

func (c *openingConn) SetDeadline(t time.Time) error {
	c.over.Store(true)
	return c.Conn.SetDeadline(t)
}

// publicHandler picks out the few paths the WAF answers itself. It must not be a
// http.ServeMux: that redirects and re-encodes paths such as "/img/https://...".
func (e *engine) publicHandler() http.Handler {
	acme := e.acmeHandler()
	return e.withDeadlines(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e.draining.Load() {
			w.Header().Set("Connection", "close") // the next request goes to another node
		}
		if r.URL.Path == "" && r.Method != http.MethodConnect {
			r.URL.Path = "/" // "GET http://a.test HTTP/1.1"
		}
		switch {
		case !strings.HasPrefix(r.URL.Path, "/"):
			writeGatewayError(w, r, http.StatusBadRequest) // CONNECT, "OPTIONS *"
		case strings.HasPrefix(r.URL.Path, acmeChallengePrefix):
			acme.ServeHTTP(w, r) // Let's Encrypt must get through without any filter
		case r.URL.Path == "/healthz" && !e.current.Load().names(hostOnly(r.Host)):
			e.serveHealth(w, r) // a site's own /healthz belongs to its origin
		default:
			e.ServeHTTP(w, r)
		}
	}))
}

// serve blocks until the process is asked to stop.
func (e *engine) serve() {
	plain, secure := e.dataServer(":"+env("PORT", "8080")), e.dataServer(":"+env("TLS_PORT", "8443"))
	secure.TLSConfig = e.certs.config()
	control := e.controlServer(":" + env("HEALTH_PORT", "18081"))

	plainLn, secureLn := mustListen(plain.Addr), mustListen(secure.Addr)
	// The PROXY protocol header comes before the TLS ClientHello.
	secureLn = tls.NewListener(e.proxyListener(secureLn), secure.TLSConfig)

	run := func(name string, listen func() error, fatal bool) {
		if err := listen(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[aerish-coraza] %s listener stopped: %v", name, err)
			if fatal {
				os.Exit(1)
			}
		}
	}
	// Without the control port the engine still protects its sites.
	go run("control", control.ListenAndServe, false)
	go run("HTTPS", func() error { return secure.Serve(secureLn) }, true)
	go run("HTTP", func() error { return plain.Serve(e.plainListener(plainLn)) }, true)
	log.Printf("[aerish-coraza] engine %s: http%s + https%s, control%s (store=%s, default_policy=%s, engine_override=%q, OWASP CRS %s)",
		engineVersion(), plain.Addr, secure.Addr, control.Addr, e.sitesPath, e.defaultPolicy, e.engineOverride, crsVersion())

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	log.Printf("[aerish-coraza] received %s; draining for %s", <-stop, e.timeouts.drain)
	e.shutdown(plain, secure)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = control.Shutdown(ctx)
}

func mustListen(addr string) net.Listener {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	return ln
}

// shutdown first only reports "draining" on the control port and keeps serving, until
// load balancers have noticed. Then it stops accepting and lets open requests and
// WebSockets finish.
func (e *engine) shutdown(servers ...*http.Server) {
	e.draining.Store(true)
	time.Sleep(e.timeouts.drain)
	ctx, cancel := context.WithTimeout(context.Background(), e.timeouts.shutdown)
	defer cancel()
	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s.Shutdown(ctx) != nil {
				_ = s.Close()
			}
		}()
	}
	// A little earlier than the servers, so that a call still gets its status.
	e.upgrades.drain(e.timeouts.shutdown * 9 / 10)
	wg.Wait()
}

package main

// The reverse proxy to a site's origins: one attempt after the other until an origin
// answers, and a clear error page when none does. Which origin is next is decided in
// origins.go; what the origin is told about the visitor in origin_headers.go.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	originDefaultConnect  = 5 * time.Second
	originDefaultResponse = 60 * time.Second
	// originIdleTime is shorter than the 5 s after which Node.js and Apache close an idle
	// connection themselves. A POST sent into a closing connection is lost and cannot be
	// repeated safely, so the WAF closes first.
	originIdleTime    = 4 * time.Second
	originIdlePerHost = 128
	// Over HTTP/2 a server announces that it will close, so nothing is lost.
	originIdleHTTP2 = 60 * time.Second
	// A new TLS connection costs two round trips. A plain question without a body can be
	// asked again when its connection closes under it, so for those a few connections stay
	// open longer. Only a few: a PHP or Apache server has a process waiting on each.
	originPatientIdle  = 60 * time.Second
	originPatientConns = 16
	statusClientClosed = 499 // the visitor left before the answer (nginx convention)
)

// originOptions is a site's origin_options.
type originOptions struct {
	HostHeader      string `json:"host_header"`      // site | origin; missing = see hostHeader
	ResponseTimeout *int   `json:"response_timeout"` // seconds until the answer starts; 0 = none
	ConnectTimeout  int    `json:"connect_timeout"`  // seconds
	TLSVerify       *bool  `json:"tls_verify"`       // missing = true
	CAPem           string `json:"ca_pem"`           // trusted in addition to the public authorities
	CAOnly          bool   `json:"ca_only"`          // only ca_pem is trusted, not the public authorities
	ServerName      string `json:"server_name"`      // name in the origin's certificate; missing = site domain
}

func (o originOptions) responseTimeout() time.Duration {
	if o.ResponseTimeout == nil || *o.ResponseTimeout < 0 {
		return originDefaultResponse
	}
	return time.Duration(*o.ResponseTimeout) * time.Second
}

func (o originOptions) connectTimeout() time.Duration {
	if o.ConnectTimeout <= 0 {
		return originDefaultConnect
	}
	return time.Duration(o.ConnectTimeout) * time.Second
}

// siteProxy forwards the requests of one site.
type siteProxy struct {
	http.Handler
	pool *originPool
}

// buildReverseProxy checks the origin settings of a site and returns its proxy.
func buildReverseProxy(s site) (http.Handler, error) {
	if len(s.Routes) > 0 {
		return buildRoutedProxy(s)
	}
	return newSiteProxy(s)
}

func newSiteProxy(s site) (*siteProxy, error) {
	pool, err := newOriginPool(s)
	if err != nil {
		return nil, err
	}
	return pool.proxy(), nil
}

// proxy returns a new proxy to these origins. Several can share them.
func (p *originPool) proxy() *siteProxy {
	return &siteProxy{pool: p, Handler: &httputil.ReverseProxy{
		BufferPool: copyBuffers, Rewrite: p.rewrite, Transport: p, ErrorHandler: originFailed, ModifyResponse: originAnswered,
	}}
}

// copyBuffers lends the 32 KB through which an answer is copied. It is safe because nothing
// that writes an answer keeps the bytes after Write has returned.
var copyBuffers = &bufferPool{sync.Pool{New: func() any { b := make([]byte, copyBuffer); return &b }}}

const copyBuffer = 32 << 10

type bufferPool struct{ sync.Pool }

func (p *bufferPool) Get() []byte  { return *p.Pool.Get().(*[]byte) }
func (p *bufferPool) Put(b []byte) { p.Pool.Put(&b) }

func originAnswered(res *http.Response) error {
	if q := reqFrom(res.Request.Context()); q != nil {
		if res.StatusCode == http.StatusSwitchingProtocols && !q.conns.admits(q.holder) {
			return errNoSocket
		}
		q.fromOrigin = true
		setStickyCookie(res, q)
		return q.socket.opened(res)
	}
	return nil
}

func originTransport(domain string, o originOptions) (*http.Transport, error) {
	tlsCfg, err := originTLSConfig(domain, o)
	if err != nil {
		return nil, err
	}
	return &http.Transport{
		// Proxy stays unset: HTTP_PROXY in the container is meant for updates, not for origins.
		DialContext:           originDial(o.connectTimeout()),
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   o.connectTimeout(),
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   originIdlePerHost,
		IdleConnTimeout:       originIdleTime,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true, // pass on what the visitor asked for and the origin sent
	}, nil
}

// patientOnly returns the transport that keeps its connections open for originPatientIdle.
func patientOnly(t *http.Transport) *http.Transport {
	t = t.Clone()
	t.IdleConnTimeout, t.MaxIdleConnsPerHost = originPatientIdle, originPatientConns
	return t
}

// patientTransport returns the patient transport while few questions are open, else the
// ordinary one, which has room for many connections. Call done when the answer has started.
func (p *originPool) patientTransport() (t *http.Transport, done func()) {
	if p.patientUsed.Add(1) > originPatientConns {
		p.patientUsed.Add(-1)
		return p.transport, func() {}
	}
	return p.patient, func() { p.patientUsed.Add(-1) }
}

// http2Only returns the transport for origins that must speak HTTP/2 from the first byte
// (h2c), or agree on it in the TLS handshake (h2). There are no pings: servers of gRPC
// refuse callers who send more than a few without a message. TCP finds dead peers.
func http2Only(t *http.Transport) *http.Transport {
	h2 := t.Clone()
	h2.IdleConnTimeout = originIdleHTTP2
	h2.Protocols = new(http.Protocols)
	h2.Protocols.SetHTTP2(true)
	h2.Protocols.SetUnencryptedHTTP2(true)
	h2.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.NegotiatedProtocol != "h2" {
			return errors.New("the origin does not offer HTTP/2 in its TLS handshake (ALPN h2)")
		}
		return nil
	}
	return h2
}

// originTLSConfig verifies https origins against the site's name, because origins are
// usually reached by address or by an internal name.
func originTLSConfig(domain string, o originOptions) (*tls.Config, error) {
	// The cache belongs to one site, so a session never carries over to another one.
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: strings.TrimSpace(o.ServerName), ClientSessionCache: tls.NewLRUClientSessionCache(32)}
	if cfg.ServerName == "" {
		cfg.ServerName = domain
	}
	if o.TLSVerify != nil && !*o.TLSVerify {
		cfg.InsecureSkipVerify = true
	}
	if strings.TrimSpace(o.CAPem) == "" {
		if o.CAOnly {
			return nil, errors.New("origin_options.ca_only needs the authority in ca_pem")
		}
		return cfg, nil
	}
	roots, err := x509.SystemCertPool()
	if err != nil || o.CAOnly {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM([]byte(o.CAPem)) {
		return nil, errors.New("origin_options.ca_pem contains no certificate")
	}
	cfg.RootCAs = roots
	return cfg, nil
}

// ---- One request ---------------------------------------------------------------

var errOriginTimeout = errors.New("no answer within the response timeout")

// clientFault is an error the visitor's request caused; the origin is not to blame.
type clientFault struct {
	status int
	err    error
}

func (c *clientFault) Error() string { return c.err.Error() }
func (c *clientFault) Unwrap() error { return c.err }

// errOriginsAway: the others who wait for an answer to their attempt to connect are enough.
var errOriginsAway = errors.New("no origin can be connected to")

// RoundTrip sends a request to an origin and, when that fails in a way that is safe to
// repeat, to the next one. At most two origins get to see it: an address that makes the
// application crash must not take down all of them.
func (p *originPool) RoundTrip(req *http.Request) (*http.Response, error) {
	p.start()
	var body *clientBody
	if req.Body != nil && req.Body != http.NoBody {
		q := reqFrom(req.Context())
		body = &clientBody{rc: req.Body, breakable: q != nil && q.http2}
	}
	v := &visit{}
	q := reqFrom(req.Context())
	if q != nil {
		v.visitor = q.ip
		if p.sticky {
			v.marks, v.secret = q.sticky.now, q.markSecret()
		}
	}
	err := errOriginsAway
	for {
		o := p.pick(v)
		if o == nil {
			return nil, err
		}
		a := &originAttempt{pool: p, origin: o, body: body}
		start := time.Now()
		var res *http.Response
		if res, err = a.send(req); err == nil {
			p.answered(o, v, res.StatusCode)
			if p.sticky && q != nil {
				p.bind(q, o)
			}
			return res, nil
		}
		if fault := a.clientFault(req, err); fault != nil {
			p.abandoned(o, v)
			return nil, fault
		}
		p.failed(o, v, !a.connected.Load(), time.Since(start), err)
		v.tried = append(v.tried, o)
		if a.connected.Load() {
			v.received++
		}
		if v.received == 2 || !a.mayRepeat(req, err) {
			return nil, err
		}
	}
}

// originAttempt is one try of one request on one origin.
type originAttempt struct {
	pool   *originPool
	origin *originServer
	body   *clientBody // nil = no body

	conn      net.Conn    // the one it was sent on; nil = HTTP/2
	asked     atomic.Bool // the transport accepted the request and looked for a connection
	connected atomic.Bool // it got one, so the origin may have received something
}

func (a *originAttempt) send(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(req.Context())
	wait := &answerTimer{limit: a.pool.responseTimeout, expire: func() { cancel(errOriginTimeout) }}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { a.asked.Store(true); a.connected.Store(false); wait.pause() },
		GotConn: func(got httptrace.GotConnInfo) { a.conn = got.Conn; a.connected.Store(true); wait.run() },
	})
	out := req.WithContext(ctx)
	u := *req.URL
	u.Scheme, u.Host = a.origin.urlScheme(), a.origin.addr
	out.URL = &u
	if a.origin.onlyHTTP2() && len(out.Header["Upgrade"]) > 0 {
		// HTTP/2 has no upgrade; the transport would refuse the request.
		out.Header = out.Header.Clone()
		removeUpgrade(out.Header)
	}
	out.Host = a.pool.hostHeader(a.origin, req.Host)
	if a.body != nil {
		out.Body = &attemptBody{clientBody: a.body, wait: wait}
	}
	transport, done := a.pool.transportFor(a.origin), func() {}
	if a.body == nil && a.origin.scheme == "https" && (req.Method == http.MethodGet || req.Method == http.MethodHead) {
		transport, done = a.pool.patientTransport()
	}
	res, err := transport.RoundTrip(out)
	done()
	if wait.finish() {
		if res != nil {
			_ = res.Body.Close()
		}
		return nil, errOriginTimeout
	}
	if err != nil {
		cancel(err)
		return nil, err
	}
	if socket, ok := res.Body.(io.ReadWriteCloser); ok && res.StatusCode == http.StatusSwitchingProtocols && a.conn != nil {
		res.Body = &originSocket{ReadWriteCloser: socket, conn: a.conn, buffers: reqFrom(req.Context()).relays()}
	}
	// ctx ends with the visitor's request: cancelling it here would cut the answer off.
	return res, nil
}

// clientFault returns the error when the visitor caused it: gone, broken body, or a
// request that cannot be sent at all.
func (a *originAttempt) clientFault(req *http.Request, err error) error {
	// First this: a read that timed out also ends the request's context.
	if a.body != nil && errors.Is(a.body.failure(), errClientStalled) {
		return &clientFault{status: http.StatusRequestTimeout, err: errClientStalled}
	}
	if left := req.Context().Err(); left != nil {
		if errors.Is(context.Cause(req.Context()), errShuttingDown) {
			return &clientFault{status: http.StatusServiceUnavailable, err: errShuttingDown}
		}
		return &clientFault{status: statusClientClosed, err: left}
	}
	if a.body != nil {
		if bad := a.body.failure(); bad != nil {
			var attack attackInBody
			if errors.As(bad, &attack) {
				return &clientFault{status: attack.status, err: bad}
			}
			var tooBig *http.MaxBytesError
			if errors.Is(bad, errBodyTooLarge) || errors.As(bad, &tooBig) {
				return &clientFault{status: http.StatusRequestEntityTooLarge, err: bad}
			}
			if errors.Is(bad, errBugInReader) {
				return &clientFault{status: http.StatusInternalServerError, err: bad} // ours, but not the origin's
			}
			return &clientFault{status: http.StatusBadRequest, err: bad}
		}
	}
	// The second is an error of net/http without a name: an HTTP/2 origin says how large the
	// headers may be that it takes.
	if !a.asked.Load() || strings.Contains(err.Error(), "request header list larger than") {
		return &clientFault{status: http.StatusBadRequest, err: err}
	}
	return nil
}

// mayRepeat says whether another origin can be tried without the risk that something is
// done twice: nothing was sent yet, or it was a plain question without a body.
func (a *originAttempt) mayRepeat(req *http.Request, err error) bool {
	if a.body != nil && a.body.touched.Load() {
		return false
	}
	if !a.connected.Load() {
		return true
	}
	if a.body != nil || errors.Is(err, errOriginTimeout) {
		return false // a slow question would only make the next origin slow as well
	}
	return req.Method == http.MethodGet || req.Method == http.MethodHead || req.Method == http.MethodOptions
}

// clientBody is the visitor's request body, shared by all attempts of a request. It
// remembers whether it was read and whether reading failed.
type clientBody struct {
	rc io.ReadCloser
	// breakable: Close ends a Read that is waiting. In HTTP/1 it would wait as well.
	breakable bool
	touched   atomic.Bool
	mu        sync.Mutex
	err       error
}

func (b *clientBody) failure() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

// attemptBody lends the body to one attempt. The time spent waiting for the visitor's
// upload is not the origin's.
type attemptBody struct {
	*clientBody
	wait   *answerTimer
	closed atomic.Bool
}

var errAttemptOver = errors.New("the attempt that read this body is over")

func (b *attemptBody) Read(p []byte) (int, error) {
	b.touched.Store(true)
	if b.closed.Load() {
		return 0, errAttemptOver
	}
	b.wait.pause()
	n, err := b.rc.Read(p)
	b.wait.run()
	if err != nil && err != io.EOF {
		if b.closed.Load() {
			return n, errAttemptOver // our doing, not the visitor's
		}
		b.mu.Lock()
		b.err = err
		b.mu.Unlock()
	}
	return n, err
}

// Close keeps a body that nobody has read: the transport closes it after a failed
// connection, but the next attempt still needs it. Once it was read there is no next
// attempt. Then the transport may be waiting for a visitor who has nothing to send, with
// an origin that is gone, and only the end of the body frees it.
func (b *attemptBody) Close() error {
	b.closed.Store(true)
	if b.breakable && b.touched.Load() {
		return b.rc.Close()
	}
	return nil
}

// answerTimer calls expire when it ran for limit in one piece before finish.
type answerTimer struct {
	limit  time.Duration // 0 = never
	expire func()

	mu      sync.Mutex
	timer   *time.Timer
	done    bool
	expired bool
}

func (t *answerTimer) run() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done || t.limit <= 0 {
		return
	}
	if t.timer != nil {
		t.timer.Reset(t.limit)
		return
	}
	t.timer = time.AfterFunc(t.limit, func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		if !t.done {
			t.expired = true
			t.expire()
		}
	})
}

func (t *answerTimer) pause() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.timer != nil {
		t.timer.Stop()
	}
}

// finish ends the timer and reports whether it had expired.
func (t *answerTimer) finish() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.done = true
	if t.timer != nil {
		t.timer.Stop()
	}
	return t.expired
}

// originFailed answers the visitor when no origin did.
func originFailed(w http.ResponseWriter, r *http.Request, err error) {
	var fault *clientFault
	var netErr net.Error
	var attack attackInBody
	var busy *busyError
	switch {
	case errors.As(err, &busy):
		if busy == errNoSocket {
			w.Header().Set("Connection", "close") // his connection is what there are too many of
		}
		writeBusy(w, r, busy)
	case errors.As(err, &attack):
		writeBlock(w, r, attack.status)
	case errors.As(err, &fault) && fault.status == statusClientClosed:
		w.WriteHeader(statusClientClosed) // nobody reads this; it is for the log
	case errors.As(err, &fault):
		writeGatewayError(w, r, fault.status)
	case errors.Is(err, errOriginsAway):
		writeGatewayError(w, r, http.StatusServiceUnavailable)
	case errors.Is(err, errOriginTimeout), errors.As(err, &netErr) && netErr.Timeout():
		writeGatewayError(w, r, http.StatusGatewayTimeout)
	default:
		writeGatewayError(w, r, http.StatusBadGateway)
	}
}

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
	originIdleHTTP2    = 60 * time.Second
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
	return &siteProxy{pool: pool, Handler: &httputil.ReverseProxy{
		Rewrite: pool.rewrite, Transport: pool, ErrorHandler: originFailed, ModifyResponse: originAnswered,
	}}, nil
}

func originAnswered(res *http.Response) error {
	if q := reqFrom(res.Request.Context()); q != nil {
		q.fromOrigin = true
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
		DialContext:           (&net.Dialer{Timeout: o.connectTimeout(), KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   o.connectTimeout(),
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   originIdlePerHost,
		IdleConnTimeout:       originIdleTime,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true, // pass on what the visitor asked for and the origin sent
	}, nil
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
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: strings.TrimSpace(o.ServerName)}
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

// RoundTrip sends a request to an origin and, when that fails in a way that is safe to
// repeat, to the next one.
func (p *originPool) RoundTrip(req *http.Request) (*http.Response, error) {
	p.start()
	var body *clientBody
	if req.Body != nil && req.Body != http.NoBody {
		q := reqFrom(req.Context())
		body = &clientBody{rc: req.Body, breakable: q != nil && q.http2}
	}
	var tried []*originServer
	for {
		o := p.pick(tried)
		a := &originAttempt{pool: p, origin: o, body: body}
		res, err := a.send(req)
		if err == nil {
			p.answered(o)
			return res, nil
		}
		if fault := a.clientFault(req, err); fault != nil {
			return nil, fault
		}
		p.failed(o, !a.connected.Load(), err)
		tried = append(tried, o)
		if len(tried) == len(p.origins) || !a.mayRepeat(req, err) {
			return nil, err
		}
	}
}

// originAttempt is one try of one request on one origin.
type originAttempt struct {
	pool   *originPool
	origin *originServer
	body   *clientBody // nil = no body

	asked     atomic.Bool // the transport accepted the request and looked for a connection
	connected atomic.Bool // it got one, so the origin may have received something
}

func (a *originAttempt) send(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancelCause(req.Context())
	wait := &answerTimer{limit: a.pool.responseTimeout, expire: func() { cancel(errOriginTimeout) }}
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn: func(string) { a.asked.Store(true); a.connected.Store(false); wait.pause() },
		GotConn: func(httptrace.GotConnInfo) { a.connected.Store(true); wait.run() },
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
	res, err := a.pool.transportFor(a.origin).RoundTrip(out)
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
	switch {
	case errors.As(err, &attack):
		writeBlock(w, r, attack.status)
	case errors.As(err, &fault) && fault.status == statusClientClosed:
		w.WriteHeader(statusClientClosed) // nobody reads this; it is for the log
	case errors.As(err, &fault):
		writeGatewayError(w, r, fault.status)
	case errors.Is(err, errOriginTimeout), errors.As(err, &netErr) && netErr.Timeout():
		writeGatewayError(w, r, http.StatusGatewayTimeout)
	default:
		writeGatewayError(w, r, http.StatusBadGateway)
	}
}

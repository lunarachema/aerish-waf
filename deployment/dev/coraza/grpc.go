package main

// gRPC: calls are HTTP/2 streams that can stay open and talk in both directions, with the
// result in the trailers.
//
// A request counts as a call only on a route that its owner declared as gRPC. On such a
// route the limits of a request body are limits of one message: a stream may last for days
// and carry any amount, but every message must arrive in time and must not be too large.
// What the messages contain is checked in grpc_message.go.
//
// Whoever calls gets the refusals of the WAF as a gRPC status, because the libraries cannot
// show a page. Events and statistics keep the HTTP status that the refusal really has.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Status codes of gRPC (doc/statuscodes.md of the project).
const (
	grpcCancelled          = 1
	grpcUnknown            = 2
	grpcDeadlineExceeded   = 4
	grpcPermissionDenied   = 7
	grpcResourceExhausted  = 8
	grpcFailedPrecondition = 9
	grpcUnimplemented      = 12
	grpcInternal           = 13
	grpcUnavailable        = 14
	grpcUnauthenticated    = 16
)

// grpcRoute reports whether r goes to a route that its owner declared as gRPC. The
// Content-Type alone must never be enough: a visitor writes that.
func (sh *siteHandler) grpcRoute(r *http.Request) bool {
	rp, ok := sh.proxy.(*routedProxy)
	if !ok {
		return false
	}
	cr := rp.find(r)
	return cr != nil && cr.grpc
}

// grpcCall reports whether r is a call on such a route. Everything else on the route, also
// grpc-web, is an ordinary request.
func (sh *siteHandler) grpcCall(r *http.Request) bool { return saysGRPC(r) && sh.grpcRoute(r) }

// onGRPCRoute is grpcRoute for code that only has the request.
func onGRPCRoute(r *http.Request) bool {
	q := reqFrom(r.Context())
	return q != nil && q.site != nil && q.site.grpcRoute(r)
}

// grpcType does not match application/grpc-web, which has other rules.
var grpcType = regexp.MustCompile(`(?i)^application/grpc(\+[a-z0-9.-]+)?\s*(;|$)`)

func saysGRPC(r *http.Request) bool {
	types := r.Header["Content-Type"]
	return r.Method == http.MethodPost && len(types) == 1 && grpcType.MatchString(types[0])
}

// ---- One call --------------------------------------------------------------------------

// errShuttingDown ends the calls that are still open when the engine stops.
var errShuttingDown = errors.New("the WAF is shutting down")

// startCall prepares the body of a call and registers it for the shutdown. done must be
// called when the call is over.
func (e *engine) startCall(r *http.Request, q *reqInfo) (out *http.Request, done func()) {
	q.grpc = true
	ctx, cancel := context.WithCancelCause(r.Context())
	r = r.WithContext(ctx)
	if r.Body != nil && r.Body != http.NoBody {
		frames := &grpcFrames{ReadCloser: r.Body, limit: q.site.bodyLimit, tooLarge: &q.tooLarge}
		r.Body = frames
		if body, _ := ctx.Value(deadlineKey{}).(*deadlineBody); body != nil && r.ProtoMajor >= 2 {
			body.mayWait = frames.between
		}
	}
	call := &openCall{q: q, cancel: cancel}
	if r.ProtoMajor >= 2 {
		call.body = r.Body
	}
	e.upgrades.addCall(call)
	return r, func() {
		e.upgrades.remove(call)
		cancel(nil)
	}
}

type openCall struct {
	q      *reqInfo
	cancel context.CancelCauseFunc
	body   io.Closer // nil for HTTP/1, where closing would wait for the visitor
}

// Close is for the shutdown.
func (c *openCall) Close() error {
	c.q.breakCall(http.StatusServiceUnavailable)
	c.cancel(errShuttingDown)
	if c.body == nil {
		return nil
	}
	return c.body.Close() // the transport may be waiting there, and then it does not see cancel
}

// breakCall notes why a call ends in the middle. The first reason counts.
func (q *reqInfo) breakCall(status int) { q.broken.CompareAndSwap(0, int32(status)) }

// grpcFrames follows the messages while a body is read. Each has five bytes in front: the
// first says whether it is compressed, the others how long it is.
type grpcFrames struct {
	io.ReadCloser
	limit    int64 // of one message, 0 = any size
	tooLarge *atomic.Bool

	head [grpcHead]byte
	have int   // bytes of head so far
	left int64 // of the message
	err  error
}

const grpcHead = 5

func (f *grpcFrames) Read(p []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	n, err := f.ReadCloser.Read(p)
	for rest := p[:n]; len(rest) > 0; {
		if f.left > 0 {
			k := min(f.left, int64(len(rest)))
			f.left -= k
			rest = rest[k:]
			continue
		}
		k := copy(f.head[f.have:], rest)
		f.have += k
		rest = rest[k:]
		if f.have < grpcHead {
			break
		}
		f.have, f.left = 0, int64(binary.BigEndian.Uint32(f.head[1:]))
		if f.limit > 0 && f.left > f.limit {
			f.tooLarge.Store(true)
			f.err = errBodyTooLarge
			return 0, f.err
		}
	}
	return n, err
}

// between reports that no message has begun. A caller may be silent there for as long as
// it wants. In the middle of a message it has to go on sending.
func (f *grpcFrames) between() bool { return f.have == 0 && f.left == 0 }

// ---- Answers of the WAF ----------------------------------------------------------------

// answerCall lets the refusals and error pages of the WAF arrive as a gRPC status when the
// caller speaks gRPC over HTTP/2. This decides only what an answer looks like, so what the
// visitor says is enough. It sits below everything that counts and records, which
// therefore sees the real status. Call end with defer.
func answerCall(w http.ResponseWriter, r *http.Request, q *reqInfo) (out http.ResponseWriter, a *grpcAnswer) {
	if r.ProtoMajor < 2 || !saysGRPC(r) {
		return w, nil
	}
	a = &grpcAnswer{ResponseWriter: w, q: q}
	return a, a
}

type grpcAnswer struct {
	http.ResponseWriter
	q *reqInfo

	mu       sync.Mutex // the proxy flushes from a timer
	started  bool
	replaced bool // a page of ours became a status; its text is dropped
}

func (a *grpcAnswer) WriteHeader(code int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.writeHeader(code)
}

func (a *grpcAnswer) writeHeader(code int) {
	if a.started || code < 200 {
		a.ResponseWriter.WriteHeader(code)
		return
	}
	a.started = true
	if code >= 300 && (!a.q.fromOrigin || a.q.ownPage) {
		a.replace(code)
		return
	}
	a.ResponseWriter.WriteHeader(code)
}

// replace sends the status without a body ("Trailers-Only").
func (a *grpcAnswer) replace(code int) {
	a.replaced = true
	status, message := a.q.grpcStatus(code, a.Header().Get("X-Aerish-Challenge") != "")
	h := a.Header()
	for name := range h {
		if name != "Connection" && name != "Retry-After" && !strings.HasPrefix(name, "X-Aerish-") {
			delete(h, name) // about the page
		}
	}
	h.Set("Content-Type", "application/grpc")
	h.Set("Cache-Control", "no-store")
	h.Set("Grpc-Status", strconv.Itoa(status))
	h.Set("Grpc-Message", grpcMessage(message))
	a.ResponseWriter.WriteHeader(http.StatusOK)
}

func (a *grpcAnswer) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.started {
		a.writeHeader(http.StatusOK)
	}
	if a.replaced {
		return len(p), nil
	}
	return a.ResponseWriter.Write(p)
}

func (a *grpcAnswer) Flush() { _ = a.FlushError() }

func (a *grpcAnswer) FlushError() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.started {
		a.writeHeader(http.StatusOK)
	}
	if a.replaced {
		return nil // the status has to be in the last frame, which the end of the handler sends
	}
	return http.NewResponseController(a.ResponseWriter).Flush()
}

func (a *grpcAnswer) Unwrap() http.ResponseWriter { return a.ResponseWriter }

// end finishes a call that broke off with a status that says why. Cutting the stream, as
// for other answers, would leave the caller with "internal error". A status that is not OK
// can never be mistaken for a complete answer.
func (a *grpcAnswer) end() {
	if a == nil {
		return
	}
	p := recover()
	if p == nil {
		return
	}
	if p != http.ErrAbortHandler {
		panic(p)
	}
	code := int(a.q.broken.Load())
	switch {
	case code != 0:
	case a.q.tooLarge.Load():
		code = http.StatusRequestEntityTooLarge
	default:
		code = http.StatusBadGateway
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.started {
		a.started = true
		a.replace(code)
		return
	}
	if a.replaced {
		return
	}
	if !grpcType.MatchString(a.Header().Get("Content-Type")) {
		panic(p) // the application answered with something else
	}
	status, message := a.q.grpcStatus(code, false)
	h := a.Header()
	h.Set(http.TrailerPrefix+"Grpc-Status", strconv.Itoa(status))
	h.Set(http.TrailerPrefix+"Grpc-Message", grpcMessage(message))
}

// grpcStatus translates an HTTP status of the WAF. The words are for a developer who reads
// a log; like the pages they do not say which rule was hit.
func (q *reqInfo) grpcStatus(code int, needsBrowser bool) (status int, message string) {
	switch code {
	case http.StatusUnauthorized:
		status, message = grpcUnauthenticated, "This service needs a sign-in."
	case http.StatusForbidden:
		status, message = grpcPermissionDenied, "The security system of this site refused this call."
		if needsBrowser {
			message = "This site asks for a browser check, which a program cannot pass."
		}
	case http.StatusNotFound:
		status, message = grpcUnimplemented, "There is no such service here."
	case http.StatusMethodNotAllowed:
		status, message = grpcUnimplemented, "This service does not accept this method."
	case http.StatusRequestTimeout:
		status, message = grpcDeadlineExceeded, "The caller stopped in the middle of a message."
	case http.StatusRequestEntityTooLarge:
		status, message = grpcResourceExhausted, "The message is larger than this site accepts."
	case http.StatusTooManyRequests:
		status, message = grpcResourceExhausted, "Too many calls. Try again later."
	case http.StatusMisdirectedRequest:
		status, message = grpcUnavailable, "This connection was made for another site. Open a new one."
	case http.StatusBadRequest:
		status, message = grpcInternal, "The server could not read this call."
	case statusClientClosed:
		status, message = grpcCancelled, "The caller left."
	case http.StatusBadGateway:
		status, message = grpcUnavailable, "The application cannot be reached or broke the connection."
	case http.StatusServiceUnavailable:
		status, message = grpcUnavailable, "The service is not available right now."
	case http.StatusGatewayTimeout:
		status, message = grpcUnavailable, "The application did not answer in time."
	case http.StatusInternalServerError:
		status, message = grpcInternal, "The call could not be processed."
	default:
		status, message = grpcUnknown, "The server answered with HTTP status "+strconv.Itoa(code)+"."
		if code < 400 {
			status, message = grpcFailedPrecondition, "This service was asked at an address that only redirects, for example over HTTP in place of HTTPS."
		}
	}
	return status, message + " Reference: " + q.id
}

// grpcMessage writes a text as grpc-message wants it: ASCII, everything else as %XX.
func grpcMessage(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < ' ' || c > '~' || c == '%' {
			fmt.Fprintf(&b, "%%%02X", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

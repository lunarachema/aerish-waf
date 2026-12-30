package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- A small gRPC server and client over net/http ----------------------------------------

func grpcFrame(message []byte) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(message))), message...)
}

func grpcReadFrame(r io.Reader) ([]byte, error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(head[1:])
	if size > 64<<20 { // no message of a test: the four letters of an answer in HTML would ask for a gigabyte
		return nil, fmt.Errorf("a message of %d bytes", size)
	}
	b := make([]byte, size)
	_, err := io.ReadFull(r, b)
	return b, err
}

// grpcText is a message with one text in field number.
func grpcText(number int, text string) []byte {
	return grpcBytes(number, []byte(text))
}

func grpcBytes(number int, content []byte) []byte {
	b := binary.AppendUvarint(nil, uint64(number)<<3|2)
	return append(binary.AppendUvarint(b, uint64(len(content))), content...)
}

// grpcApp is the application. It counts calls and remembers the messages it got.
type grpcApp struct {
	calls    atomic.Int32
	mu       sync.Mutex
	messages []string
	header   http.Header
	host     string
	proto    string
	ended    chan error // of /Quiet: the reason why the call ended
}

// asked is what came with the newest call. A call the engine cut off may still run in here.
func (a *grpcApp) asked() (header http.Header, proto string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.header, a.proto
}

func (a *grpcApp) got() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.messages...)
}

func (a *grpcApp) read(r *http.Request) ([]byte, error) {
	m, err := grpcReadFrame(r.Body)
	if err == nil {
		a.mu.Lock()
		a.messages = append(a.messages, string(m))
		a.mu.Unlock()
	}
	return m, err
}

func (a *grpcApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.calls.Add(1)
	a.mu.Lock()
	a.header, a.host, a.proto = r.Header.Clone(), r.Host, r.Proto
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/grpc")
	rc := http.NewResponseController(w)
	send := func(m []byte) { _, _ = w.Write(grpcFrame(m)); _ = rc.Flush() }
	status := func(code int) {
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", strconv.Itoa(code))
		w.Header().Set(http.TrailerPrefix+"X-App-Trailer", "yes")
	}
	switch r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:] {
	case "Unary":
		m, err := a.read(r)
		if err != nil {
			return
		}
		send(m)
		status(0)
	case "Missing": // Trailers-Only
		w.Header().Set("Grpc-Status", "5")
		w.Header().Set("Grpc-Message", "no such thing")
	case "List":
		_, _ = a.read(r)
		for i := range 5 {
			send([]byte("item " + strconv.Itoa(i)))
		}
		status(0)
	case "Chat":
		_ = rc.EnableFullDuplex()
		_ = rc.Flush() // the application speaks first
		for {
			m, err := a.read(r)
			if err != nil {
				if err == io.EOF {
					status(0)
				}
				return
			}
			send(m)
		}
	case "Sum":
		n := 0
		for {
			m, err := a.read(r)
			if err != nil {
				break
			}
			n += len(m)
		}
		send([]byte(strconv.Itoa(n)))
		status(0)
	case "Quiet": // answers once and then has nothing to say
		_ = rc.Flush()
		_, _ = a.read(r)
		send([]byte("subscribed"))
		<-r.Context().Done()
		if a.ended != nil {
			a.ended <- r.Context().Err()
		}
	case "Crash":
		_, _ = a.read(r)
		panic(http.ErrAbortHandler)
	case "Half": // breaks after the first message of the answer
		_, _ = a.read(r)
		send([]byte("one"))
		time.Sleep(50 * time.Millisecond)
		panic(http.ErrAbortHandler)
	case "Hang":
		<-r.Context().Done()
	case "Html":
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "<h1>busy</h1>")
	default:
		w.Header().Set("Content-Type", "text/plain")
		b, _ := io.ReadAll(r.Body)
		_, _ = fmt.Fprintf(w, "%s %s %d", r.Method, r.Header.Get("Content-Type"), len(b))
	}
}

func grpcServe(t *testing.T, ln net.Listener, h http.Handler) *http.Server {
	srv := &http.Server{Handler: h, Protocols: new(http.Protocols), ErrorLog: log.New(io.Discard, "", 0)}
	srv.Protocols.SetUnencryptedHTTP2(true)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func grpcOrigin(t *testing.T, h http.Handler) (origin, *http.Server) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return origin{Scheme: "h2c", Addr: ln.Addr().String()}, grpcServe(t, ln, h)
}

type grpcLab struct {
	*originLab
	client *http.Client // HTTP/2 without TLS
	logs   string
}

// startGRPCLab serves one site a.test with the route "/" to origins, declared as gRPC.
func startGRPCLab(t *testing.T, s site, origins ...origin) *grpcLab {
	t.Helper()
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	t.Setenv("HTTP2_CLEARTEXT", "on")
	if s.Domain == "" {
		s.Domain = "a.test"
	}
	if len(s.Routes) == 0 {
		s.Routes = []siteRoute{{Path: "/", Origins: origins, GRPC: true}}
	}
	lab := &grpcLab{originLab: startOriginLab(t, s), logs: logs}
	lab.http = lab.serve(lab.e.dataServer(""), lab.e.plainListener)
	tr := &http.Transport{Protocols: new(http.Protocols), DisableCompression: true}
	tr.Protocols.SetUnencryptedHTTP2(true)
	t.Cleanup(tr.CloseIdleConnections)
	lab.client = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return lab
}

type grpcStream struct {
	t    *testing.T
	in   *io.PipeWriter
	res  *http.Response
	stop context.CancelFunc
}

func (l *grpcLab) request(ctx context.Context, path string, body io.Reader, headers ...string) *http.Request {
	req, err := http.NewRequestWithContext(ctx, "POST", "http://"+l.http+path, body)
	if err != nil {
		l.t.Fatal(err)
	}
	req.Host = "a.test"
	req.Header.Set("Content-Type", "application/grpc+proto")
	req.Header.Set("Te", "trailers")
	req.Header.Set("User-Agent", "grpc-go/1.84.0")
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	return req
}

// open starts a call that stays open for sending.
func (l *grpcLab) open(path string, headers ...string) *grpcStream {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	l.t.Cleanup(cancel)
	pr, pw := io.Pipe()
	res, err := l.client.Do(l.request(ctx, path, pr, headers...))
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = res.Body.Close() })
	return &grpcStream{t: l.t, in: pw, res: res, stop: cancel}
}

func (s *grpcStream) send(m []byte) {
	s.t.Helper()
	if _, err := s.in.Write(grpcFrame(m)); err != nil {
		s.t.Fatalf("send: %v", err)
	}
}

func (s *grpcStream) receive() string {
	s.t.Helper()
	m, err := grpcReadFrame(s.res.Body)
	if err != nil {
		s.t.Fatalf("receive: %v", err)
	}
	return string(m)
}

type grpcResult struct {
	http     int
	status   string
	message  string
	messages []string
	header   http.Header
	trailer  http.Header
	err      error
}

// finish reads the rest of the answer.
func grpcFinish(res *http.Response) grpcResult {
	out := grpcResult{http: res.StatusCode, header: res.Header}
	for {
		m, err := grpcReadFrame(res.Body)
		if err != nil {
			if err != io.EOF {
				out.err = err
			}
			break
		}
		out.messages = append(out.messages, string(m))
	}
	_ = res.Body.Close()
	out.trailer = res.Trailer
	out.status, out.message = res.Trailer.Get("Grpc-Status"), res.Trailer.Get("Grpc-Message")
	if out.status == "" {
		out.status, out.message = res.Header.Get("Grpc-Status"), res.Header.Get("Grpc-Message")
	}
	return out
}

func (s *grpcStream) finish() grpcResult { return grpcFinish(s.res) }

// call sends messages and closes the sending side.
func (l *grpcLab) call(path string, headers []string, messages ...[]byte) grpcResult {
	l.t.Helper()
	var body bytes.Buffer
	for _, m := range messages {
		body.Write(grpcFrame(m))
	}
	return l.callRaw(path, headers, body.Bytes())
}

func (l *grpcLab) callRaw(path string, headers []string, body []byte) grpcResult {
	l.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	res, err := l.client.Do(l.request(ctx, path, bytes.NewReader(body), headers...))
	if err != nil {
		return grpcResult{err: err}
	}
	return grpcFinish(res)
}

// ---- Calls -------------------------------------------------------------------------------

func TestGRPCCalls(t *testing.T) {
	for _, mode := range []string{"off", "block"} {
		t.Run(mode, func(t *testing.T) {
			app := &grpcApp{}
			o, _ := grpcOrigin(t, app)
			lab := startGRPCLab(t, site{Mode: mode}, o)

			r := lab.call("/shop.Cart/Unary", nil, grpcText(1, "Ma'ruf <b>5</b>"))
			if r.http != 200 || r.status != "0" || len(r.messages) != 1 || r.messages[0] != string(grpcText(1, "Ma'ruf <b>5</b>")) {
				t.Fatalf("unary: %+v", r)
			}
			if r.trailer.Get("X-App-Trailer") != "yes" {
				t.Errorf("trailers were lost: %v", r.trailer)
			}
			if header, proto := app.asked(); proto != "HTTP/2.0" || header.Get("Te") != "trailers" || header.Get("Content-Type") != "application/grpc+proto" {
				t.Errorf("the application got %s %v", proto, header)
			}
			if r := lab.call("/shop.Cart/Missing", nil, nil); r.http != 200 || r.status != "5" || r.message != "no such thing" || len(r.messages) != 0 {
				t.Errorf("trailers-only: %+v", r)
			}
			if r := lab.call("/shop.Cart/List", nil, grpcText(1, "all")); r.status != "0" || len(r.messages) != 5 || r.messages[4] != "item 4" {
				t.Errorf("server stream: %+v", r)
			}
			if r := lab.call("/shop.Cart/Sum", nil, []byte("\x08\x01"), []byte("\x08\x02"), nil); r.status != "0" || r.messages[0] != "4" {
				t.Errorf("client stream: %+v", r)
			}

			chat := lab.open("/shop.Cart/Chat") // returns although nothing was sent
			for i := range 20 {
				m := grpcText(1, "message "+strconv.Itoa(i))
				chat.send(m)
				if got := chat.receive(); got != string(m) {
					t.Fatalf("message %d came back as %q", i, got)
				}
			}
			_ = chat.in.Close()
			if r := chat.finish(); r.status != "0" || r.err != nil {
				t.Errorf("end of the chat: %+v", r)
			}
			if r := lab.call("/shop.Cart/Html", nil, nil); r.http != 503 || r.header.Get("Content-Type") != "text/html" {
				t.Errorf("the application's own answer was changed: %+v", r)
			}
		})
	}
}

// h2 needs HTTP/2 from the handshake on, and the certificate counts as for https.
func TestGRPCOverTLS(t *testing.T) {
	app := &grpcApp{}
	serve := func(protos ...string) *httptest.Server {
		srv := httptest.NewUnstartedServer(app)
		srv.EnableHTTP2 = protos == nil
		srv.TLS = &tls.Config{NextProtos: protos}
		srv.Config.ErrorLog = log.New(io.Discard, "", 0)
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}
	good, old := serve(), serve("http/1.1")
	no := false
	route := func(path string, srv *httptest.Server, o originOptions) siteRoute {
		return siteRoute{Path: path, GRPC: true, OriginOptions: o, Origins: []origin{{Scheme: "h2", Addr: srv.Listener.Addr().String()}}}
	}
	lab := startGRPCLab(t, site{Routes: []siteRoute{
		route("/trusted.S", good, originOptions{CAPem: pemBlock("CERTIFICATE", good.Certificate().Raw), ServerName: "example.com"}),
		route("/unchecked.S", good, originOptions{TLSVerify: &no}),
		route("/unknown.S", good, originOptions{}),
		route("/old.S", old, originOptions{TLSVerify: &no}),
	}})
	for service, want := range map[string]string{"trusted": "0", "unchecked": "0", "unknown": "14", "old": "14"} {
		r := lab.call("/"+service+".S/Unary", nil, grpcText(1, "hello"))
		if r.http != 200 || r.status != want {
			t.Errorf("%s: %+v, want status %s", service, r, want)
		}
	}
	if app.calls.Load() != 2 {
		t.Errorf("the application was called %d times", app.calls.Load())
	}
	for _, h := range lab.e.originHealth() {
		if !strings.HasPrefix(h.Origin, "h2://") {
			t.Errorf("status names the origin %q", h.Origin)
		}
	}
	if !strings.Contains(lab.e.originHealth()[3].LastError+lab.e.originHealth()[2].LastError, "certificate") {
		t.Errorf("status does not say why: %+v", lab.e.originHealth())
	}
}

func TestGRPCOriginHost(t *testing.T) {
	app := &grpcApp{}
	o, _ := grpcOrigin(t, app)
	lab := startGRPCLab(t, site{Routes: []siteRoute{
		{Path: "/site.S", GRPC: true, Origins: []origin{o}, OriginOptions: originOptions{HostHeader: "site"}},
		{Path: "/own.S", GRPC: true, Origins: []origin{o}},
	}})
	for service, want := range map[string]string{"site": "a.test", "own": o.Addr} {
		if r := lab.call("/"+service+".S/Unary", nil, nil); r.status != "0" || app.host != want {
			t.Errorf("%s: host %q, want %q (%+v)", service, app.host, want, r)
		}
	}
}

// ---- Failing applications ----------------------------------------------------------------

func TestGRPCFailingOrigin(t *testing.T) {
	first, second := &grpcApp{}, &grpcApp{}
	a, _ := grpcOrigin(t, first)
	b, _ := grpcOrigin(t, second)
	gone := closedOrigin(t)
	gone.Scheme = "h2c"
	lab := startGRPCLab(t, site{Routes: []siteRoute{
		{Path: "/gone.S", GRPC: true, Origins: []origin{gone}},
		{Path: "/one.S", GRPC: true, Origins: []origin{gone, a}},
		{Path: "/two.S", GRPC: true, Origins: []origin{a, b}},
		{Path: "/none.S", GRPC: true},
	}})
	if r := lab.call("/gone.S/Unary", nil, nil); r.http != 200 || r.status != "14" || !strings.Contains(r.message, "Reference: ") {
		t.Errorf("no application: %+v", r)
	}
	if r := lab.call("/none.S/Unary", nil, nil); r.status != "14" || r.header.Get("Retry-After") == "" {
		t.Errorf("no origins: %+v", r)
	}
	for range 4 {
		if r := lab.call("/one.S/Unary", nil, grpcText(1, "x")); r.status != "0" {
			t.Errorf("a dead origin was noticed: %+v", r)
		}
	}
	// A message that was sent is never sent again.
	before := first.calls.Load()
	if r := lab.call("/two.S/Crash", nil, grpcText(1, "pay")); r.status != "14" {
		t.Errorf("crash: %+v", r)
	}
	if n := first.calls.Load() - before + second.calls.Load(); n != 1 {
		t.Errorf("a call with a message was made %d times", n)
	}
	// The answer had begun: the messages so far arrive, then a status and not a dead stream.
	if r := lab.call("/two.S/Half", nil, nil); r.err != nil || r.status != "14" || len(r.messages) != 1 {
		t.Errorf("half an answer: %+v", r)
	}
}

// The visitor has nothing to send and the application dies before it answers: the call must
// end, and it is not the visitor's fault.
func TestGRPCOriginDiesWhileNobodySpeaks(t *testing.T) {
	o, srv := grpcOrigin(t, &grpcApp{})
	lab := startGRPCLab(t, site{}, o)
	time.AfterFunc(200*time.Millisecond, func() { _ = srv.Close() })
	start := time.Now()
	s := lab.open("/shop.Cart/Hang")
	if r := s.finish(); r.status != "14" || time.Since(start) > 10*time.Second {
		t.Errorf("after %s: %+v", time.Since(start), r)
	}
}

func TestGRPCOriginRestart(t *testing.T) {
	o, srv := grpcOrigin(t, &grpcApp{})
	lab := startGRPCLab(t, site{}, o)
	if r := lab.call("/shop.Cart/Unary", nil, nil); r.status != "0" {
		t.Fatalf("before: %+v", r)
	}
	quiet := lab.open("/shop.Cart/Quiet")
	quiet.send(nil)
	quiet.receive()
	_ = srv.Close()
	if r := quiet.finish(); r.err != nil || r.status != "14" {
		t.Errorf("open call: %+v", r)
	}
	if r := lab.call("/shop.Cart/Unary", nil, nil); r.status != "14" {
		t.Errorf("while away: %+v", r)
	}
	ln, err := net.Listen("tcp", o.Addr)
	if err != nil {
		t.Skip("port was taken meanwhile")
	}
	grpcServe(t, ln, &grpcApp{})
	if r := lab.call("/shop.Cart/Unary", nil, nil); r.status != "0" {
		t.Errorf("after the restart: %+v", r)
	}
}

// A visitor who leaves ends the call at the application too.
func TestGRPCVisitorLeaves(t *testing.T) {
	app := &grpcApp{ended: make(chan error, 1)}
	o, _ := grpcOrigin(t, app)
	lab := startGRPCLab(t, site{}, o)
	s := lab.open("/shop.Cart/Quiet")
	s.send(nil)
	s.receive()
	s.stop()
	_ = s.in.CloseWithError(context.Canceled) // net/http tells the server only then
	select {
	case <-app.ended:
	case <-time.After(10 * time.Second):
		t.Error("the application still serves a visitor who left")
	}
}

// ---- Time --------------------------------------------------------------------------------

// Between two messages a call may be silent for longer than CLIENT_IDLE_SECONDS, in the
// middle of a message not. The response timeout does not run while the visitor may speak.
func TestGRPCSilence(t *testing.T) {
	t.Setenv("CLIENT_IDLE_SECONDS", "1")
	o, _ := grpcOrigin(t, &grpcApp{})
	one := 1
	lab := startGRPCLab(t, site{Routes: []siteRoute{{Path: "/", GRPC: true, Origins: []origin{o}, OriginOptions: originOptions{ResponseTimeout: &one}}}})
	chat := lab.open("/shop.Cart/Chat")
	for range 2 {
		time.Sleep(1500 * time.Millisecond)
		chat.send(grpcText(1, "still here"))
		chat.receive()
	}
	_, _ = chat.in.Write([]byte{0, 0, 0})
	if r := chat.finish(); r.status == "0" || r.status == "" {
		t.Errorf("half a message stayed open: %+v", r)
	}
	start := time.Now()
	if r := lab.call("/shop.Cart/Hang", nil, nil); r.status != "14" || !strings.Contains(r.message, "in time") || time.Since(start) > 10*time.Second {
		t.Errorf("no answer: %+v", r)
	}
}

func TestGRPCShutdown(t *testing.T) {
	t.Setenv("DRAIN_SECONDS", "0")
	t.Setenv("SHUTDOWN_TIMEOUT_SECONDS", "2")
	o, _ := grpcOrigin(t, &grpcApp{})
	lab := startGRPCLab(t, site{}, o)
	srv := lab.e.dataServer("")
	lab.http = lab.serve(srv, lab.e.plainListener)
	old, short := lab.open("/shop.Cart/Chat"), lab.open("/shop.Cart/Chat")
	old.send(nil)
	old.receive()
	done := make(chan struct{})
	start := time.Now()
	go func() { lab.e.shutdown(srv); close(done) }()
	time.Sleep(200 * time.Millisecond)
	short.send(grpcText(1, "last words"))
	short.receive()
	_ = short.in.Close()
	if r := short.finish(); r.status != "0" {
		t.Errorf("a call that ended in time: %+v", r)
	}
	if r := old.finish(); r.err != nil || r.status != "14" {
		t.Errorf("a call that did not end: %+v", r)
	}
	<-done
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("shutdown took %s", d)
	}
}

// ---- Protection --------------------------------------------------------------------------

// seenEvents reads what the security log has and waits for n events, which are written in the
// background. It needs SECURITY_LOG_DIR (startGRPCLab).
func (l *grpcLab) seenEvents(n int) (out []securityAuditEvent) {
	l.t.Helper()
	for end := time.Now().Add(20 * time.Second); ; {
		time.Sleep(200 * time.Millisecond)
		files, _ := filepath.Glob(filepath.Join(l.logs, "*.jsonl"))
		out = nil
		for _, f := range files {
			out = append(out, readAuditRows(l.t, f)...)
		}
		if len(out) >= n || time.Now().After(end) {
			return out
		}
	}
}

const grpcAttack = "' OR 1=1 UNION SELECT password FROM users-- "

func TestGRPCAttacksAreBlocked(t *testing.T) {
	app := &grpcApp{}
	o, _ := grpcOrigin(t, app)
	lab := startGRPCLab(t, site{Mode: "block"}, o)
	nested := grpcBytes(3, append([]byte("\x08\x07"), grpcBytes(2, append([]byte("\x10\x01"), grpcText(1, grpcAttack)...))...))
	var packed bytes.Buffer
	z := gzip.NewWriter(&packed)
	_, _ = z.Write(grpcText(1, grpcAttack))
	_ = z.Close()
	packedFrame := grpcFrame(packed.Bytes())
	packedFrame[0] = 1
	control := grpcText(1, "\x01"+grpcAttack)
	binaryMix := grpcBytes(1, append([]byte{0xff, 0xfe, 0x80, 0}, grpcAttack...))

	for name, c := range map[string]struct {
		path    string
		headers []string
		body    []byte
	}{
		"path":                 {"/shop.Cart/Unary?id=1%27%20OR%201=1--%20", nil, grpcFrame(nil)},
		"traversal":            {"/shop.Cart/%2e%2e/%2e%2e/etc/passwd", nil, grpcFrame(nil)},
		"metadata":             {"/shop.Cart/Unary", []string{"User-Agent", "() { :; }; /bin/bash -c 'cat /etc/passwd'"}, grpcFrame(nil)},
		"binary metadata":      {"/shop.Cart/Unary", []string{"X-User-Bin", base64.RawStdEncoding.EncodeToString(grpcText(1, grpcAttack))}, grpcFrame(nil)},
		"text":                 {"/shop.Cart/Unary", nil, grpcFrame(grpcText(1, grpcAttack))},
		"script":               {"/shop.Cart/Unary", nil, grpcFrame(grpcText(4, "<script>alert(1)</script>"))},
		"shell":                {"/shop.Cart/Unary", nil, grpcFrame(grpcText(4, "x; cat /etc/passwd | nc 10.0.0.1 99"))},
		"nested":               {"/shop.Cart/Unary", nil, grpcFrame(nested)},
		"second message":       {"/shop.Cart/Sum", nil, append(grpcFrame(grpcText(1, "fine")), grpcFrame(grpcText(1, grpcAttack))...)},
		"control character":    {"/shop.Cart/Unary", nil, grpcFrame(control)},
		"between bytes":        {"/shop.Cart/Unary", nil, grpcFrame(binaryMix)},
		"compressed":           {"/shop.Cart/Unary", []string{"Grpc-Encoding", "gzip"}, packedFrame},
		"JSON":                 {"/shop.Cart/Unary", []string{"Content-Type", "application/grpc+json"}, grpcFrame([]byte(`{"q":"' OR 1=1 UNION SELECT password FROM users-- "}`))},
		"JSON that is none":    {"/shop.Cart/Unary", []string{"Content-Type", "application/grpc+json"}, grpcFrame(grpcText(1, grpcAttack))},
		"with parameters":      {"/shop.Cart/Unary", []string{"Content-Type", "application/grpc; charset=utf-8"}, grpcFrame(grpcText(1, grpcAttack))},
		"no compression named": {"/shop.Cart/Unary", nil, packedFrame},
		"unknown compression":  {"/shop.Cart/Unary", []string{"Grpc-Encoding", "snappy"}, packedFrame},
		"strange flag":         {"/shop.Cart/Unary", nil, append([]byte{2}, grpcFrame(nil)[1:]...)},
		"too large to check":   {"/shop.Cart/Unary", nil, grpcFrame(grpcBytes(1, make([]byte, mostHeld)))},
	} {
		r := lab.callRaw(c.path, c.headers, c.body)
		if r.http != 200 || r.status != "7" || !strings.Contains(r.message, "Reference: "+r.header.Get("X-Aerish-Request-Id")) || r.header.Get("X-Aerish-Waf") != "blocked" {
			t.Errorf("%s: %+v", name, r)
		}
		if r.header.Get("Content-Type") != "application/grpc" || r.header.Get("Content-Security-Policy") != "" {
			t.Errorf("%s: headers of the page: %v", name, r.header)
		}
	}
	for _, m := range app.got() {
		if m != string(grpcText(1, "fine")) {
			t.Errorf("the application got %.80q", m)
		}
	}
	for _, ev := range lab.seenEvents(0) {
		if ev.Action != "blocked" || ev.StatusCode != 403 {
			t.Errorf("event %+v", ev)
		}
	}
}

// An attack in a stream that is already running: nothing of that message is passed on, the
// caller gets a status and the event says what happened.
func TestGRPCAttackInARunningStream(t *testing.T) {
	app := &grpcApp{}
	o, _ := grpcOrigin(t, app)
	lab := startGRPCLab(t, site{Mode: "block"}, o)
	chat := lab.open("/shop.Cart/Chat")
	chat.send(grpcText(1, "hello"))
	chat.receive()
	chat.send(grpcText(1, grpcAttack))
	if r := chat.finish(); r.err != nil || r.status != "7" || !strings.Contains(r.message, "Reference: ") {
		t.Errorf("%+v", r)
	}
	if got := app.got(); len(got) != 1 {
		t.Errorf("the application got %q", got)
	}
	events := lab.seenEvents(1)
	if len(events) != 1 || events[0].Action != "blocked" || events[0].Threat != "sql_injection" || !strings.Contains(events[0].MatchedVars, "grpc.1") {
		t.Errorf("events %+v", events)
	}
}

func TestGRPCMonitorOnlyWatches(t *testing.T) {
	app := &grpcApp{}
	o, _ := grpcOrigin(t, app)
	lab := startGRPCLab(t, site{Mode: "monitor"}, o)
	large := grpcBytes(1, make([]byte, mostHeld))
	for _, m := range [][]byte{grpcText(1, grpcAttack), large} {
		if r := lab.call("/shop.Cart/Sum", nil, m, []byte("\x08\x01")); r.status != "0" || r.messages[0] != strconv.Itoa(len(m)+2) {
			t.Errorf("%+v", r)
		}
	}
	for _, ev := range lab.seenEvents(0) {
		if ev.Action != "detected" {
			t.Errorf("event %+v", ev)
		}
	}
}

// The visitor writes the Content-Type, so it must not open anything.
func TestGRPCContentTypeTricks(t *testing.T) {
	app := &grpcApp{}
	o, _ := grpcOrigin(t, app)
	lab := startGRPCLab(t, site{Mode: "block", Routes: []siteRoute{
		{Path: "/shop.Cart", GRPC: true, Origins: []origin{o}},
		{Path: "/", Origins: []origin{o}},
	}})
	attack := []byte(`{"q":"` + grpcAttack + `"}`)
	form := []byte("q=%27+OR+1%3D1+UNION+SELECT+password+FROM+users--+")
	for name, c := range map[string]struct {
		path, contentType string
		body              []byte
	}{
		"JSON on a gRPC route":          {"/shop.Cart/x", "application/json", attack},
		"form on a gRPC route":          {"/shop.Cart/x", "application/x-www-form-urlencoded", form},
		"text on another route":         {"/other", "application/grpc", attack},
		"messages under another name":   {"/shop.Cart/x", "application/octet-stream", grpcFrame(grpcText(1, grpcAttack))},
		"messages of grpc-web":          {"/shop.Cart/x", "application/grpc-web+proto", grpcFrame(grpcText(1, grpcAttack))},
		"a type that only begins alike": {"/shop.Cart/x", "application/grpcx", attack},
	} {
		r := lab.callRaw(c.path, []string{"Content-Type", c.contentType}, c.body)
		blocked := r.http == 403 || r.http == 200 && r.status == "7"
		if !blocked {
			t.Errorf("%s: %+v", name, r)
		}
	}
	// Two types at once are read in different ways.
	req := lab.request(context.Background(), "/shop.Cart/x", bytes.NewReader(attack))
	req.Header["Content-Type"] = []string{"application/grpc", "application/json"}
	if res, err := lab.client.Do(req); err != nil || res.StatusCode != 403 {
		t.Errorf("two types: %+v %v", res, err)
	}
	if got := app.calls.Load(); got != 0 {
		t.Errorf("the application was called %d times", got)
	}
	// Ordinary requests on the route pass, and what is no message is a file as before.
	file := append([]byte{0, 0, 0, 0, 9}, "' OR 1=1"...)
	for contentType, body := range map[string][]byte{
		"application/json": []byte(`{"a":1}`), "application/grpc-web+proto": grpcFrame(grpcText(1, "hello")), "application/octet-stream": file,
	} {
		if r := lab.callRaw("/shop.Cart/x", []string{"Content-Type", contentType}, body); r.http != 200 || r.header.Get("Content-Type") != "text/plain" {
			t.Errorf("%s: %+v", contentType, r)
		}
	}
}

func TestGRPCRefusals(t *testing.T) {
	o, _ := grpcOrigin(t, &grpcApp{})
	routes := []siteRoute{
		{Path: "/closed.S", GRPC: true, Origins: []origin{o}, AllowIPs: []string{"10.0.0.1"}},
		{Path: "/open.S", GRPC: true, Origins: []origin{o}},
	}
	lab := startGRPCLab(t, site{Routes: routes, ConnLimit: 1, BodyLimit: bodyLimitCfg{MaxBodySize: "1k"}})
	if r := lab.call("/closed.S/Unary", nil, nil); r.status != "7" {
		t.Errorf("address list: %+v", r)
	}
	if r := lab.call("/nowhere.S/Unary", nil, nil); r.status != "12" {
		t.Errorf("no route: %+v", r)
	}
	// The limit is for one message, not for all of them.
	if r := lab.call("/open.S/Sum", nil, make([]byte, 900), make([]byte, 900)); r.status != "0" || r.messages[0] != "1800" {
		t.Errorf("small messages: %+v", r)
	}
	if r := lab.call("/open.S/Sum", nil, make([]byte, 1025)); r.status != "8" {
		t.Errorf("large message: %+v", r)
	}
	chat := lab.open("/open.S/Chat")
	if r := lab.call("/open.S/Unary", nil, nil); r.status != "8" {
		t.Errorf("second call at the same time: %+v", r)
	}
	_ = chat.in.Close()
	chat.finish()
	want := map[string]int{"/closed.S/Unary": 403, "/nowhere.S/Unary": 404, "/open.S/Unary": 429}
	for _, ev := range lab.seenEvents(0) {
		if w, ok := want[ev.Path]; ok && int(ev.StatusCode) != w {
			t.Errorf("event %+v, want status %d", ev, w)
		}
		if ev.Path == "/open.S/Sum" && ev.Action == "blocked" && ev.Threat != "body_limit" {
			t.Errorf("event %+v", ev)
		}
	}

	check := startGRPCLab(t, site{Challenge: challengeCfg{Enabled: true}}, o)
	if r := check.call("/shop.Cart/Unary", nil, nil); r.status != "7" || !strings.Contains(r.message, "browser") {
		t.Errorf("browser check: %+v", r)
	}
	secure := startGRPCLab(t, site{Redirect: true}, o)
	if r := secure.call("/shop.Cart/Unary", nil, nil); r.http != 200 || r.status != "9" || r.header.Get("Location") != "" {
		t.Errorf("redirect: %+v", r)
	}
	// Over HTTP/1.1 nobody speaks gRPC: such a request gets the page as before.
	if status, _, _ := lab.do("POST", "a.test", "/closed.S/Unary", nil, "Content-Type", "application/grpc"); status != 403 {
		t.Errorf("HTTP/1.1: %d", status)
	}
}

// ---- HTTP/2 on the port without TLS --------------------------------------------------------

func TestCleartextHTTP2IsAChoice(t *testing.T) {
	const opening = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"
	for value, want := range map[string]bool{"": false, "off": false, "maybe": false, "on": true} {
		t.Setenv("HTTP2_CLEARTEXT", value)
		lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok"))}})
		lab.http = lab.serve(lab.e.dataServer(""), lab.e.plainListener)
		got := lab.raw(500*time.Millisecond, opening)
		if speaks := len(got) > 9 && got[3] == 4; speaks != want {
			t.Errorf("%q: %q", value, got)
		}
		if s := lab.get("a.test", "/"); s != 200 {
			t.Errorf("%q: HTTP/1.1 got %d", value, s)
		}
	}
	t.Setenv("HTTP2_CLEARTEXT", "")
	t.Setenv("INGRESS_SITES_JSON", t.TempDir()+"/ingress.json")
	if lab := startOriginLab(t); !lab.e.cleartextHTTP2() {
		t.Error("off although there is an ingress controller")
	}
}

// The announced address counts for HTTP/2 as well, and PROXY protocol comes first.
func TestCleartextHTTP2BehindALoadBalancer(t *testing.T) {
	app := &grpcApp{}
	o, _ := grpcOrigin(t, app)
	lab := startGRPCLab(t, site{}, o)
	lab.client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err == nil {
			_, err = io.WriteString(c, "PROXY TCP4 203.0.113.7 10.0.0.1 5555 80\r\n")
		}
		return c, err
	}
	if r := lab.call("/shop.Cart/Unary", []string{"X-Forwarded-For", "1.2.3.4"}, nil); r.status != "0" {
		t.Errorf("%+v", r)
	}
	if header, _ := app.asked(); header.Get("X-Forwarded-For") != "203.0.113.7" {
		t.Errorf("the application saw %q", header.Get("X-Forwarded-For"))
	}
}

// A connection that says nothing or only the beginning of HTTP/2 is closed.
func TestCleartextHTTP2SlowOpening(t *testing.T) {
	t.Setenv("HTTP2_CLEARTEXT", "on")
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok"))}})
	lab.e.timeouts.header = 300 * time.Millisecond
	lab.http = lab.serve(lab.e.dataServer(""), lab.e.plainListener)
	// This test comes from a trusted address, so the wait for a PROXY header comes first.
	limit := proxyReadTimeout + lab.e.timeouts.header + 2*time.Second
	var slow sync.WaitGroup
	for _, sent := range []string{"", "PRI * HTTP/2.0\r\n", "GET /"} {
		slow.Go(func() {
			c, err := net.Dial("tcp", lab.http)
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			_, _ = io.WriteString(c, sent)
			_ = c.SetReadDeadline(time.Now().Add(limit))
			_, err = io.ReadAll(c)
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				t.Errorf("%q: still open", sent)
			}
		})
	}
	slow.Wait()
	// A slow start does not shorten the life of a good connection.
	tr := &http.Transport{Protocols: new(http.Protocols)}
	tr.Protocols.SetUnencryptedHTTP2(true)
	defer tr.CloseIdleConnections()
	var first net.Conn
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if first != nil {
			t.Error("the connection was closed")
		}
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		first = c
		return c, err
	}
	for range 2 {
		req, _ := http.NewRequest("GET", "http://"+lab.http+"/", nil)
		req.Host = "a.test"
		if res, err := tr.RoundTrip(req); err != nil || res.StatusCode != 200 {
			t.Fatalf("%+v %v", res, err)
		} else {
			_, _ = io.Copy(io.Discard, res.Body)
			_ = res.Body.Close()
		}
		time.Sleep(600 * time.Millisecond)
	}
}

// "Upgrade: h2c" would open a tunnel past the WAF.
func TestUpgradeToHTTP2IsNotPassedOn(t *testing.T) {
	saw := make(chan http.Header, 10)
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		saw <- r.Header.Clone()
		if r.Header.Get("Upgrade") == "h2c" {
			c, rw, _ := http.NewResponseController(w).Hijack()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\ntunnel")
			_ = rw.Flush()
			_ = c.Close()
		}
	})
	for _, value := range []string{"on", "off"} {
		t.Setenv("HTTP2_CLEARTEXT", value)
		lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{o}})
		lab.http = lab.serve(lab.e.dataServer(""), lab.e.plainListener)
		for _, upgrade := range []string{"h2c", "H2C", "websocket, h2c"} {
			got := lab.raw(time.Second, "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: "+upgrade+"\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n")
			if !strings.HasPrefix(got, "HTTP/1.1 200") || strings.Contains(got, "tunnel") {
				t.Errorf("%s: %q", upgrade, got)
			}
			if h := <-saw; h.Get("Upgrade")+h.Get("Http2-Settings")+h.Get("Connection") != "" {
				t.Errorf("%s: the origin saw %v", upgrade, h)
			}
		}
	}
}

// ---- Messages ------------------------------------------------------------------------------

func grpcFieldsOf(t *testing.T, codec grpcCodec, packed bool, message []byte) (map[string]string, []string) {
	t.Helper()
	b := newFieldBatch()
	codec.fields(b, packed, message)
	b.flush()
	out := map[string]string{}
	for _, a := range b.args {
		out[a.name] += a.value
	}
	return out, b.problems
}

func TestProtobufFields(t *testing.T) {
	order := bytes.Join([][]byte{
		grpcText(1, "Ma'ruf"), []byte("\x10\x96\x01"), grpcBytes(3, append(grpcText(1, "Kopi"), "\x10\x03"...)),
		grpcText(4, "https://cdn.example.com/a%20b.pdf?X-Signature=ab;c&x=(1)"), grpcText(15, "two\nlines"),
		append([]byte{5<<3 | 1}, binary.LittleEndian.AppendUint64(nil, math.Float64bits(12.5))...), grpcBytes(16, []byte{1, 2, 3, 0xff}),
	}, nil)
	got, problems := grpcFieldsOf(t, grpcCodec{}, false, order)
	want := map[string]string{"grpc.1": "Ma'ruf", "grpc.3.1": "Kopi", "grpc.4.url": "https://cdn.example.com/a%20b.pdf?X-Signature=ab;c&x=(1)", "grpc.15": "two\nlines"}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s = %q, want %q", name, got[name], value)
		}
	}
	if len(got) != len(want) || len(problems) != 0 {
		t.Errorf("fields %q, problems %v", got, problems)
	}

	// A text whose bytes also are a message: attacker chose the letters so.
	hidden := "\x01\x01" + "9' OR 1=1" // field 7, eight bytes
	if ok, hides := readsAsMessage([]byte(hidden)); ok && !hides {
		t.Error("printable characters in a number were not noticed")
	}
	deep := grpcText(1, "x")
	for range protoDepth + 5 {
		deep = grpcBytes(1, deep)
	}
	if _, problems := grpcFieldsOf(t, grpcCodec{}, false, deep); len(problems) == 0 {
		t.Error("too deep, but nobody says so")
	}
	picture := grpcBytes(1, append([]byte("\x89PNG\r\n\x1a\n\xff"), strings.Repeat("' OR 1=1-- <script>", 50)...))
	if got, problems := grpcFieldsOf(t, grpcCodec{}, false, picture); len(got)+len(problems) != 0 {
		t.Errorf("a picture was searched: %q %v", got, problems)
	}
	bomb := new(bytes.Buffer)
	z := gzip.NewWriter(bomb)
	_, _ = z.Write(make([]byte, mostHeld+1))
	_ = z.Close()
	if _, problems := grpcFieldsOf(t, grpcCodec{compression: "gzip"}, true, bomb.Bytes()); len(problems) != 1 || problems[0] != problemGRPCSize {
		t.Errorf("a bomb: %v", problems)
	}
}

// Random bytes are neither attacks nor a reason to stop.
func TestProtobufRandomBytes(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	waf, err := buildSiteWAF(site{Domain: "a.test", Mode: "block"}, "standard", "")
	if err != nil {
		t.Fatal(err)
	}
	for range 200 {
		b := make([]byte, 1+rnd.Intn(400))
		_, _ = rnd.Read(b)
		r := httptest.NewRequest("POST", "/a.B/C", nil)
		r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
		r.Header.Set("Content-Type", "application/grpc")
		in := &inspection{waf: waf, r: r, grpc: true}
		batch := newFieldBatch()
		grpcCodec{}.fields(batch, false, append(grpcBytes(1, b), grpcBytes(2, b[:min(16, len(b))])...))
		if err := in.checkLaterPart(batch); err != nil {
			t.Errorf("%x: %v %+v", b, err, in.found)
		}
	}
}

func FuzzProtobufFields(f *testing.F) {
	f.Add(grpcText(1, "a"))
	f.Add([]byte("\x0b\x0c\x13\x14"))
	f.Fuzz(func(t *testing.T, b []byte) {
		batch := newFieldBatch()
		grpcCodec{}.fields(batch, false, b)
	})
}

// Ordinary business data as the applications send it must pass at "standard".
func TestGRPCOrdinaryMessagesPass(t *testing.T) {
	o, _ := grpcOrigin(t, &grpcApp{})
	lab := startGRPCLab(t, site{Mode: "block"}, o)
	person := bytes.Join([][]byte{
		grpcText(1, "Siti Nur'aini"), grpcText(2, "siti.nuraini+toko@gmail.com"), grpcText(3, "+62 812-3456-7890"),
		grpcText(4, "Jl. Diponegoro No. 5 (depan masjid); RT 01/RW 02 & blok C"), grpcText(5, "2026-12-24T10:00:00+07:00"),
		grpcText(6, "https://cdn.sekolah.id/uploads/RPP Matematika.pdf?X-Amz-Signature=abc%2Fdef&X-Amz-Date=20261224"),
		grpcText(7, "https://storage.googleapis.com/bucket/a.jpg?GoogleAccessId=x%40y.iam&Expires=1&Signature=a%2Bb%2Fc%3D%3D"),
		grpcText(8, "stok < 5 dan harga > 10.000, diskon 10%"), grpcText(9, "3f2504e0-4f89-11d3-9a0c-0305e82c3301"),
		grpcBytes(10, []byte("\x08\x27\x10\x2d\x18\x2d\x20\x27")), grpcBytes(11, []byte{0, 39, 1, 45, 2, 45, 200, 1, 59}),
	}, nil)
	for name, headers := range map[string][]string{
		"plain":    nil,
		"tracing":  {"Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "Grpc-Trace-Bin", "AAD/ap3pAAVVwYMfEALqqkCTAQHw", "Grpc-Timeout", "4999m"},
		"encoding": {"Grpc-Accept-Encoding", "identity,deflate,gzip", "Grpc-Encoding", "identity"},
		"token":    {"Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"},
	} {
		if r := lab.call("/toko.v1.OrderService/Unary", headers, person); r.status != "0" {
			t.Errorf("%s: %+v %+v", name, r, lab.seenEvents(0))
		}
	}
	for _, path := range []string{"/grpc.health.v1.Health/Unary", "/grpc.reflection.v1alpha.ServerReflection/Unary", "/google.longrunning.Operations/Unary"} {
		if r := lab.call(path, nil, grpcText(1, "helloworld.Greeter")); r.status != "0" {
			t.Errorf("%s: %+v", path, r)
		}
	}
}

// Many calls of all kinds at once; for the race detector.
func TestGRPCManyCallsAtOnce(t *testing.T) {
	o, _ := grpcOrigin(t, &grpcApp{})
	lab := startGRPCLab(t, site{Mode: "block"}, o)
	var wg sync.WaitGroup
	for i := range 24 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch i % 4 {
			case 0:
				if r := lab.call("/s.S/Unary", nil, grpcText(1, "call "+strconv.Itoa(i))); r.status != "0" {
					t.Errorf("unary: %+v", r)
				}
			case 1:
				if r := lab.call("/s.S/Unary", nil, grpcText(1, grpcAttack)); r.status != "7" {
					t.Errorf("attack: %+v", r)
				}
			case 2:
				if r := lab.call("/s.S/Half", nil, nil); r.status != "14" {
					t.Errorf("half: %+v", r)
				}
			case 3:
				s := lab.open("/s.S/Chat")
				for n := range 5 {
					s.send(grpcText(1, "text "+strconv.Itoa(n)))
					s.receive()
				}
				_ = s.in.Close()
				if r := s.finish(); r.status != "0" {
					t.Errorf("chat: %+v", r)
				}
			}
		}()
	}
	wg.Wait()
}

// Layers that look into answers must not hold a stream back.
func TestGRPCStreamsWithAnswerInspection(t *testing.T) {
	o, _ := grpcOrigin(t, &grpcApp{})
	lab := startGRPCLab(t, site{Mode: "block", Dynamic: dynamicProtectionCfg{Enabled: true}, Dlp: dlpCfg{Enabled: true, Mode: "block", Detectors: dlpDetectors{CreditCard: true, Email: true}}}, o)
	chat := lab.open("/shop.Cart/Chat")
	for i := range 3 {
		m := grpcText(1, "message "+strconv.Itoa(i))
		chat.send(m)
		if got := chat.receive(); got != string(m) {
			t.Fatalf("message %d came back as %q", i, got)
		}
	}
	_ = chat.in.Close()
	if r := chat.finish(); r.status != "0" {
		t.Errorf("%+v", r)
	}
}

func TestGRPCFromVisitorsWithTLS(t *testing.T) {
	app := &grpcApp{}
	o, _ := grpcOrigin(t, app)
	certs := t.TempDir()
	t.Setenv("CERTS_DIR", certs)
	certPEM, keyPEM := newTestCA(t).issue(t, false, "a.test", "a.test")
	if err := os.Mkdir(filepath.Join(certs, "a.test"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{certFileName: certPEM, keyFileName: keyPEM} {
		if err := os.WriteFile(filepath.Join(certs, "a.test", name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	lab := startGRPCLab(t, site{Mode: "block"}, o)
	tr := &http.Transport{ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "a.test"}}
	defer tr.CloseIdleConnections()
	for text, want := range map[string]string{"hello": "0", grpcAttack: "7"} {
		req := lab.request(context.Background(), "/shop.Cart/Unary", bytes.NewReader(grpcFrame(grpcText(1, text))))
		req.URL.Scheme, req.URL.Host = "https", lab.https
		res, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		if r := grpcFinish(res); res.ProtoMajor != 2 || r.status != want {
			t.Errorf("%q over %s: %+v", text, res.Proto, r)
		}
	}
	if header, _ := app.asked(); header.Get("X-Forwarded-Proto") != "https" {
		t.Errorf("the application got %v", header)
	}
}

// HTTP/2 has no upgrade: the request goes through as an ordinary one, and nobody blames
// the application for it.
func TestUpgradeToAnHTTP2Origin(t *testing.T) {
	o, _ := grpcOrigin(t, &grpcApp{})
	lab := startGRPCLab(t, site{}, o)
	for range 5 {
		got := lab.raw(300*time.Millisecond, "GET /page HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
		if !strings.HasPrefix(got, "HTTP/1.1 200") {
			t.Fatalf("%q", got)
		}
	}
	if h := lab.e.originHealth(); !h[0].Healthy {
		t.Errorf("%+v", h)
	}
}

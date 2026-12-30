package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// hijackClose drops the connection without an answer.
func hijackClose(w http.ResponseWriter) {
	c, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = c.Close()
	}
}

// gotls3, gopath4: what a client sends must never count against the origin.
func TestOriginSurvivesBrokenClientBodies(t *testing.T) {
	for _, mode := range []string{"off", "monitor"} {
		t.Run(mode, func(t *testing.T) {
			lab := startOriginLab(t, site{Domain: "a.test", Mode: mode, Origins: []origin{testOrigin(t, answer("ok"))}, BodyLimit: bodyLimitCfg{MaxBodySize: "1k"}})
			const head = "POST /up HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
			if got := lab.raw(2*time.Second, head, "5\r\nhello\r\nZZZ\r\n"); !strings.HasPrefix(got, "HTTP/1.1 400") {
				t.Errorf("malformed chunk: want 400, got %.60q", got)
			}
			if s := lab.get("a.test", "/"); s != 200 {
				t.Fatalf("visitor after a malformed chunk got %d", s)
			}
			big := "bb8\r\n" + strings.Repeat("a", 3000) + "\r\n0\r\n\r\n"
			if got := lab.raw(2*time.Second, head, big); !strings.HasPrefix(got, "HTTP/1.1 413") {
				t.Errorf("chunked body over the limit: want 413, got %.60q", got)
			}
			if s := lab.get("a.test", "/"); s != 200 {
				t.Fatalf("visitor after an oversized body got %d", s)
			}
		})
	}
}

// gotls1, gopath1, gopath4: with one origin every request is tried, whatever happened before.
func TestSingleOriginIsAlwaysTried(t *testing.T) {
	var hang = make(chan struct{})
	defer close(hang)
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/close":
			hijackClose(w)
		case "/hang":
			select {
			case <-hang:
			case <-r.Context().Done():
			}
		default:
			answer("ok")(w, r)
		}
	})}})
	for range 5 {
		if s := lab.get("a.test", "/close"); s != 502 {
			t.Fatalf("origin without an answer: want 502, got %d", s)
		}
		// A visitor who leaves while the origin is still thinking.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+lab.http+"/hang", nil)
		req.Host = "a.test"
		_, _ = http.DefaultClient.Do(req)
		cancel()
		if s := lab.get("a.test", "/"); s != 200 {
			t.Fatalf("next visitor got %d", s)
		}
	}
}

// A single origin that was away serves again with the first request after its return.
func TestSingleOriginComesBackAtOnce(t *testing.T) {
	o := closedOrigin(t)
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{o}})
	if s := lab.get("a.test", "/"); s != 502 {
		t.Fatalf("origin away: want 502, got %d", s)
	}
	ln, err := net.Listen("tcp", o.Addr)
	if err != nil {
		t.Skip("port was taken meanwhile")
	}
	srv := &http.Server{Handler: answer("ok")}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	if s := lab.get("a.test", "/"); s != 200 {
		t.Fatalf("origin is back but the visitor got %d", s)
	}
}

// gopath16, gotls10: a dead origin is never noticed by a visitor while another one works.
func TestFailoverIsInvisible(t *testing.T) {
	live := testOrigin(t, answer("live"))
	backup := live
	backup.IsBackup = true
	lab := startOriginLab(t,
		site{Domain: "two.test", Origins: []origin{closedOrigin(t), live}},
		site{Domain: "bk.test", Origins: []origin{closedOrigin(t), backup}})
	for _, host := range []string{"two.test", "bk.test"} {
		for i := range 20 {
			if s := lab.get(host, "/"); s != 200 {
				t.Fatalf("%s GET %d: %d", host, i, s)
			}
			if s, body, _ := lab.do("POST", host, "/", strings.NewReader("a=1")); s != 200 {
				t.Fatalf("%s POST %d: %d %s", host, i, s, body)
			}
		}
	}
}

// gopath15, gotls9: an origin that accepts but never answers ends in 504, not in waiting.
func TestOriginResponseTimeout(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hang" {
			<-r.Context().Done()
			return
		}
		answer("ok")(w, r)
	})}})
	setResponseTimeout(lab, "a.test", 200*time.Millisecond)
	start := time.Now()
	if s := lab.get("a.test", "/hang"); s != 504 {
		t.Fatalf("want 504, got %d after %s", s, time.Since(start))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("took %s", d)
	}
	if s := lab.get("a.test", "/"); s != 200 {
		t.Fatalf("next visitor got %d", s)
	}
}

// gopath24: parallel visitors share connections instead of opening one each.
func TestOriginConnectionsAreReused(t *testing.T) {
	var opened atomic.Int32
	srv := &http.Server{Handler: answer("ok"), ConnState: func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			opened.Add(1)
		}
	}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{{Scheme: "http", Addr: ln.Addr().String()}}})

	const workers = 30
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: workers}}
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				req, _ := http.NewRequest("GET", "http://"+lab.http+"/", nil)
				req.Host = "a.test"
				res, err := client.Do(req)
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = io.Copy(io.Discard, res.Body)
				_ = res.Body.Close()
			}
		}()
	}
	wg.Wait()
	// About one for each visitor, a few more when the next request comes before its connection is back.
	// With room for only 2 idle ones it was never below 170.
	if n := opened.Load(); n > 3*workers {
		t.Fatalf("%d origin connections for %d parallel visitors", n, workers)
	}
}

// WebSocket upgrades reach the origin and bytes flow both ways afterwards.
func TestWebSocketPassesThrough(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "ws.test", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "websocket" || r.Header.Get("Connection") != "Upgrade" {
			http.Error(w, "no upgrade", 400)
			return
		}
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = rw.Flush()
		line, _ := rw.ReadString('\n')
		_, _ = c.Write([]byte("echo " + line))
	})}})
	c, err := net.Dial("tcp", lab.http)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, "GET /ws HTTP/1.1\r\nHost: ws.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(c)
	res, err := http.ReadResponse(br, nil)
	if err != nil || res.StatusCode != 101 {
		t.Fatalf("upgrade failed: %v %v", res, err)
	}
	_, _ = io.WriteString(c, "hello\n")
	if line, _ := br.ReadString('\n'); line != "echo hello\n" {
		t.Fatalf("got %q", line)
	}
}

// Server-sent events arrive one by one, not at the end of the response.
func TestEventStreamIsNotHeldBack(t *testing.T) {
	next := make(chan struct{})
	lab := startOriginLab(t, site{Domain: "sse.test", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for range 2 {
			_, _ = io.WriteString(w, "data: x\n")
			w.(http.Flusher).Flush()
			<-next
		}
	})}})
	req, _ := http.NewRequest("GET", "http://"+lab.http+"/", nil)
	req.Host = "sse.test"
	res, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	br := bufio.NewReader(res.Body)
	for range 2 {
		if line, err := br.ReadString('\n'); line != "data: x\n" {
			t.Fatalf("event did not arrive while the stream is open: %q %v", line, err)
		}
		next <- struct{}{}
	}
}

// tlsOrigin counts connections and handshakes of an origin that closes idle ones after keep.
func tlsOrigin(t *testing.T, keep time.Duration) (o origin, opened, resumed *atomic.Int32) {
	t.Helper()
	opened, resumed = new(atomic.Int32), new(atomic.Int32)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.DidResume {
			resumed.Add(1)
		}
		answer("ok")(w, r)
	}))
	srv.Config.IdleTimeout = keep
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			opened.Add(1)
		}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return originEntry(srv.URL), opened, resumed
}

// Plain questions to an https origin share a connection for longer than others do. A
// connection that the origin closes meanwhile costs nobody an error, and what has a body
// never waits on it.
func TestPatientConnectionsToTLSOrigins(t *testing.T) {
	verify := false
	calm, opened, resumed := tlsOrigin(t, time.Minute)
	hasty, _, _ := tlsOrigin(t, 40*time.Millisecond)
	options := originOptions{TLSVerify: &verify}
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{calm}, OriginOptions: options}, site{Domain: "b.test", Origins: []origin{hasty}, OriginOptions: options})
	lab.e.siteFor("a.test").proxy.(*siteProxy).pool.transport.IdleConnTimeout = 10 * time.Millisecond
	for range 3 {
		if s := lab.get("a.test", "/"); s != 200 {
			t.Fatal(s)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if n := opened.Load(); n != 1 {
		t.Errorf("%d connections for three questions, want 1", n)
	}
	for range 3 {
		if s, _, _ := lab.do("POST", "a.test", "/", strings.NewReader("a=1")); s != 200 {
			t.Fatal(s)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if n := opened.Load(); n != 4 {
		t.Errorf("%d connections after three uploads, want 4: each its own", n)
	}
	if resumed.Load() == 0 {
		t.Error("no TLS session was used again")
	}
	// The moment at which the origin closes, again and again.
	for i := range 40 {
		if s := lab.get("b.test", "/"); s != 200 {
			t.Fatalf("question %d on a closing connection: %d", i, s)
		}
		time.Sleep(time.Duration(35+i%10) * time.Millisecond)
	}
}

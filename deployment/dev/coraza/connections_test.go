package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func (c *connections) waitCount(t *testing.T, want int, after string) {
	t.Helper()
	end := time.Now().Add(patience)
	for {
		c.mu.Lock()
		open, waiting, addresses := len(c.open), c.waiting.Len(), len(c.by)
		c.mu.Unlock()
		if open == want && (want > 0 || waiting == 0 && addresses == 0) {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s: %d connections are counted, want %d (%d waiting, %d addresses)", after, open, want, waiting, addresses)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// age makes all that wait look as if they had done so for longer.
func (c *connections) age(by time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for at := c.waiting.Front(); at != nil; at = at.Next() {
		at.Value.(*openConnection).since = at.Value.(*openConnection).since.Add(-by)
	}
}

// labVisitor is a connection that stays open. The load balancer announces its address.
type labVisitor struct {
	net.Conn
	in *bufio.Reader
}

func comeBy(t *testing.T, addr, ip string) *labVisitor {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(patience))
	if ip != "" {
		_, _ = fmt.Fprintf(c, "PROXY TCP4 %s 192.0.2.250 1000 80\r\n", ip)
	}
	return &labVisitor{c, bufio.NewReader(c)}
}

func (v *labVisitor) ask(path, more string) error {
	if _, err := io.WriteString(v, "GET "+path+" HTTP/1.1\r\nHost: a.test\r\n"+more+"\r\n"); err != nil {
		return err
	}
	res, err := http.ReadResponse(v.in, nil)
	if err != nil {
		return err
	}
	if res.StatusCode == http.StatusSwitchingProtocols {
		return nil
	}
	_, err = io.Copy(io.Discard, res.Body)
	if err == nil && res.StatusCode != 200 {
		err = fmt.Errorf("%s", res.Status)
	}
	return err
}

// availability-5: connections without a request make room for new visitors. What is in use
// is never cut.
func TestIdleConnectionsMakeRoom(t *testing.T) {
	t.Setenv("MAX_CONNECTIONS", "100")
	goOn := make(chan struct{})
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Upgrade") != "":
			c, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			_ = rw.Flush()
			_, _ = io.Copy(c, rw)
		case r.URL.Path == "/long":
			<-goOn
		}
	})}})
	conns := lab.e.conns
	ip := func(i int) string { return fmt.Sprintf("198.51.100.%d", i) }

	socket := comeBy(t, lab.http, ip(201))
	if err := socket.ask("/", "Connection: Upgrade\r\nUpgrade: websocket\r\n"); err != nil {
		t.Fatal(err)
	}
	long := comeBy(t, lab.http, ip(202))
	answer := make(chan error, 1)
	go func() { answer <- long.ask("/long", "") }()
	silent := comeBy(t, lab.http, ip(203)) // never sends a request
	var idle []*labVisitor
	for i := range 77 {
		v := comeBy(t, lab.http, ip(i))
		if err := v.ask("/", ""); err != nil {
			t.Fatalf("visitor %d: %v", i, err)
		}
		idle = append(idle, v)
	}
	conns.waitCount(t, 80, "at the start")

	// All have just come, so nobody has to go until there is no place left.
	for i := range 20 {
		if err := comeBy(t, lab.http, ip(100+i)).ask("/", ""); err != nil {
			t.Errorf("place %d: %v", 81+i, err)
		}
	}
	if err := comeBy(t, lab.http, ip(150)).ask("/", ""); err == nil {
		t.Error("more connections than allowed")
	}

	conns.age(time.Minute)
	for i := range 30 {
		if err := comeBy(t, lab.http, ip(160+i)).ask("/", ""); err != nil {
			t.Errorf("new visitor %d: %v", i, err)
		}
	}
	if err := idle[0].ask("/", ""); err == nil {
		t.Error("the one who waited the longest is still there")
	}
	close(goOn)
	if err := <-answer; err != nil {
		t.Errorf("a running request was cut: %v", err)
	}
	_, _ = io.WriteString(socket, "hello")
	if _, err := io.ReadFull(socket.in, make([]byte, 5)); err != nil {
		t.Errorf("a WebSocket was cut: %v", err)
	}
	_, text := lab.control("GET", "/metrics", "", "")
	for _, want := range []string{`aerish_connections{state="upgraded"} 1`, `aerish_connections_refused_total{reason="limit"} 1`, "aerish_connections_limit 100"} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("not in the metrics: %s", want)
		}
	}
	_ = silent.Close()
}

// One address may be a school: it has all places until others need them, and then more than a tenth
// only as long as nobody asks for them.
func TestConnectionsOfOneAddress(t *testing.T) {
	t.Setenv("MAX_CONNECTIONS", "50")
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok"))}})
	for i := range 40 {
		if err := comeBy(t, lab.http, "198.51.100.1").ask("/", ""); err != nil {
			t.Fatalf("connection %d of an address, with room for all: %v", i, err)
		}
	}
	// Those that wait for long make room, and then there is some. A connection waits a moment after its answer.
	waiting := func() int {
		lab.e.conns.mu.Lock()
		defer lab.e.conns.mu.Unlock()
		return lab.e.conns.waiting.Len()
	}
	for end := time.Now().Add(patience); waiting() < 40; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d of 40 connections wait", waiting())
		}
	}
	lab.e.conns.age(time.Minute)
	for i := range 40 {
		if err := comeBy(t, lab.http, "198.51.100.1").ask("/", ""); err != nil {
			t.Fatalf("connection %d of an address, after others were closed: %v", i, err)
		}
	}
	for i := range 10 { // behind a proxy the last place is for the one whose address is not known yet
		if err := comeBy(t, lab.http, "198.51.100.1").ask("/", ""); err != nil && i < 9 {
			t.Fatalf("one of the last places, %d: %v", i, err)
		} else if err == nil && i == 9 {
			t.Error("an address with 49 of 50 connections gets another one")
		}
	}
	for i := range 10 {
		if err := comeBy(t, lab.http, fmt.Sprintf("198.51.100.%d", 10+i)).ask("/", ""); err != nil {
			t.Errorf("another address: %v", err)
		}
	}
	// Without PROXY protocol: this machine is trusted, so it is a proxy with many visitors.
	for range 8 {
		if err := comeBy(t, lab.http, "").ask("/", ""); err != nil {
			t.Errorf("a trusted proxy: %v", err)
		}
	}
	lab.e.conns.age(time.Minute)
	if err := comeBy(t, lab.http, "").ask("/", ""); err != nil {
		t.Errorf("a trusted proxy: %v", err)
	}
	proxies := 0
	lab.e.conns.mu.Lock()
	for _, o := range lab.e.conns.open {
		if o.proxy {
			proxies++
		}
	}
	lab.e.conns.mu.Unlock()
	if proxies != 9 {
		t.Errorf("%d of 9 connections of the proxy are open", proxies)
	}
}

// Whatever ends a connection, it is counted no longer.
func TestConnectionsAreGivenBack(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "127.0.0.1, ::1")
	t.Setenv("HTTP2_CLEARTEXT", "on")
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "" {
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", "websocket")
			w.WriteHeader(http.StatusSwitchingProtocols)
			if c, _, err := http.NewResponseController(w).Hijack(); err == nil {
				time.Sleep(20 * time.Millisecond)
				_ = c.Close()
			}
		}
	})}})
	lab.http = lab.serve(lab.e.dataServer(""), lab.e.plainListener)
	conns := lab.e.conns
	for name, use := range map[string]func(){
		"nothing sent": func() { _ = comeBy(t, lab.http, "").Close() },
		"one request": func() {
			v := comeBy(t, lab.http, "198.51.100.1")
			if err := v.ask("/", ""); err != nil {
				t.Error(err)
			}
			_ = v.Close()
		},
		"broken PROXY header": func() {
			v := comeBy(t, lab.http, "")
			_, _ = io.WriteString(v, "PROXY TCP4 nonsense\r\nGET / HTTP/1.1\r\n\r\n")
			_, _ = io.Copy(io.Discard, v)
		},
		"WebSocket": func() {
			v := comeBy(t, lab.http, "198.51.100.1")
			if err := v.ask("/", "Connection: Upgrade\r\nUpgrade: websocket\r\n"); err != nil {
				t.Error(err)
			}
			_ = v.Close()
		},
		"broken TLS": func() {
			v := comeBy(t, lab.https, "198.51.100.1")
			_, _ = io.WriteString(v, "GET / HTTP/1.1\r\n\r\n")
			_ = v.Close()
		},
		"TLS": func() {
			c := tls.Client(comeBy(t, lab.https, "198.51.100.1"), &tls.Config{InsecureSkipVerify: true, ServerName: "a.test"})
			_ = c.Handshake()
			_ = c.Close()
		},
		"HTTP/2": func() {
			tr := &http.Transport{Protocols: new(http.Protocols)}
			tr.Protocols.SetUnencryptedHTTP2(true)
			req, _ := http.NewRequest("GET", "http://"+lab.http+"/", nil)
			req.Host = "a.test"
			res, err := tr.RoundTrip(req)
			if err != nil {
				t.Error(err)
				return
			}
			_ = res.Body.Close()
			conns.waitCount(t, 1, "HTTP/2, open")
			tr.CloseIdleConnections()
		},
	} {
		use()
		conns.waitCount(t, 0, name)
	}
}

func TestConnectionsFor(t *testing.T) {
	for _, c := range []struct{ memory, files, want int64 }{
		{0, 0, 20000}, {1 << 30, 0, 5242}, {128 << 20, 65536, 1000}, {64 << 30, 65536, 32768}, {0, 1024, 512},
	} {
		if got := connectionsFor(c.memory, c.files); int64(got) != c.want {
			t.Errorf("%d MB, %d files: %d, want %d", c.memory>>20, c.files, got, c.want)
		}
	}
}

// echoOrigin accepts every WebSocket and answers all other requests.
func echoOrigin(t *testing.T) origin {
	return testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			return
		}
		c, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = rw.Flush()
		_, _ = io.Copy(c, rw)
	})
}

// Somebody who holds WebSockets that do nothing must not keep all others out: not one visitor
// behind a proxy, whose connections have no address of their own, and not a few without one. The
// same goes for requests that are never finished.
func TestWebSocketsLeaveRoomForOthers(t *testing.T) {
	const upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\n"
	for _, c := range []struct {
		name      string
		attackers int
		proxied   bool
		half      bool // they begin a request and never end it
	}{{"one behind a proxy", 1, true, false}, {"twelve behind a proxy", 12, true, false}, {"four addresses", 4, false, false},
		{"twelve addresses", 12, false, false}, {"half requests of four addresses", 4, false, true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("MAX_CONNECTIONS", "100")
			lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{echoOrigin(t)}})
			come := func(ip, more string) (*labVisitor, error) {
				v := comeBy(t, lab.http, map[bool]string{false: ip}[c.proxied])
				if c.proxied {
					more += "X-Forwarded-For: " + ip + "\r\n"
				}
				return v, v.ask("/", more)
			}
			early, err := come("198.51.100.250", upgrade)
			if err != nil {
				t.Fatal(err)
			}
			for i := range c.attackers {
				ip := fmt.Sprintf("198.51.100.%d", i+1)
				for range 120 {
					if c.half {
						_, _ = io.WriteString(comeBy(t, lab.http, ip), "GET / HTTP/1.1\r\nHost: a.test\r\n")
						time.Sleep(time.Millisecond) // until his address was read
					} else {
						_, _ = come(ip, upgrade)
					}
				}
			}
			for i := range 30 {
				v, err := come(fmt.Sprintf("203.0.113.%d", i+1), "")
				if err != nil {
					t.Errorf("visitor %d: %v", i, err)
				}
				_ = v.Close()
			}
			if c.attackers <= 9 {
				if _, err := come("203.0.113.200", upgrade); err != nil {
					t.Errorf("the WebSocket of another visitor: %v", err)
				}
			}
			_, _ = io.WriteString(early, "hello")
			if _, err := io.ReadFull(early.in, make([]byte, 5)); err != nil {
				t.Errorf("the WebSocket of a visitor who has only one was cut: %v", err)
			}
		})
	}
}

// Requests that stay open take places as well: a stream of events, long polling, a slow body.
func TestOpenRequestsLeaveRoomForOthers(t *testing.T) {
	t.Setenv("MAX_CONNECTIONS", "100")
	hang := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
		case "/poll":
			<-r.Context().Done()
		}
	})
	for kind, request := range map[string]string{
		"events": "GET /events HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: %s\r\n\r\n", "polling": "GET /poll HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: %s\r\n\r\n",
		"slow body": "POST / HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: %s\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"a\":",
	} {
		t.Run(kind, func(t *testing.T) {
			lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{hang}})
			running := func() int {
				lab.e.conns.mu.Lock()
				defer lab.e.conns.mu.Unlock()
				return lab.e.conns.running["198.51.100.7"]
			}
			var held []*labVisitor
			for i := range 120 {
				v := comeBy(t, lab.http, "")
				_, _ = fmt.Fprintf(v, request, "198.51.100.7")
				held = append(held, v)
				if i >= 79 {
					// He is told, and his connection ends at once: 41 that stay for half a second fill the rest.
					answer, err := http.ReadResponse(v.in, nil)
					if err != nil {
						t.Fatalf("request %d was refused without an answer: %v", i+1, err)
					}
					if text, err := io.ReadAll(answer.Body); answer.StatusCode != 503 || err != nil || len(text) == 0 {
						t.Fatalf("request %d: %d with %d bytes, %v", i+1, answer.StatusCode, len(text), err)
					}
				}
				for end := time.Now().Add(patience); i < 79 && running() <= i; time.Sleep(time.Millisecond) {
					if time.Now().After(end) {
						t.Fatalf("%d of %d requests run", running(), i+1)
					}
				}
			}
			for i := range 30 {
				v := comeBy(t, lab.http, "")
				if err := v.ask("/", fmt.Sprintf("X-Forwarded-For: 203.0.113.%d\r\n", i+1)); err != nil {
					t.Errorf("visitor %d: %v", i, err)
				}
				_ = v.Close()
			}
			if n := running(); n > 85 {
				t.Errorf("one visitor has %d requests", n)
			}
			for _, v := range held {
				_ = v.Close()
			}
			lab.e.conns.waitCount(t, 0, kind)
			for end := time.Now().Add(patience); running() > 0; time.Sleep(time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("%d requests are still counted", running())
				}
			}
		})
	}
}

// One connection of HTTP/2 brings 128 requests, so they have a limit of their own: one visitor with
// thousands that wait for an origin, or that he does not send to the end, leaves room for others.
func TestStreamsOfHTTP2LeaveRoomForOthers(t *testing.T) {
	t.Setenv("MAX_CONNECTIONS", "100")
	t.Setenv("HTTP2_CLEARTEXT", "on")
	hang := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/poll" {
			<-r.Context().Done()
		}
	})
	for _, kind := range []string{"polling", "slow body"} {
		t.Run(kind, func(t *testing.T) {
			lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Origins: []origin{hang}})
			lab.http = lab.serve(lab.e.dataServer(""), lab.e.plainListener)
			conns := lab.e.conns
			streams := func() int {
				conns.mu.Lock()
				defer conns.mu.Unlock()
				return conns.streams
			}
			ctx, leave := context.WithCancel(context.Background())
			defer leave()
			ask := func(tr *http.Transport, ctx context.Context, visitor, method, path string, body io.Reader) int {
				r, _ := http.NewRequestWithContext(ctx, method, "http://"+lab.http+path, body)
				r.Host = "a.test"
				for k, v := range map[string]string{"X-Forwarded-For": visitor, "User-Agent": browser, "Accept": "*/*", "Content-Type": "application/json"} {
					r.Header.Set(k, v)
				}
				res, err := tr.RoundTrip(r)
				if err != nil {
					return 0
				}
				defer func() { _ = res.Body.Close() }()
				_, _ = io.Copy(io.Discard, res.Body)
				return res.StatusCode
			}
			one, other := transportOfHTTP2(), transportOfHTTP2()
			defer one.CloseIdleConnections()
			defer other.CloseIdleConnections()
			// The connection is there before they ask. Or the client opens one for each of the 120, and
			// on a slow machine they are too many.
			for _, tr := range []*http.Transport{one, other} {
				if status := ask(tr, t.Context(), "203.0.113.99", "GET", "/", nil); status != 200 {
					t.Fatalf("the first request: %d", status)
				}
			}
			var refused atomic.Int32
			for range 120 {
				go func() {
					status := 0
					if kind == "polling" {
						status = ask(one, ctx, "198.51.100.7", "GET", "/poll", nil)
					} else {
						silent, _ := io.Pipe()
						status = ask(one, ctx, "198.51.100.7", "POST", "/", silent)
					}
					if status != 200 { // 503, or 0: the connection ends with the first one, and a body cannot be sent twice
						refused.Add(1)
					}
				}()
			}
			for end := time.Now().Add(patience); streams() < 80 || refused.Load() < 40; time.Sleep(time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("%d run, %d were refused", streams(), refused.Load())
				}
			}
			if n := streams(); n != 80 {
				t.Errorf("one visitor has %d of 100 places", n)
			}
			for i := range 30 {
				if status := ask(other, t.Context(), fmt.Sprintf("203.0.113.%d", i+1), "GET", "/", nil); status != 200 {
					t.Errorf("visitor %d: %d", i, status)
				}
			}
			leave()
			for end := time.Now().Add(patience); streams() > 0; time.Sleep(time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("%d requests are still counted", streams())
				}
			}
			conns.mu.Lock()
			defer conns.mu.Unlock()
			if len(conns.running) > 0 {
				t.Errorf("still counted: %v", conns.running)
			}
		})
	}
}

func transportOfHTTP2() *http.Transport {
	tr := &http.Transport{Protocols: new(http.Protocols)}
	tr.Protocols.SetUnencryptedHTTP2(true)
	return tr
}

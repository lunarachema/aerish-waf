package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// waitNoMemory fails when something is still counted although no request is open.
func (m *bodyMemory) waitNoMemory(t *testing.T, after string) {
	t.Helper()
	end := time.Now().Add(patience)
	for {
		m.mu.Lock()
		used, addresses, open, waiting := m.used, len(m.by), len(m.open), m.waiters.Len()
		m.mu.Unlock()
		if used == 0 && addresses == 0 && open == 0 && waiting == 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s: %d bytes, %d addresses, %d requests and %d who wait are left", after, used, addresses, open, waiting)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// watchMost returns the most that was counted since it was called.
func (m *bodyMemory) watchMost() (most func() int64) {
	var highest int64
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Microsecond):
				m.mu.Lock()
				highest = max(highest, m.used)
				m.mu.Unlock()
			}
		}
	}()
	return func() int64 { close(stop); <-done; return highest }
}

func postHead(host, contentType string, length int, more string) string {
	return fmt.Sprintf("POST / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n%sContent-Type: %s\r\nContent-Length: %d\r\n\r\n", host, more, contentType, length)
}

// Whatever happens to a request, its memory is given back. Something that stays would refuse
// all uploads after some time.
func TestBodyMemoryComesBack(t *testing.T) {
	t.Setenv("INSPECTION_WAIT_MS", "50")
	t.Setenv("LARGE_BODY_WAIT_SECONDS", "3")
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Upgrade") != "":
			c, rw, err := http.NewResponseController(w).Hijack()
			if err == nil {
				_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
				_ = rw.Flush()
				_, _ = io.Copy(c, rw)
				_ = c.Close()
			}
		case r.URL.Path == "/early":
			w.WriteHeader(http.StatusUnauthorized) // does not read the body
		case r.URL.Path == "/break":
			_, _ = io.CopyN(io.Discard, r.Body, 1000)
			panic(http.ErrAbortHandler)
		default:
			_, _ = io.Copy(io.Discard, r.Body)
		}
	})
	on := func(name string, origins ...origin) site {
		return site{Domain: name, Mode: "block", Policy: "standard", Origins: origins}
	}
	small, limited, api, bypass := on("small.test", o), on("limited.test", o), on("api.test", o), on("bypass.test", o)
	small.BodyLimit.MaxBodySize = "40k"
	limited.RateRules = []rateRule{{ID: "r", Enabled: true, Path: "/", Key: "arg", KeyName: "k1", Requests: 1, Period: 60}}
	bypass.BypassRules, bypass.RateRules = []bypassRule{{Path: "/"}}, limited.RateRules
	if err := json.Unmarshal([]byte(schoolAPI(t, "monitor", false)), &api.ApiSecurity.OpenAPI); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HTTP2_CLEARTEXT", "on")
	lab := startOriginLab(t, on("a.test", o), on("dead.test", closedOrigin(t)), on("bug.test", o), small, limited, api, bypass)
	lab.http = lab.serve(lab.e.dataServer(""), lab.e.plainListener)
	lab.e.siteFor("bug.test").proxy = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.CopyN(io.Discard, r.Body, 100)
		panic("a bug")
	})
	m := lab.e.capacity.bodies

	first, long := manyFields(60<<10), manyFields(firstPart+100<<10)
	attack := func(size int) string {
		return strings.TrimSuffix(manyFields(size), "}") + `,"q":"1' UNION SELECT password FROM users-- -"}`
	}
	post := func(host, path string, body io.Reader, want int) func() error {
		return func() error {
			status, _, _ := lab.do("POST", host, path, body, "Content-Type", "application/json", "User-Agent", browser, "Accept", "*/*")
			if status != want {
				return fmt.Errorf("status %d, want %d", status, want)
			}
			return nil
		}
	}
	hangUp := func(body string, more int) func() error {
		return func() error {
			c, err := net.Dial("tcp", lab.http)
			if err != nil {
				return err
			}
			_, _ = io.WriteString(c, postHead("a.test", "application/json", len(body)+more, "")+body)
			time.Sleep(300 * time.Millisecond)
			return c.Close()
		}
	}
	for _, c := range []struct {
		name string
		do   func() error
	}{
		{"checked and sent on", post("a.test", "/", strings.NewReader(first), 200)},
		{"larger than the first part", post("a.test", "/", strings.NewReader(long), 200)},
		{"chunked", post("a.test", "/", io.MultiReader(strings.NewReader(first)), 200)},
		{"attack", post("a.test", "/", strings.NewReader(attack(60<<10)), 403)},
		{"attack in a later part", post("a.test", "/", strings.NewReader(attack(firstPart+100<<10)), 403)},
		{"too large", post("small.test", "/", io.MultiReader(strings.NewReader(first)), 413)},
		{"the origin answers early", post("a.test", "/early", strings.NewReader(first), 401)},
		{"the origin breaks off", post("a.test", "/break", strings.NewReader(first), 502)},
		{"no origin", post("dead.test", "/", strings.NewReader(first), 502)},
		{"a bug", post("bug.test", "/", strings.NewReader(first), 500)},
		{"read for a rate limit", post("limited.test", "/", strings.NewReader(first), 200)},
		{"refused by a rate limit", post("limited.test", "/", strings.NewReader(first), 429)},
		{"not inspected", post("bypass.test", "/", strings.NewReader(first), 200)},
		{"compared with a description", post("api.test", "/v1/siswa", strings.NewReader(first), 200)},
		{"the visitor leaves", hangUp(first, 1000)},
		{"the visitor leaves later", hangUp(long, 1000)},
		{"no turn", func() error {
			lab.e.capacity.turns.heavy.wait = 0
			defer takeExpensiveTurns(lab.e.capacity)()
			return post("a.test", "/", strings.NewReader(first), 503)()
		}},
		{"an HTTP/2 stream is reset", func() error {
			tr := &http.Transport{Protocols: new(http.Protocols)}
			tr.Protocols.SetUnencryptedHTTP2(true)
			defer tr.CloseIdleConnections()
			ctx, cancel := context.WithCancel(context.Background())
			pr, pw := io.Pipe()
			go func() {
				_, _ = io.WriteString(pw, first)
				time.Sleep(200 * time.Millisecond)
				cancel()
			}()
			req, _ := http.NewRequestWithContext(ctx, "POST", "http://"+lab.http+"/", pr)
			req.Host = "a.test"
			req.Header.Set("Content-Type", "application/json")
			if _, err := tr.RoundTrip(req); !errors.Is(err, context.Canceled) {
				return fmt.Errorf("%v", err)
			}
			return nil
		}},
	} {
		most := m.watchMost()
		if err := c.do(); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if n := most(); n < 100<<10 {
			t.Errorf("%s: only %d bytes were counted", c.name, n)
		}
		m.waitNoMemory(t, c.name)
		lab.waitIdle()
	}

	ws, err := net.Dial("tcp", lab.http)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	_, _ = io.WriteString(ws, "GET / HTTP/1.1\r\nHost: a.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	if line, err := bufio.NewReader(ws).ReadString('\n'); err != nil || !strings.Contains(line, "101") {
		t.Errorf("WebSocket: %q %v", line, err)
	}
	m.waitNoMemory(t, "an open WebSocket")
	lab.waitIdle()
}

// used is what all bodies take now, as soon as it is not more than most.
func (m *bodyMemory) waitUsed(most int64) (used int64) {
	for end := time.Now().Add(patience); ; time.Sleep(5 * time.Millisecond) {
		m.mu.Lock()
		used = m.used
		m.mu.Unlock()
		if used <= most || time.Now().After(end) {
			return used
		}
	}
}

// An answer may last for hours: events, or the words of a language model. The body that asked
// for it is with the origin then and takes nothing.
func TestLongAnswersTakeNoBodyMemory(t *testing.T) {
	goOn := make(chan struct{})
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.(http.Flusher).Flush()
		<-goOn
	})}})
	req, _ := http.NewRequest("POST", "http://"+lab.http+"/", strings.NewReader(`{"question":"Apa kabar?"}`))
	req.Host = "a.test"
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("%v %v", res, err)
	}
	if used := lab.e.capacity.bodies.waitUsed(0); used != 0 {
		t.Errorf("%d bytes are counted while the answer goes on", used)
	}
	close(goOn)
	_ = res.Body.Close()
}

// Calls count the message that is held back, not the time they are open.
func TestCallsGiveBodyMemoryBack(t *testing.T) {
	o, _ := grpcOrigin(t, &grpcApp{})
	lab := startGRPCLab(t, site{Mode: "block"}, o)
	m := lab.e.capacity.bodies
	chat := lab.open("/shop.Cart/Chat")
	most := m.watchMost()
	large := strings.Repeat("Selamat pagi, Bapak dan Ibu. ", 30000)
	chat.send(grpcText(1, large))
	chat.receive()
	if n := most(); n < int64(len(large)) {
		t.Errorf("only %d bytes were counted for a message of %d", n, len(large))
	}
	end := time.Now().Add(patience)
	for used := int64(1 << 40); used > 100<<10; time.Sleep(5 * time.Millisecond) {
		m.mu.Lock()
		used = m.used
		m.mu.Unlock()
		if time.Now().After(end) {
			t.Fatalf("a quiet call takes %d bytes", used)
		}
	}
	_ = chat.in.Close()
	if r := chat.finish(); r.status != "0" {
		t.Errorf("%+v", r)
	}
	m.waitNoMemory(t, "a call that ended")

	// No memory for the next message: the caller is told to try again.
	chat = lab.open("/shop.Cart/Chat")
	chat.send(grpcText(1, "hello"))
	chat.receive()
	m.mu.Lock()
	m.limit = 1
	m.mu.Unlock()
	go func() { _, _ = chat.in.Write(grpcFrame(grpcText(1, large))) }()
	if r := chat.finish(); r.err != nil || r.status != "14" {
		t.Errorf("no memory: %+v", r)
	}
	m.waitNoMemory(t, "a call without memory")
}

// availability-1: uploads that are not finished fill the memory they may have and no more.
// Who comes then gets a short 503, small requests go on, and the origin hears nothing.
func TestUnfinishedUploadsAreBounded(t *testing.T) {
	t.Setenv("BODY_MEMORY_MB", "24")
	t.Setenv("INSPECTION_WAIT_MS", "30000") // a slow computer must not refuse for another reason
	var asked atomic.Int32
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			asked.Add(1)
		}
	})}})
	m := lab.e.capacity.bodies
	body := manyFields(700 << 10)
	const visitors = 40
	var refused, held atomic.Int32
	var conns []net.Conn
	var wg sync.WaitGroup
	for i := range visitors {
		c, err := net.Dial("tcp", lab.http)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		wg.Add(1)
		go func() {
			defer wg.Done()
			go func() {
				_, _ = io.WriteString(c, postHead("a.test", "application/json", len(body)+1000, fmt.Sprintf("X-Forwarded-For: 192.0.2.%d\r\n", i+1))+body)
			}()
			res, err := http.ReadResponse(bufio.NewReader(c), nil)
			switch {
			case err != nil: // closed below
				held.Add(1)
			case res.StatusCode == 503 && res.Header.Get("Retry-After") == "2":
				refused.Add(1)
			default:
				t.Errorf("%d", res.StatusCode)
			}
		}()
	}
	time.Sleep(time.Second)
	for range 20 {
		if s := lab.get("a.test", "/", "User-Agent", browser, "Accept", "*/*"); s != 200 {
			t.Errorf("a small request: %d", s)
		}
	}
	m.mu.Lock()
	used := m.used
	m.mu.Unlock()
	if used > m.limit || used < m.limit/2 {
		t.Errorf("%d bytes are counted, %d allowed", used, m.limit)
	}
	for end := time.Now().Add(patience); refused.Load() < visitors/2 && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
	_, text := lab.control("GET", "/metrics", "", "")
	if strings.Contains(text, "aerish_overload_refused_total{reason=\"body_memory\"} 0\n") || !strings.Contains(text, fmt.Sprintf("aerish_body_memory_limit_bytes %g\n", float64(m.limit))) {
		t.Error("not in the metrics")
	}
	for _, c := range conns {
		_ = c.Close()
	}
	wg.Wait()
	if refused.Load() < visitors/2 || held.Load() < 4 {
		t.Errorf("%d refused, %d were held", refused.Load(), held.Load())
	}
	m.waitNoMemory(t, "all have left")
	if n := asked.Load(); n != 0 {
		t.Errorf("the origin was asked %d times", n)
	}
	if s, _, _ := lab.do("POST", "a.test", "/", strings.NewReader(body), "Content-Type", "application/json", "User-Agent", browser, "Accept", "*/*"); s != 200 {
		t.Errorf("afterwards: %d", s)
	}
}

// Somebody who sends next to nothing cannot keep the memory when others need it.
func TestSlowVisitorsMakeRoom(t *testing.T) {
	t.Setenv("BODY_MEMORY_MB", "16")
	t.Setenv("HTTP2_CLEARTEXT", "on")
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Origins: []origin{testOrigin(t, answer("ok"))}})
	lab.http = lab.serve(lab.e.dataServer(""), lab.e.plainListener)
	m := lab.e.capacity.bodies
	for _, proto := range []string{"HTTP/1.1", "HTTP/2"} {
		tr := &http.Transport{Protocols: new(http.Protocols)}
		tr.Protocols.SetUnencryptedHTTP2(proto == "HTTP/2")
		tr.Protocols.SetHTTP1(proto != "HTTP/2")
		pr, pw := io.Pipe()
		answers := make(chan string, 1)
		go func() {
			req, _ := http.NewRequest("POST", "http://"+lab.http+"/", pr)
			req.Host = "a.test"
			req.Header.Set("Content-Type", "application/json")
			res, err := tr.RoundTrip(req)
			if err != nil {
				answers <- err.Error()
				return
			}
			_ = res.Body.Close()
			answers <- res.Status + " " + res.Header.Get("Retry-After")
		}()
		body := manyFields(700 << 10)
		_, _ = io.WriteString(pw, body)
		var slow *memoryLease
		for end := time.Now().Add(patience); slow == nil && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			m.mu.Lock()
			for l := range m.open {
				l.sender.pace.mu.Lock()
				if l.sender.pace.total == int64(len(body)) && !l.sender.pace.since.IsZero() {
					slow = l
					l.sender.pace.since = time.Now().Add(-time.Minute) // he has been silent for so long
				}
				l.sender.pace.mu.Unlock()
			}
			m.mu.Unlock()
		}
		if slow == nil {
			t.Fatalf("%s: the upload is not counted", proto)
		}
		// As long as there is room he may stay.
		if s, _, _ := lab.do("POST", "a.test", "/", strings.NewReader(`{"a":1}`), "Content-Type", "application/json", "User-Agent", browser, "Accept", "*/*"); s != 200 {
			t.Errorf("%s: %d", proto, s)
		}
		select {
		case a := <-answers:
			t.Errorf("%s: ended although there was room: %s", proto, a)
		default:
		}
		m.mu.Lock()
		m.limit = m.used + memoryStep
		m.mu.Unlock()
		if s, _, _ := lab.do("POST", "a.test", "/", strings.NewReader(manyFields(300<<10)), "Content-Type", "application/json", "User-Agent", browser, "Accept", "*/*"); s != 200 {
			t.Errorf("%s: the next visitor: %d", proto, s)
		}
		select {
		case a := <-answers:
			if a != "503 Service Unavailable 2" {
				t.Errorf("%s: %s", proto, a)
			}
		case <-time.After(patience):
			t.Errorf("%s: he keeps his memory", proto)
		}
		_ = pw.Close()
		tr.CloseIdleConnections()
		m.waitNoMemory(t, proto)
		m.limit = 16 << 20
	}
	if n := lab.e.capacity.refused.by[errSlowBody.reason]; n != 2 {
		t.Errorf("%d counted", n)
	}
}

// Who sent much and then takes the answer in drops keeps the memory of the rules, so he has to
// go as well.
func TestSlowReadersMakeRoom(t *testing.T) {
	t.Setenv("BODY_MEMORY_MB", "16")
	page := bytes.Repeat([]byte("0123456789abcdef"), 1<<20)
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/large" {
			_, _ = w.Write(page)
		}
	})}})
	m := lab.e.capacity.bodies
	c, err := net.Dial("tcp", lab.http)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	body := manyFields(700 << 10)
	_, _ = io.WriteString(c, strings.Replace(postHead("a.test", "application/json", len(body), ""), "POST /", "POST /large", 1)+body)
	var held int64
	for end := time.Now().Add(patience); held == 0 && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		m.mu.Lock()
		for l := range m.open {
			p := &l.sender.answer.pace
			p.mu.Lock()
			if !p.since.IsZero() && time.Since(p.since) > 100*time.Millisecond {
				p.since = p.since.Add(-time.Minute) // he has not taken anything for so long
				held = l.held
				m.limit = m.used + memoryStep
			}
			p.mu.Unlock()
		}
		m.mu.Unlock()
	}
	if held < int64(len(body)) {
		t.Fatalf("%d bytes are counted while the answer waits", held)
	}
	if s, _, _ := lab.do("POST", "a.test", "/", strings.NewReader(manyFields(60<<10)), "Content-Type", "application/json", "User-Agent", browser, "Accept", "*/*"); s != 200 {
		t.Errorf("the next visitor: %d", s)
	}
	m.waitNoMemory(t, "the slow reader was told to go")
	if got, _ := io.Copy(io.Discard, c); got >= int64(len(page)) {
		t.Error("he has the whole answer")
	}
}

// An address that waits for its own share ends its own slow uploads, not those of the others.
func TestSlowOnesOfOtherAddressesStay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newBodyMemory(1000<<10, new(refusalCount))
		var ended []string
		open := func(address string, held, sent int64) *memoryLease {
			b := &deadlineBody{pace: pace{waited: 20 * time.Second, total: sent}}
			l := &memoryLease{memory: m, ctx: t.Context(), address: address, sender: b}
			b.watch.expire = func() { ended = append(ended, address); go l.close() } // as the request does then
			b.pace.begin()
			if err := l.grow(held); err != nil {
				t.Fatal(err)
			}
			return l
		}
		var others []*memoryLease
		for _, l := range []struct {
			address    string
			held, sent int64
		}{{"one", 240 << 10, 9000}, {"one", 200 << 10, 9000}, {"two", 100 << 10, 0}, {"three", 150 << 10, 0}} {
			others = append(others, open(l.address, l.held, l.sent))
		}
		time.Sleep(time.Second)
		next := &memoryLease{memory: m, ctx: t.Context(), address: "one"}
		if err := next.grow(100 << 10); err != nil {
			t.Errorf("the slow uploads of the same address do not make room: %v", err)
		}
		if len(ended) != 1 || ended[0] != "one" {
			t.Errorf("ended: %v", ended)
		}
		for _, l := range append(others, next) {
			l.close()
		}
		m.waitNoMemory(t, "all closed")
	})
}

// Quiet calls may stay for days and nobody ends them. What they keep must not add up.
func TestQuietCallsKeepLittle(t *testing.T) {
	t.Setenv("BODY_MEMORY_MB", "16")
	o, _ := grpcOrigin(t, &grpcApp{})
	lab := startGRPCLab(t, site{Mode: "block"}, o)
	m := lab.e.capacity.bodies
	values := func(from, to int) (message []byte) {
		for i := from; i < to; i++ {
			message = append(message, grpcText(1, fmt.Sprintf("nomor %d", i))...)
		}
		return message
	}
	many, some := values(0, 9000), values(9000, 12000)
	for range 40 {
		chat := lab.open("/shop.Cart/Chat")
		chat.send(many)
		chat.receive()
		chat.send(some)
		chat.receive()
	}
	if used := m.waitUsed(m.limit / 3); used > m.limit/3 {
		t.Errorf("40 quiet calls keep %d of %d bytes", used, m.limit)
	}
}

// A small packed message can have 4 MB inside. It is counted under every name that a gRPC
// library accepts, before it is unpacked.
func TestPackedMessagesAreCounted(t *testing.T) {
	var asked atomic.Int32
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Routes: []siteRoute{{Path: "/", GRPC: true, Origins: []origin{testOrigin(t, func(http.ResponseWriter, *http.Request) { asked.Add(1) })}}}})
	m := lab.e.capacity.bodies
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	_, _ = io.WriteString(w, `{"a":[`+strings.Repeat(`"a b",`, 500<<10)+`1]}`)
	_ = w.Close()
	frame := append([]byte{1, 0, 0, 0, 0}, z.Bytes()...)
	binary.BigEndian.PutUint32(frame[1:], uint32(z.Len()))
	post := func() (int, http.Header) {
		status, _, h := lab.do("POST", "a.test", "/", bytes.NewReader(frame), "Content-Type", "application/grpc-web+proto", "Grpc-Encoding", "gzip", "User-Agent", browser, "Accept", "*/*")
		return status, h
	}
	most := m.watchMost()
	if s, _ := post(); s != 200 {
		t.Errorf("status %d", s)
	}
	if n := most(); n < 3<<20 {
		t.Errorf("only %d bytes were counted for 3 MB", n)
	}
	m.waitNoMemory(t, "a packed message")
	asked.Store(0)
	m.limit = 1 << 20
	if s, h := post(); s != 503 || h.Get("Retry-After") != "2" || asked.Load() != 0 {
		t.Errorf("without memory: %d, the origin was asked %d times", s, asked.Load())
	}
	m.waitNoMemory(t, "a packed message without memory")

	// Whoever leaves while he waits for memory has not sent a broken message.
	ctx, leave := context.WithCancel(context.Background())
	leave()
	l := &memoryLease{memory: m, ctx: ctx, address: "a"}
	codec := grpcCodec{compression: "gzip", room: &memoryCharge{lease: l}}
	b := newFieldBatch()
	if err := codec.fields(b, true, z.Bytes()); !errors.Is(err, context.Canceled) || len(b.problems) != 0 {
		t.Errorf("a visitor who left: %v %v", err, b.problems)
	}
	l.close()
}

// The speed is that of the last 10 to 20 seconds in which the visitor was waited for.
func TestPace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var p pace
		read := func(n int, took time.Duration) {
			p.begin()
			time.Sleep(took)
			p.end(n)
		}
		speed := func() (float64, bool) {
			p.begin()
			return p.speed(time.Now())
		}
		read(900<<10, time.Second)
		if _, known := speed(); known {
			t.Error("judged after one second")
		}
		time.Sleep(8 * time.Second)
		if _, known := p.speed(time.Now()); known {
			t.Error("judged after nine seconds")
		}
		p.end(0)
		time.Sleep(time.Hour) // the origin is slow
		if _, known := p.speed(time.Now()); known {
			t.Error("judged while nobody waits for him")
		}
		if _, known := speed(); known {
			t.Error("the time of the origin counts")
		}
		p.end(0)
		for range 30 {
			read(100, time.Second)
		}
		if v, known := speed(); !known || v > 101 {
			t.Errorf("he began fast, but sends %.0f bytes per second now, %v", v, known)
		}
		p.end(0)
		for range 30 {
			read(50<<10, time.Second)
		}
		if v, known := speed(); !known || v < 49<<10 {
			t.Errorf("he became fast: %.0f, %v", v, known)
		}
		time.Sleep(11 * time.Second)
		if v, known := p.speed(time.Now()); !known || v >= slowSender {
			t.Errorf("he has been silent for 11 seconds: %.0f, %v", v, known)
		}
	})
}

// One address may have a quarter when the memory is scarce, a listed proxy more.
func TestBodyMemoryOfOneAddress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var refused refusalCount
		m := newBodyMemory(1000<<10, &refused)
		open := func(address string) *memoryLease { return &memoryLease{memory: m, ctx: t.Context(), address: address} }
		a, b, proxy := open("a"), open("b"), open("")
		if err := a.grow(600 << 10); err != nil {
			t.Errorf("there is room: %v", err)
		}
		_ = a.grow(-300 << 10)
		if err := proxy.grow(350 << 10); err != nil {
			t.Error(err)
		}
		if err := open("a").grow(100 << 10); err != errMemoryAddress {
			t.Errorf("more than its share: %v", err)
		}
		if err := b.grow(100 << 10); err != nil {
			t.Errorf("another address: %v", err)
		}
		if err := b.grow(200 << 10); err != nil {
			t.Errorf("a single body may need more than the share: %v", err)
		}
		_ = b.grow(-200 << 10)
		if err := proxy.grow(200 << 10); err != nil {
			t.Errorf("a proxy: %v", err)
		}
		if err := open("b").grow(100 << 10); err != errMemoryFull {
			t.Errorf("full: %v", err)
		}
		time.AfterFunc(time.Second, a.close)
		start := time.Now()
		if err := proxy.grow(200 << 10); err != nil || time.Since(start) != time.Second {
			t.Errorf("after %s: %v", time.Since(start), err)
		}
		b.close()
		proxy.close()
		if err := proxy.grow(1); err == nil {
			t.Error("more memory for a request that has ended")
		}
		m.waitNoMemory(t, "all closed")
		if refused.by["body_memory"] != 1 || refused.by["body_memory_address"] != 1 {
			t.Errorf("%v", refused.by)
		}
	})
}

// A body grows in many steps, but the 2 seconds are for all of them together.
func TestMemoryIsNotWaitedForAgainAndAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newBodyMemory(1000<<10, new(refusalCount))
		others, l := &memoryLease{memory: m, ctx: t.Context()}, &memoryLease{memory: m, ctx: t.Context()}
		_, _, _ = others.grow(800<<10), l.grow(100<<10), others.grow(100<<10)
		charge := &memoryCharge{lease: l}
		go func() {
			for range 4 {
				time.Sleep(900 * time.Millisecond)
				_ = others.grow(-memoryStep)
			}
		}()
		start := time.Now()
		var err error
		for steps := 0; err == nil; steps++ {
			if err = l.grow(memoryStep); err == nil && steps == 1 {
				charge.checked() // a part of it is on its way
			}
		}
		if took := time.Since(start); err != errMemoryFull || took != 1800*time.Millisecond+bodyMemoryWait {
			t.Errorf("%v after %s", err, took)
		}
		l.close()
		others.close()
	})
}

// Uploads that began together and wait for each other do not all give up together.
func TestOneRefusalMakesRoomForTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var refused refusalCount
		m := newBodyMemory(1000<<10, &refused)
		var wg sync.WaitGroup
		for i := range 5 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				l := &memoryLease{memory: m, ctx: t.Context(), address: string(rune('a' + i))}
				defer l.close()
				for range 12 {
					if l.grow(20<<10) != nil {
						time.Sleep(20 * time.Millisecond) // to answer
						return
					}
					time.Sleep(time.Millisecond)
				}
			}()
		}
		wg.Wait()
		if n := refused.by["body_memory"] + refused.by["body_memory_address"]; n != 1 {
			t.Errorf("%d of 5 were refused, but there is room for 4", n)
		}
		m.waitNoMemory(t, "all have ended")
	})
}

// Many at once, who leave at any moment.
func TestBodyMemoryUnderPressure(t *testing.T) {
	var refused refusalCount
	m := newBodyMemory(20<<20, &refused)
	var wg sync.WaitGroup
	var given atomic.Int32
	for i := range 300 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				ctx, cancel := context.WithTimeout(context.Background(), time.Duration(rand.IntN(30))*time.Millisecond)
				l := &memoryLease{memory: m, ctx: ctx, address: string(rune('a' + i%7))}
				for range rand.IntN(6) {
					if l.grow(int64(rand.IntN(1<<20)-200<<10+1)) != nil {
						break
					}
					given.Add(1)
					time.Sleep(time.Duration(rand.IntN(2000)) * time.Microsecond)
				}
				if rand.IntN(2) == 0 { // the reader is still there when the request ends
					go func() { _ = l.grow(100 << 10) }()
				}
				l.close()
				cancel()
			}
		}()
	}
	for range 100 {
		m.mu.Lock()
		if m.used > m.limit || m.used < 0 {
			t.Errorf("%d bytes are given out", m.used)
		}
		m.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	wg.Wait()
	if given.Load() == 0 {
		t.Error("nobody got anything")
	}
	m.waitNoMemory(t, "all have left")
}

func TestBodyMemorySetting(t *testing.T) {
	for text, want := range map[string]int64{"": 512, "0": 0, "3": 16, "300": 300, "much": 512, "9223372036854775807": 512} {
		t.Setenv("BODY_MEMORY_MB", text)
		if got := bodyMemoryFromEnv(new(refusalCount)).limit >> 20; got != want && (text == "300" || memoryLimit() == 0) {
			t.Errorf("BODY_MEMORY_MB=%q: %d", text, got)
		}
	}
}

// The account has to be near the truth: this is how much live memory 20 bodies take.
func TestBodyMemoryIsMeasured(t *testing.T) {
	for name, body := range map[string][2]string{
		"fields": {"application/json", manyFields(900 << 10)},
		"text":   {"application/json", `{"a":"` + strings.Repeat("hello world. ", 70000) + `"}`},
		"photo":  {"image/jpeg", "\xff\xd8\xff\xe0" + string(bytes.Repeat([]byte{1, 2, 0, 200}, 225000))},
	} {
		const n = 20
		m := newBodyMemory(0, new(refusalCount))
		var keep []*bodyGuard
		before := liveHeap()
		for range n {
			r, _ := http.NewRequest("POST", "http://a.test/", strings.NewReader(body[1]))
			r.Header.Set("Content-Type", body[0])
			q := &reqInfo{}
			r = r.WithContext(contextWithReq(r.Context(), q))
			q.memory = m.lease(r, "")
			if g := newBodyGuard(r, nil); g != nil {
				g.readFirst()
				keep = append(keep, g)
			}
		}
		real, counted := (liveHeap()-before)/n, m.used/n
		if real > 100<<10 && (counted < real || counted > real*3/2) || counted > 6<<20 {
			t.Errorf("%s: %d bytes for one body, %d are counted", name, real, counted)
		}
		if len(keep) > 0 {
			_ = keep[0].srcErr
		}
	}
}

func liveHeap() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

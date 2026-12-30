package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// takeAllTurns keeps every inspection waiting until the returned function is called.
func takeAllTurns(c *capacity) (giveBack func()) {
	t := c.turns
	t.mu.Lock()
	defer t.mu.Unlock()
	normal, heavy := t.normal.most, t.heavy.most
	t.normal.most, t.heavy.most = 1, 1
	t.normal.running++
	t.heavy.running++
	return func() {
		t.mu.Lock()
		t.normal.most, t.heavy.most = normal, heavy
		t.mu.Unlock()
		t.giveBack(&t.normal)
		t.giveBack(&t.heavy)
	}
}

// takeExpensiveTurns does so with the expensive ones only.
func takeExpensiveTurns(c *capacity) (giveBack func()) {
	n := 0
	for c.turns.take(context.Background(), &c.turns.heavy, nil, turn{}, 0) == nil {
		n++
	}
	return func() {
		for range n {
			c.turns.giveBack(&c.turns.heavy)
		}
	}
}

func (l *originLab) waitIdle() {
	l.t.Helper()
	end := time.Now().Add(patience)
	for {
		running, waiting := l.e.capacity.turns.count()
		if running == 0 && waiting == 0 {
			return
		}
		if time.Now().After(end) {
			l.t.Fatalf("%d inspections are counted as running, %d as waiting", running, waiting)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func manyFields(size int) string {
	var b strings.Builder
	b.WriteString("{")
	for i := 0; b.Len() < size; i++ {
		fmt.Fprintf(&b, `"k%d":"v%d",`, i, i)
	}
	b.WriteString(`"end":1}`)
	return b.String()
}

// Visitors who hang up in the middle of a large body cost no inspection, so the next one
// does not wait for them. Counted and not timed: here nobody gets an expensive turn, and who
// asks for one is refused at once.
func TestBrokenUploadsAreNotInspected(t *testing.T) {
	var asked atomic.Int32
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
	})}})
	lab.e.capacity.turns.heavy.wait = 0
	lab.e.capacity.turns.heavy.places = 0
	giveBack := takeExpensiveTurns(lab.e.capacity)
	const head = "POST / HTTP/1.1\r\nHost: a.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\nContent-Type: application/json\r\n"
	body := manyFields(900 << 10)
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.Dial("tcp", lab.http)
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = c.Close() }()
			_, _ = fmt.Fprintf(c, "%sContent-Length: %d\r\n\r\n%s", head, len(body)+1000, body)
			_ = c.(*net.TCPConn).CloseWrite() // the server reads the end; its answer says that it is done
			_ = c.SetReadDeadline(time.Now().Add(patience))
			if got, _ := io.ReadAll(c); !bytes.HasPrefix(got, []byte("HTTP/1.1 499")) {
				t.Errorf("an upload that ends in the middle: %.80q", got)
			}
		}()
	}
	wg.Wait()
	broken := fmt.Sprintf("%x\r\n%s\r\nno size\r\n", 100<<10, manyFields(200 << 10)[:100<<10])
	if got := lab.raw(patience, head+"Transfer-Encoding: chunked\r\n\r\n", broken); !strings.HasPrefix(got, "HTTP/1.1 400") {
		t.Errorf("a body that breaks off: %.80q", got)
	}
	refused := &lab.e.capacity.refused
	refused.mu.Lock()
	n := refused.by["large_body"]
	refused.mu.Unlock()
	if n != 0 {
		t.Errorf("%d broken uploads asked for the turn of an inspection", n)
	}
	// The whole one does ask: the numbers above mean something.
	if status, _, _ := lab.do("POST", "a.test", "/", strings.NewReader(body), "Content-Type", "application/json", "User-Agent", browser); status != 503 {
		t.Errorf("a complete upload without a turn: %d", status)
	}
	giveBack()
	form := "a=" + strings.Repeat("selamat+pagi+", 8000)
	if status, _, _ := lab.do("POST", "a.test", "/", strings.NewReader(form), "Content-Type", "application/x-www-form-urlencoded", "User-Agent", browser, "Accept", "*/*"); status != 200 {
		t.Errorf("the form of the next visitor: %d", status)
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("the origin was asked %d times", n)
	}
	lab.waitIdle()
}

// Who gets no turn in time is told to come back, and the origin hears nothing.
func TestNoTurnMeansNoRequest(t *testing.T) {
	t.Setenv("INSPECTION_WAIT_MS", "50")
	t.Setenv("LARGE_BODY_WAIT_SECONDS", "0")
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	var asked atomic.Int32
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if _, err := io.Copy(io.Discard, r.Body); err == nil && r.Method == "PUT" {
			t.Error("the origin has a complete body that was not checked")
		}
	})
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Origins: []origin{o}}, site{Domain: "off.test", Origins: []origin{o}})
	giveBack := takeAllTurns(lab.e.capacity)
	json := []string{"Content-Type", "application/json", "Accept", "application/json"}
	for _, try := range []struct {
		name, method, body string
		headers            []string
		reason, want       string
		retry              string
	}{
		{"page", "GET", "", nil, "inspection", "Server sedang sibuk", "1"},
		{"form", "POST", "a=1", []string{"Content-Type", "application/x-www-form-urlencoded"}, "inspection", "The server is busy", "1"},
		{"program", "POST", `{"a":1}`, json, "inspection", `"error":"busy"`, "1"},
		{"many cookies", "GET", "", []string{"Cookie", strings.Repeat("a=b; ", 400)}, "large_body", "busy", "5"},
	} {
		before := lab.e.capacity.refused.by[try.reason]
		status, body, h := lab.do(try.method, "a.test", "/", strings.NewReader(try.body), append(try.headers, "User-Agent", browser)...)
		if status != 503 || h.Get("Retry-After") != try.retry || !strings.Contains(body, try.want) || len(body) > 300 || h.Get("X-Aerish-Request-Id") == "" {
			t.Errorf("%s: %d, Retry-After %q, %q", try.name, status, h.Get("Retry-After"), body)
		}
		if n := lab.e.capacity.refused.by[try.reason] - before; n != 1 {
			t.Errorf("%s: %d refusals counted", try.name, n)
		}
	}
	if s := lab.get("off.test", "/"); s != 200 {
		t.Errorf("a site without inspection has to wait: %d", s)
	}
	if s, body := lab.control("GET", "/healthz", "", ""); s != 200 {
		t.Errorf("/healthz: %d %s", s, body)
	}
	if n := asked.Swap(0); n != 1 {
		t.Errorf("the origin was asked %d times", n)
	}
	if _, m := lab.control("GET", "/metrics", "", ""); !strings.Contains(m, `aerish_overload_refused_total{reason="inspection"} 3`) || !strings.Contains(m, "aerish_inspections_running 2\n") {
		t.Error("not in the metrics")
	}
	giveBack()
	if s := lab.get("a.test", "/", "User-Agent", browser, "Accept", "*/*"); s != 200 {
		t.Errorf("afterwards: %d", s)
	}

	// The rest of a long body, when the origin already has the beginning.
	pr, pw := io.Pipe()
	asked.Store(0)
	go func() {
		_, _ = io.WriteString(pw, manyFields(firstPart+100<<10))
		for asked.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		giveBack = takeAllTurns(lab.e.capacity)
		_, _ = io.WriteString(pw, manyFields(600<<10))
		_ = pw.Close()
	}()
	if status, _, h := lab.do("PUT", "a.test", "/", pr, append(json, "User-Agent", browser)...); status != 503 || h.Get("Retry-After") == "" {
		t.Errorf("the rest of a long body: %d", status)
	}
	giveBack()
	lab.waitIdle()
	if rows, _ := filepath.Glob(filepath.Join(logs, "*ed-*.jsonl")); len(rows) > 0 {
		t.Errorf("a refusal because of load is no attack, but the security log has it: %v", rows)
	}
}

// Calls and WebSockets that are open hold no turn. A message that gets none ends the call
// with a status that tells the caller to try again.
func TestOpenStreamsHoldNoTurn(t *testing.T) {
	t.Setenv("LARGE_BODY_WAIT_SECONDS", "0")
	t.Setenv("INSPECTION_WAIT_MS", "50")
	app := &grpcApp{}
	o, _ := grpcOrigin(t, app)
	lab := startGRPCLab(t, site{Mode: "block"}, o)
	chat := lab.open("/shop.Cart/Chat")
	chat.send(grpcText(1, "hello"))
	chat.receive()
	lab.waitIdle()
	giveBack := takeAllTurns(lab.e.capacity)
	chat.send(grpcText(1, "again"))
	if r := chat.finish(); r.err != nil || r.status != "14" {
		t.Errorf("%+v", r)
	}
	if got := app.got(); len(got) != 1 {
		t.Errorf("the application got %q", got)
	}
	giveBack()
	lab.waitIdle()
}

// Every way in which a turn can end gives it back.
func TestTurnsAreGivenBack(t *testing.T) {
	turns := newTurns(1, 1, 20*time.Millisecond, 20*time.Millisecond)
	ip := net.ParseIP("192.0.2.1")
	ctx, leave := context.WithCancel(context.Background())
	hold := make(chan struct{})
	var wg sync.WaitGroup
	for _, kind := range []turn{{}, {heavy: true}} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { _ = recover() }()
			_ = turns.do(ctx, ip, kind, func() { <-hold; panic("bug") })
		}()
	}
	for n := 0; n < 2; n, _ = turns.count() {
		time.Sleep(time.Millisecond)
	}
	if err := turns.do(ctx, ip, turn{}, func() { t.Error("more at once than allowed") }); err != errNoTurn {
		t.Errorf("no turn: %v", err)
	}
	if err := turns.do(ctx, ip, turn{heavy: true}, func() { t.Error("more at once than allowed") }); err != errNoHeavyTurn {
		t.Errorf("no turn for a large body: %v", err)
	}
	leave()
	if err := turns.do(ctx, ip, turn{}, func() { t.Error("inspected for a visitor who left") }); !errors.Is(err, context.Canceled) {
		t.Errorf("a visitor who left: %v", err)
	}
	close(hold)
	wg.Wait()
	if running, waiting := turns.count(); running != 0 || waiting != 0 || turns.normal.lines.Len() != 0 || len(turns.heavy.byAddress) != 0 {
		t.Errorf("%d running, %d waiting", running, waiting)
	}
}

// Many visitors at the same moment all get their turn, however long the last one waits. A queue
// that does not end is a flood: then nobody waits longer than he has to.
func TestABurstIsNoFlood(t *testing.T) {
	const wait = 20 * time.Millisecond
	turns := newTurns(1, 1, wait, wait)
	q := &turns.normal
	ask := func() (time.Duration, error) {
		began := time.Now()
		err := turns.do(context.Background(), net.ParseIP("192.0.2.1"), turn{}, func() {})
		return time.Since(began), err
	}
	busy := func(work func()) {
		hold, done := make(chan struct{}), make(chan struct{})
		go func() { defer close(done); _ = turns.do(context.Background(), nil, turn{}, func() { <-hold }) }()
		for running := 0; running == 0; running, _ = turns.count() {
			time.Sleep(time.Millisecond)
		}
		work()
		close(hold)
		<-done
	}
	busy(func() {
		var took time.Duration
		var err error
		asked := make(chan struct{})
		go func() { took, err = ask(); close(asked) }()
		time.Sleep(3 * wait)
		turns.giveBack(q) // as if one had ended
		<-asked
		turns.mu.Lock()
		q.running++
		turns.mu.Unlock()
		if err != nil || took < 3*wait {
			t.Errorf("a visitor of a burst: %v after %v", err, took)
		}
		if took, err = ask(); err != errNoTurn || took < burstWaits*wait {
			t.Errorf("a queue that does not end: %v after %v", err, took)
		}
		if took, err = ask(); err != errNoTurn || took >= burstWaits*wait {
			t.Errorf("during a flood: %v after %v", err, took)
		}
	})
	if took, err := ask(); err != nil || took > time.Second {
		t.Errorf("afterwards: %v after %v", err, took)
	}
}

// One address with many requests waits for itself, not the others for it. It may be a school, so it
// has all places until somebody else needs one.
func TestTurnsGoRoundTheAddresses(t *testing.T) {
	turns := newTurns(1, 1, patience, patience)
	turns.normal.places = 20
	var refused atomic.Int32
	var mu sync.Mutex
	var order []string
	var wg sync.WaitGroup
	ask := func(address string) error {
		return turns.do(context.Background(), net.ParseIP(address), turn{}, func() {
			mu.Lock()
			defer mu.Unlock()
			order = append(order, address)
		})
	}
	hold := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = turns.do(context.Background(), nil, turn{}, func() { <-hold })
	}()
	come := func(address string, waiting int) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ask(address) == errNoTurn {
				refused.Add(1)
			}
		}()
		for _, n := turns.count(); n != waiting; _, n = turns.count() {
			time.Sleep(time.Millisecond)
		}
	}
	for running := 0; running == 0; running, _ = turns.count() {
		time.Sleep(time.Millisecond)
	}
	for i := range 20 {
		come("192.0.2.1", i+1)
	}
	if err := ask("192.0.2.1"); err != errNoTurn {
		t.Errorf("more than there are places: %v", err)
	}
	for i, address := range []string{"192.0.2.2", "192.0.2.3"} {
		wg.Add(1)
		go func() { defer wg.Done(); _ = ask(address) }()
		for refused.Load() != int32(i+1) { // one of the crowd has to go for him
			time.Sleep(time.Millisecond)
		}
	}
	close(hold)
	wg.Wait()
	if len(order) != 20 || order[1] != "192.0.2.2" || order[2] != "192.0.2.3" {
		t.Errorf("order: %v", order)
	}
}

// Whatever comes and goes, no more wait than there are places, the longest line pays, and nothing
// of those who left stays behind.
func TestTheLongestLineMakesRoom(t *testing.T) {
	q := newTurns(1, 1, patience, patience).normal
	q.places = 50
	random := rand.New(rand.NewPCG(1, 2))
	var all []*waiter
	for step := range 20000 {
		switch {
		case random.IntN(5) < 3:
			address := fmt.Sprint(int(random.ExpFloat64() * 4))
			mine, most := 1, 0
			for at := q.lines.Front(); at != nil; at = at.Next() {
				l := at.Value.(*line)
				if most = max(most, l.len()); l.address == address {
					mine += l.len()
				}
			}
			full := q.waiting == q.places
			w := q.join(address, random.IntN(3) == 0)
			if (w == nil) != (full && most <= mine) {
				t.Fatalf("step %d: admitted %v, full %v, the longest line %d, his %d", step, w != nil, full, most, mine)
			}
			if w != nil {
				all = append(all, w)
			}
		case q.waiting > 0 && random.IntN(2) == 0:
			q.next()
		case len(all) > 0:
			if w := all[random.IntN(len(all))]; w.at != nil {
				q.leave(w)
			}
		}
		most, waiting := 0, 0
		for at := q.lines.Front(); at != nil; at = at.Next() {
			n := at.Value.(*line).len()
			most, waiting = max(most, n), waiting+n
		}
		if q.longest != most || q.waiting != waiting || waiting > q.places || len(q.byAddress) != q.lines.Len() {
			t.Fatalf("step %d: longest %d, really %d; %d wait, really %d; %d addresses in %d lines", step, q.longest, most, q.waiting, waiting, len(q.byAddress), q.lines.Len())
		}
	}
}

// With no place left, somebody from a flood of a few addresses goes for every visitor who comes.
func TestAFloodDoesNotTakeThePlaceOfOthers(t *testing.T) {
	turns := newTurns(1, 1, patience, patience)
	turns.normal.places = 60
	hold := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = turns.do(context.Background(), nil, turn{}, func() { <-hold })
	}()
	for running := 0; running == 0; running, _ = turns.count() {
		time.Sleep(time.Millisecond)
	}
	var served, refused atomic.Int32
	come := func(address string, visitor bool) {
		defer wg.Done()
		err := turns.do(context.Background(), net.ParseIP(address), turn{}, func() {})
		if visitor && err == nil {
			served.Add(1)
		} else if !visitor && err == errNoTurn {
			refused.Add(1)
		}
	}
	for i := range 300 {
		wg.Add(1)
		go come(fmt.Sprintf("198.51.100.%d", i%3), false)
	}
	for refused.Load() != 240 {
		time.Sleep(time.Millisecond)
	}
	for i := range 40 {
		wg.Add(1)
		go come(fmt.Sprintf("203.0.113.%d", i), true)
	}
	for refused.Load() != 280 {
		time.Sleep(time.Millisecond)
	}
	close(hold)
	wg.Wait()
	if served.Load() != 40 {
		t.Errorf("%d of 40 visitors are served during a flood", served.Load())
	}
}

// Answers are copied through buffers that other answers used before.
func TestAnswersDoNotMix(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte(r.URL.Query().Get("c")), 300<<10))
	})}})
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := string(rune('a' + i))
			for range 5 {
				if status, body, _ := lab.do("GET", "a.test", "/?c="+c, nil); status != 200 || body != strings.Repeat(c, 300<<10) {
					t.Errorf("%s: %d, %d bytes", c, status, len(body))
				}
			}
		}()
	}
	wg.Wait()
}

// Large headers are refused before the rules see them, over HTTP/1.1 and HTTP/2.
func TestLargeHeadersAreRefused(t *testing.T) {
	for _, try := range []struct {
		setting string
		size    int
		want    int
	}{{"", 60 << 10, 200}, {"", 80 << 10, 431}, {"128k", 100 << 10, 200}, {"5", 80 << 10, 431}} {
		t.Setenv("CLIENT_MAX_HEADER_SIZE", try.setting)
		t.Setenv("HTTP2_CLEARTEXT", "on")
		lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok"))}})
		lab.http = lab.serve(lab.e.dataServer(""), lab.e.plainListener)
		if status := lab.get("a.test", "/", "X-Long", strings.Repeat("a", try.size)); status != try.want {
			t.Errorf("CLIENT_MAX_HEADER_SIZE=%q, %d bytes: %d, want %d", try.setting, try.size, status, try.want)
		}
		tr := &http.Transport{Protocols: new(http.Protocols)}
		tr.Protocols.SetUnencryptedHTTP2(true)
		req, _ := http.NewRequest("GET", "http://"+lab.http+"/", nil)
		req.Host = "a.test"
		req.Header.Set("X-Long", strings.Repeat("a", try.size))
		res, err := tr.RoundTrip(req)
		// The client knows the limit from the server and does not send the request at all.
		if try.want == 200 && (err != nil || res.StatusCode != 200) || try.want != 200 && err == nil && res.StatusCode != try.want {
			t.Errorf("HTTP/2, CLIENT_MAX_HEADER_SIZE=%q, %d bytes: %v", try.setting, try.size, err)
		}
		if err == nil {
			_ = res.Body.Close()
		}
		tr.CloseIdleConnections()
	}
}

// Requests with large headers that wait take memory, so only so many are let in. The others
// pass, and what was counted is given back before the origin answers.
func TestLargeHeadersAreCounted(t *testing.T) {
	t.Setenv("INSPECTION_WAIT_MS", "60000")
	goOn := make(chan struct{})
	letGo := sync.OnceFunc(func() { close(goOn) })
	defer letGo() // or the origin never ends when this test fails
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Origins: []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			<-goOn
		}
	})}})
	m := lab.e.capacity.headers
	m.limit = 200 << 10
	large := []string{"User-Agent", browser, "Accept", "*/*", "Cookie", "a=" + strings.Repeat("selamat pagi ", 3000)} // 39 KB
	giveBack := takeAllTurns(lab.e.capacity)
	answers := make(chan int, 10)
	for i := range 4 {
		go func() {
			status, _, _ := lab.do("GET", "a.test", "/slow", nil, append(large, "X-Forwarded-For", fmt.Sprintf("192.0.2.%d", i+1))...)
			answers <- status
		}()
	}
	for end := time.Now().Add(patience); ; time.Sleep(time.Millisecond) {
		if _, waiting := lab.e.capacity.turns.count(); waiting == 4 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("they do not wait")
		}
	}
	if status, _, h := lab.do("GET", "a.test", "/", nil, append(large, "X-Forwarded-For", "192.0.2.9")...); status != 503 || h.Get("Retry-After") != "2" {
		t.Errorf("the fifth: %d", status)
	}
	if n := lab.e.capacity.refused.by["header_memory"]; n != 1 {
		t.Errorf("%d refusals counted", n)
	}
	giveBack()
	m.waitNoMemory(t, "all are with the origin")
	if s := lab.get("a.test", "/", large...); s != 200 {
		t.Errorf("afterwards: %d", s)
	}
	letGo()
	for range 4 {
		if s := <-answers; s != 200 {
			t.Errorf("one that waited: %d", s)
		}
	}
	m.waitNoMemory(t, "all have their answer")

	r, _ := http.NewRequest("GET", "http://a.test/", nil)
	r.Header.Set("User-Agent", browser)
	r.Header.Set("Accept", "*/*")
	r.Header.Set("Cookie", large[5])
	answered := httptest.NewRecorder()
	lab.e.ServeHTTP(answered, r)
	if answered.Code != 200 || r.Header.Get("Cookie") != "" || r.Header.Get("Accept") == "" {
		t.Errorf("%d, and %d bytes of cookies are kept after the answer", answered.Code, len(r.Header.Get("Cookie")))
	}

	// Small ones are never refused for this. Large ones do not wait with the answer, and their
	// connection ends (the client of Go hides that header).
	m.limit = 1
	r.Header.Set("Cookie", large[5])
	refused := httptest.NewRecorder()
	lab.e.ServeHTTP(refused, r)
	if refused.Code != 503 || refused.Header().Get("Connection") != "close" {
		t.Errorf("refused with %d, Connection: %q", refused.Code, refused.Header().Get("Connection"))
	}
	r.Header.Set("Cookie", large[5])
	if _, busy := m.enter(r, "192.0.2.1"); busy != errHeaderMemory || r.Header.Get("Accept") == "" || r.Header.Get("Cookie") != "" {
		t.Errorf("%v, %d bytes of cookies are kept", busy, len(r.Header.Get("Cookie")))
	}
	if s := lab.get("a.test", "/", "User-Agent", browser, "Accept", "*/*", "Cookie", "a="+strings.Repeat("a", 6000)); s != 200 {
		t.Errorf("small headers: %d", s)
	}
}

// deadlineCounter counts how often the time limit for the answer is set.
type deadlineCounter struct {
	http.ResponseWriter
	set int
}

func (d *deadlineCounter) SetWriteDeadline(time.Time) error { d.set++; return nil }

// Over HTTP/2 setting a time limit waits for the one goroutine of the connection. Thousands of
// requests stood there with their headers, before anything had counted them.
func TestRequestsOfHTTP2DoNotWaitBeforeTheyAreCounted(t *testing.T) {
	lab := startOriginLab(t)
	for major, want := range map[int]int{1: 1, 2: 0} {
		w := &deadlineCounter{ResponseWriter: httptest.NewRecorder()}
		r := httptest.NewRequest("GET", "http://a.test/", nil)
		r.ProtoMajor = major
		lab.e.withDeadlines(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			if w.set != want {
				t.Errorf("HTTP/%d: the time limit was set %d times, want %d", major, w.set, want)
			}
		})).ServeHTTP(w, r)
	}
}

// Beside the inspections there is always room for the control port. With as many tasks as
// inspections /healthz took 0.8 s in a flood.
func TestRoomBesideInspections(t *testing.T) {
	before := runtime.GOMAXPROCS(2)
	defer runtime.GOMAXPROCS(before)
	for _, c := range []struct {
		setting string
		want    int
	}{{"", 4}, {"1", 3}, {"0", 2}, {"1000", 8}} {
		runtime.GOMAXPROCS(2)
		t.Setenv("MAX_INSPECTIONS", c.setting)
		capacityFromEnv().roomBeside()
		if got := runtime.GOMAXPROCS(0); got != c.want {
			t.Errorf("MAX_INSPECTIONS=%q: %d tasks at once, want %d", c.setting, got, c.want)
		}
	}
}

// Over HTTP/2 a page that is only asked for has a body for net/http. With it the inspection would take
// two turns, and what the rules remember would wait for the second one.
func TestPagesOverHTTP2HaveNoBody(t *testing.T) {
	e := &engine{timeouts: timeoutsFromEnv()}
	for _, c := range []struct {
		major  int
		length int64
		none   bool
	}{{2, 0, true}, {3, 0, true}, {2, -1, false}, {2, 5, false}, {1, -1, false}} {
		r := httptest.NewRequest("GET", "/", io.NopCloser(strings.NewReader("hello")))
		r.ProtoMajor, r.ContentLength = c.major, c.length
		e.withDeadlines(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if (r.Body == http.NoBody) != c.none {
				t.Errorf("HTTP/%d with %d bytes: no body is %v", c.major, c.length, !c.none)
			}
		})).ServeHTTP(httptest.NewRecorder(), r)
	}
}

// Who sends his form slowly gets the same answer. The transaction does not wait for him.
func TestSlowFormsAreJudgedTheSame(t *testing.T) {
	waf := policyHandler(t, "block", "standard").waf()
	for name, c := range map[string]struct {
		target, body string
		status       int
	}{
		"honest":              {"/kirim?kelas=7", "nama=Budi&jawaban=selamat+pagi", 200},
		"attack in the body":  {"/kirim", "id=1%27%20UNION%20SELECT%20password%20FROM%20users--%20-", 403},
		"half of it in each":  {"/kirim?a=%3Cb+onclick%3D1", "b=..%2F..%2Fetc%2Fpasswd", 403},
		"attack in the names": {"/kirim", "%3Cscript%3Ealert(1)%3C%2Fscript%3E=1", 403},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			send := func(pause time.Duration) detectResult {
				pr, pw := io.Pipe()
				go func() {
					_, _ = io.WriteString(pw, c.body[:3])
					time.Sleep(pause)
					_, _ = io.WriteString(pw, c.body[3:])
					_ = pw.Close()
				}()
				r := httptest.NewRequest("POST", "https://"+crsTestHost+c.target, pr)
				for k, v := range map[string]string{"User-Agent": browser, "Accept": "*/*", "Content-Type": "application/x-www-form-urlencoded", "Content-Length": fmt.Sprint(len(c.body))} {
					r.Header.Set(k, v)
				}
				return serveCoraza(waf, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }), httptest.NewRecorder(), r, "slow")
			}
			fast, slow := send(0), send(lateBody+200*time.Millisecond)
			if fast.Status != c.status || fmt.Sprintf("%+v", fast) != fmt.Sprintf("%+v", slow) {
				t.Errorf("want %d\n%+v\n%+v", c.status, fast, slow)
			}
		})
	}
}

// Long answers that a whole school hands in at once are no flood either, as long as there is memory
// for what waits.
func TestABurstOfLargeBodies(t *testing.T) {
	const wait = 30 * time.Millisecond
	bodies := newBodyMemory(100<<10, &refusalCount{})
	turns := newTurns(1, 1, wait, wait)
	turns.heavy.scarce = bodies.scarce
	ask := func() (time.Duration, error) {
		began := time.Now()
		err := turns.do(context.Background(), net.ParseIP("192.0.2.1"), turn{heavy: true}, func() {})
		return time.Since(began), err
	}
	if turns.take(context.Background(), &turns.heavy, nil, turn{}, wait) != nil {
		t.Fatal("no turn")
	}
	lease := &memoryLease{memory: bodies}
	bodies.add(lease, 80<<10)
	if took, err := ask(); err != errNoHeavyTurn || took < wait || took > heavyBurst/2*wait {
		t.Errorf("while memory is scarce: %v after %v", err, took)
	}
	bodies.add(lease, -80<<10)
	time.AfterFunc(4*wait, func() { turns.giveBack(&turns.heavy) })
	if took, err := ask(); err != nil || took < 3*wait {
		t.Errorf("with enough memory: %v after %v", err, took)
	}
	if turns.take(context.Background(), &turns.heavy, nil, turn{}, wait) != nil {
		t.Fatal("no turn")
	}
	if took, err := ask(); err != errNoHeavyTurn || took < heavyBurst*wait {
		t.Errorf("a queue that does not end: %v after %v", err, took)
	}
}

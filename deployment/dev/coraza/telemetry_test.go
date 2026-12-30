package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClickHouse keeps the rows it accepted. fail decides per insert about the answer.
type fakeClickHouse struct {
	*httptest.Server
	mu   sync.Mutex
	rows []map[string]any
	urls []string
	size []int // bytes of each insert
	fail func(try int) int
	try  int
}

func newFakeClickHouse(t *testing.T, fail func(try int) int) *fakeClickHouse {
	t.Helper()
	f := &fakeClickHouse{fail: fail}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		defer f.mu.Unlock()
		f.try++
		if status := f.fail(f.try); status != 0 {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "Code: 1. DB::Exception: row {secret-row} (TABLE_IS_READ_ONLY)")
			return
		}
		f.urls, f.size = append(f.urls, r.URL.String()), append(f.size, len(body))
		for _, line := range bytes.Split(bytes.TrimSpace(body), []byte("\n")) {
			var row map[string]any
			if err := json.Unmarshal(line, &row); err != nil {
				t.Errorf("row %q: %v", line, err)
			}
			f.rows = append(f.rows, row)
		}
	}))
	t.Cleanup(f.Close)
	t.Setenv("CLICKHOUSE_URL", strings.Replace(f.URL, "http://", "http://waf:geheim@", 1))
	return f
}

func (f *fakeClickHouse) stored(table string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []map[string]any
	for _, row := range f.rows {
		if _, event := row["request_id"]; event == (table == "waf_events") {
			out = append(out, row)
		}
	}
	return out
}

// settle waits for so many events, which may come a little after the answers, and stores them.
func (f *fakeClickHouse) settle(e *engine, events int64) {
	for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if rows := e.events.rows; rows.writtenRows()+int64(rows.status().Queued) >= events {
			break
		}
	}
	e.closeTelemetry()
}

func alwaysUp(int) int { return 0 }

// gotls17, dash4: nothing is lost while the database is away for a while.
func TestClickHouseOutage(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	f := newFakeClickHouse(t, func(try int) int {
		if try <= 3 {
			return http.StatusInternalServerError
		}
		return 0
	})
	target, err := chTargetFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	s := newCHSink(target, "waf_events", 1<<20)
	s.interval, s.firstPause = 5*time.Millisecond, 5*time.Millisecond
	s.start()
	for i := range 60 {
		s.add(jsonLine(chEvent(wafEvent{RequestID: itoa(i), Action: "blocked", EventTime: "2026-12-23 01:02:03.004"})), true)
	}
	s.close(10 * time.Second)
	seen := map[any]bool{}
	for _, row := range f.stored("waf_events") {
		if seen[row["request_id"]] || row["event_time"] != "2026-12-23 01:02:03.004" {
			t.Errorf("row %v", row)
		}
		seen[row["request_id"]] = true
	}
	if st := s.status(); len(seen) != 60 || st.Dropped != 0 || st.Queued != 0 || s.writtenRows() != 60 {
		t.Errorf("%d rows, %+v", len(seen), st)
	}
	if text := out.String(); strings.Contains(text, "geheim") || strings.Contains(text, "secret-row") || !strings.Contains(text, "TABLE_IS_READ_ONLY") {
		t.Errorf("log:\n%s", text)
	}
}

// dash4: when memory is full, ordinary traffic goes first, and the number is known.
func TestClickHouseQueueIsBounded(t *testing.T) {
	newFakeClickHouse(t, func(int) int { return http.StatusServiceUnavailable })
	target, _ := chTargetFromEnv()
	s := newCHSink(target, "waf_events", 10000)
	row := bytes.Repeat([]byte("x"), 100)
	for range 50 {
		s.add(row, true)
	}
	for range 200 {
		s.add(row, false)
	}
	if s.attacks.len() != 50 || s.ordinary.len() != 50 || s.status().Dropped != 150 || s.bytes != 10000 {
		t.Errorf("%d attacks, %d others, %+v", s.attacks.len(), s.ordinary.len(), s.status())
	}
	start := time.Now()
	s.close(300 * time.Millisecond)
	if d := time.Since(start); d > 3*time.Second || s.status().Dropped != 250 {
		t.Errorf("closed after %v: %+v", d, s.status())
	}
}

func (f *fakeClickHouse) waitRows(t *testing.T, want int, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for {
		f.mu.Lock()
		n := len(f.rows)
		f.mu.Unlock()
		if n >= want {
			return time.Since(start)
		}
		if time.Since(start) > limit {
			t.Fatalf("%d rows after %v, want %d", n, limit, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (f *fakeClickHouse) inserts() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.size)
}

// scale-cost-10: ClickHouse has five times the work with small inserts, but people look at the
// page because of the attacks.
func TestClickHouseGetsFewInserts(t *testing.T) {
	f := newFakeClickHouse(t, alwaysUp)
	target, _ := chTargetFromEnv()
	s := newCHSink(target, "waf_events", 32<<20)
	if s.interval != 5*time.Second || s.attackWait != time.Second {
		t.Fatalf("waits %v, attacks %v", s.interval, s.attackWait)
	}
	s.attackWait = 300 * time.Millisecond
	s.start()
	row := func(id string) []byte { return jsonLine(wafEvent{RequestID: id}) }
	for i := range 4900 {
		s.add(row(itoa(i)), false)
	}
	time.Sleep(600 * time.Millisecond)
	if n := f.inserts(); n != 0 {
		t.Fatalf("%d inserts although nothing is urgent", n)
	}
	s.add(row("attack"), true) // takes along what waits
	if took := f.waitRows(t, 4901, patience); took > 2*time.Second || f.inserts() != 1 {
		t.Errorf("the attack came after %v, %d inserts", took, f.inserts())
	}
	for i := range 20 { // the next ones share an insert
		s.add(row("more"+itoa(i)), true)
		time.Sleep(5 * time.Millisecond)
	}
	f.waitRows(t, 4921, patience)
	if n := f.inserts(); n > 3 {
		t.Errorf("%d inserts for 20 attacks in a tenth of a second", n)
	}
	before := f.inserts()
	for i := range 15000 {
		s.add(row(itoa(i)), false)
	}
	f.waitRows(t, 4921+15000-chWakeRows, patience)
	if n := f.inserts() - before; n > 4 {
		t.Errorf("%d inserts for 15,000 rows", n)
	}
	s.close(10 * time.Second)
	if n := len(f.stored("waf_events")); n != 4921+15000 || s.status().Dropped != 0 {
		t.Errorf("%d rows, %+v", n, s.status())
	}
}

// With a small CLICKHOUSE_BUFFER_MB nothing may wait until the memory is full: the database is there.
func TestClickHouseSmallBufferLosesNothing(t *testing.T) {
	f := newFakeClickHouse(t, alwaysUp)
	target, _ := chTargetFromEnv()
	s := newCHSink(target, "waf_events", 1<<20)
	s.start()
	row := jsonLine(chEvent(wafEvent{RequestID: "x", Action: "allowed", Path: "/" + strings.Repeat("pa/", 100)}))
	for range 30 {
		for range 200 {
			s.add(row, false)
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.close(10 * time.Second)
	if st := s.status(); st.Dropped != 0 || len(f.stored("waf_events")) != 6000 {
		t.Errorf("%d rows of %d bytes stored, %+v", len(f.stored("waf_events")), len(row), st)
	}
}

// ClickHouse stored a batch, but the answer came too late: the second try is no second batch.
func TestClickHouseGetsATokenForEachBatch(t *testing.T) {
	var mu sync.Mutex
	tries := map[string]int{}
	rows := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		q := r.URL.Query()
		token := q.Get("insert_deduplication_token")
		mu.Lock()
		tries[token]++
		first := tries[token] == 1
		if first {
			rows += bytes.Count(body, []byte("\n"))
		}
		mu.Unlock()
		if token == "" || q.Get("deduplicate_blocks_in_dependent_materialized_views") != "1" {
			t.Errorf("asked %s", r.URL.RawQuery)
		}
		if first {
			<-r.Context().Done()
		}
	}))
	defer srv.Close()
	t.Setenv("CLICKHOUSE_URL", srv.URL)
	target, _ := chTargetFromEnv()
	s := newCHSink(target, "waf_events", 1<<20)
	s.client.Timeout, s.firstPause = 200*time.Millisecond, time.Millisecond
	s.start()
	for i := range 3 {
		s.add(jsonLine(wafEvent{RequestID: itoa(i)}), true)
		for end := time.Now().Add(patience); s.writtenRows() != int64(i+1); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("batch %d is not stored: %+v", i, s.status())
			}
		}
	}
	s.close(5 * time.Second)
	if rows != 3 || len(tries) != 3 {
		t.Errorf("%d rows, tries by token: %v", rows, tries)
	}
}

// Rows of a flood of long addresses are ten times the usual size: the inserts must not be.
func TestClickHouseInsertsAreBounded(t *testing.T) {
	f := newFakeClickHouse(t, alwaysUp)
	target, _ := chTargetFromEnv()
	s := newCHSink(target, "waf_events", 32<<20)
	long := jsonLine(wafEvent{RequestID: "x", Path: strings.Repeat("p", 2000)})
	for range 8000 {
		s.add(long, false)
	}
	s.start()
	f.waitRows(t, 2000, 2*time.Second) // so much waits that it goes without any delay
	s.close(10 * time.Second)
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.size {
		if n > chBatchBytes+len(long) {
			t.Errorf("an insert of %d bytes", n)
		}
	}
	if len(f.rows) != 8000 {
		t.Errorf("%d rows", len(f.rows))
	}
}

// What reaches the database, and dash6: only attacks count as attacks.
func TestClickHouseRows(t *testing.T) {
	f := newFakeClickHouse(t, alwaysUp)
	o := testOrigin(t, func(w http.ResponseWriter, _ *http.Request) { time.Sleep(60 * time.Millisecond) })
	lab := startOriginLab(t,
		site{Domain: "rows.test", Mode: "block", Policy: "basic", Origins: []origin{o}, BypassRules: []bypassRule{{Path: "/lewat"}}},
		site{Domain: "check.test", Origins: []origin{o}, Challenge: challengeCfg{Enabled: true}})
	token := "abcdefghijklmnopqrstuvwxyz0123456789"
	lab.get("rows.test", "/reset/token/"+token+"?q=rahasia", "User-Agent", strings.Repeat("a", 2000))
	lab.get("rows.test", "/lewat?q=rahasia")
	lab.get("rows.test", "/cari?q=rahasia%27+OR+1%3D1--+-")
	lab.get("check.test", "/")
	before := time.Now().UTC().Add(-time.Minute).Format(chTimeLayout)
	lab.e.closeTelemetry()

	rows := f.stored("waf_events")
	actions := map[string]int{}
	for _, row := range rows {
		action := fmt.Sprint(row["action"])
		actions[action]++
		text := string(jsonLine(row))
		if strings.Contains(text, "rahasia") || strings.Contains(text, token) || len(fmt.Sprint(row["user_agent"])) > 512 {
			t.Errorf("private or long data: %s", text)
		}
		if attack := action == "blocked"; attack != (row["threat"] != "none") {
			t.Errorf("%s with threat %v", action, row["threat"])
		}
		if row["event_time"].(string) < before || row["waf_time_ms"].(float64) < 1 {
			t.Errorf("times: %s", text)
		}
		if action == "allowed" && row["request_time_ms"].(float64) < 60 {
			t.Errorf("the origin needed 60 ms: %s", text)
		}
	}
	if actions["allowed"] != 2 || actions["blocked"] != 1 || actions["challenged"] != 1 || len(rows) != 4 {
		t.Errorf("actions: %v", actions)
	}
	for _, u := range f.urls { // the times are in the event, so there is no second table
		if !strings.Contains(u, "input_format_skip_unknown_fields=1") || !strings.Contains(u, "waf_events") {
			t.Errorf("insert %s", u)
		}
	}
}

// gotls23: the visitor's slow line and an open WebSocket are not our time.
func TestLatencyLeavesTheVisitorOut(t *testing.T) {
	f := newFakeClickHouse(t, alwaysUp)
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			_, _ = io.Copy(io.Discard, r.Body)
			return
		}
		c, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		time.Sleep(700 * time.Millisecond)
	})
	lab := startOriginLab(t, site{Domain: "slow.test", Mode: "block", Policy: "basic", Origins: []origin{o}})

	c, err := net.Dial("tcp", lab.http)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "POST /slow HTTP/1.1\r\nHost: slow.test\r\nUser-Agent: x\r\nAccept: */*\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 8\r\n\r\nabc=")
	time.Sleep(700 * time.Millisecond)
	fmt.Fprint(c, "defg")
	if resp, err := http.ReadResponse(bufio.NewReader(c), nil); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%v, %v", resp, err)
	}
	if a := lab.raw(3*time.Second, "GET /socket HTTP/1.1\r\nHost: slow.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"); !strings.Contains(a, " 101 ") {
		t.Fatalf("no WebSocket: %.200q", a)
	}
	f.settle(lab.e, 2) // the event of the WebSocket comes after its connection was closed
	rows := f.stored("waf_events")
	if len(rows) != 2 {
		t.Fatalf("%d rows", len(rows))
	}
	for _, row := range rows {
		if row["request_time_ms"].(float64) > 400 || row["waf_time_ms"].(float64) > 400 {
			t.Errorf("%s", jsonLine(row))
		}
	}
}

// A disk that hangs holds up neither visitors nor /status.
func TestSlowDiskDelaysNobody(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	lab := startOriginLab(t, site{Domain: "disk.test", Mode: "block", Policy: "basic", Origins: []origin{testOrigin(t, answer("ok"))}})
	audit := lab.e.events.security
	audit.mu.Lock() // as while a write hangs
	start := time.Now()
	for range 3 {
		if got := lab.get("disk.test", "/?q=1%27+OR+1%3D1--+-"); got != http.StatusForbidden {
			t.Errorf("status %d", got)
		}
	}
	log, _ := lab.e.sinks()
	d := time.Since(start)
	audit.mu.Unlock()
	if d > 3*time.Second || log.Dropped != 0 {
		t.Errorf("%v, %+v", d, log)
	}
	if rows := waitAuditRows(t, logs+"/blocked-"+time.Now().UTC().Format(logDayLayout)+".jsonl", 3); len(rows) != 3 {
		t.Errorf("%d rows", len(rows))
	}
}

func TestStatsFile(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	lab := startOriginLab(t, site{Domain: "stats.test", Mode: "block", Policy: "basic", Origins: []origin{testOrigin(t, answer("halo"))}})
	lab.get("stats.test", "/")
	lab.get("stats.test", "/?q=1%27+OR+1%3D1--+-")
	lab.get("unknown.test", "/")
	lab.do("POST", "stats.test", "/", strings.NewReader("a=12345"), "Content-Type", "application/x-www-form-urlencoded")
	lab.e.closeTelemetry()
	files, _ := filepath.Glob(logs + "/stats-*.jsonl")
	sums := map[string]*minuteStats{"stats.test": {}, "": {}}
	for _, name := range files {
		content, _ := os.ReadFile(name)
		for _, line := range strings.Split(strings.TrimSpace(string(content)), "\n") {
			var m minuteStats
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				t.Fatal(err)
			}
			if at, err := time.Parse(time.RFC3339, m.Time); err != nil || at.Second() != 0 || m.Node == "" || sums[m.Host] == nil {
				t.Fatalf("line %s", line)
			}
			sum := sums[m.Host]
			sum.Requests += m.Requests
			sum.Blocked += m.Blocked
			sum.S2xx += m.S2xx
			sum.S4xx += m.S4xx
			sum.BytesIn += m.BytesIn
			sum.BytesOut += m.BytesOut
			for _, n := range m.LatHist {
				sum.LatHist[0] += n
			}
		}
	}
	if s := sums["stats.test"]; s.Requests != 3 || s.Blocked != 1 || s.S2xx != 2 || s.S4xx != 1 || s.BytesIn != 7 || s.BytesOut < 8 || s.LatHist[0] != 3 {
		t.Errorf("%+v", s)
	}
	if s := sums[""]; s.Requests != 1 {
		t.Errorf("unknown host: %+v", s)
	}
}

func TestMetrics(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "m.test", Mode: "block", Policy: "basic", Origins: []origin{testOrigin(t, answer("halo"))}})
	lab.get("m.test", "/")
	lab.get("m.test", "/?q=1%27+OR+1%3D1--+-")
	lab.get("evil\"name.test", "/")
	status, text := lab.control("GET", "/metrics", "", "")
	if status != http.StatusOK {
		t.Fatal(status)
	}
	for _, want := range []string{
		`aerish_build_info{version="`, "\naerish_sites 1\n", "\naerish_config_ok 1\n",
		`aerish_requests_total{site="m.test",action="allowed"} 1`,
		`aerish_requests_total{site="m.test",action="blocked"} 1`,
		`aerish_responses_total{site="m.test",class="4xx"} 1`,
		`aerish_request_duration_seconds_bucket{site="m.test",le="+Inf"} 2`,
		`aerish_request_duration_seconds_count{site="m.test"} 2`,
		`aerish_attacks_total{threat="sql_injection",action="blocked"} 1`,
		`aerish_origin_up{site="m.test",origin="`, `aerish_sink_enabled{sink="clickhouse_events"} 0`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing: %s", want)
		}
	}
	if strings.Contains(text, "evil") {
		t.Error("a name from a request became a label")
	}
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		if name, _, _ := strings.Cut(strings.TrimPrefix(line, "# TYPE "), " "); !strings.HasPrefix(line, "# HELP aerish_") && !strings.HasPrefix(name, "aerish_") {
			t.Errorf("line %q", line)
		}
	}
	if got := labelEscapes.Replace("a\"b\\c\nd"); got != `a\"b\\c\nd` {
		t.Errorf("escaped: %s", got)
	}
}

// Prometheus asks for gzip. What it unpacks is what others get, and who does not ask gets text.
func TestMetricsPacked(t *testing.T) {
	origins := []origin{testOrigin(t, answer("halo"))}
	sites := make([]site, 200)
	for i := range sites {
		sites[i] = site{Domain: fmt.Sprintf("s%d.test", i), Origins: origins}
	}
	lab := startOriginLab(t, sites...)
	for i := range 20 {
		lab.get(sites[i].Domain, "/")
	}
	ask := func(accept string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/metrics", nil)
		r.RemoteAddr = "127.0.0.1:1"
		if accept != "" {
			r.Header.Set("Accept-Encoding", accept)
		}
		w := httptest.NewRecorder()
		lab.e.controlHandler().ServeHTTP(w, r)
		return w
	}
	plain, packed := ask(""), ask("gzip")
	if plain.Header().Get("Content-Encoding") != "" || packed.Header().Get("Content-Encoding") != "gzip" || packed.Header().Get("Content-Type") != plain.Header().Get("Content-Type") {
		t.Fatalf("headers: %v and %v", plain.Header(), packed.Header())
	}
	if packed.Body.Len()*8 > plain.Body.Len() {
		t.Errorf("%d bytes packed, %d not", packed.Body.Len(), plain.Body.Len())
	}
	z, err := gzip.NewReader(packed.Body)
	if err != nil {
		t.Fatal(err)
	}
	text, err := io.ReadAll(z)
	if err != nil || !strings.HasSuffix(string(text), "\n") || strings.Count(string(text), "\n") != strings.Count(plain.Body.String(), "\n") {
		t.Errorf("unpacked: %v, %d lines, want %d", err, strings.Count(string(text), "\n"), strings.Count(plain.Body.String(), "\n"))
	}
}

// What an autoscaler and the question "what does it cost" need.
func TestMetricsOfTheLoad(t *testing.T) {
	arrived, goOn := make(chan bool, 3), make(chan bool)
	lab := startOriginLab(t, site{Domain: "slow.test", Origins: []origin{testOrigin(t, func(http.ResponseWriter, *http.Request) { arrived <- true; <-goOn })}})
	value := func(name string) float64 {
		_, text := lab.control("GET", "/metrics", "", "")
		_, rest, ok := strings.Cut(text, "\n"+name+" ")
		if !ok {
			t.Fatalf("no %s", name)
		}
		n, err := strconv.ParseFloat(rest[:strings.IndexByte(rest, '\n')], 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := value("aerish_requests_running"); n != 0 {
		t.Errorf("%v requests before the first one", n)
	}
	var wg sync.WaitGroup
	for range 3 {
		wg.Add(1)
		go func() { defer wg.Done(); lab.get("slow.test", "/") }()
	}
	for range 3 {
		<-arrived
	}
	if n := value("aerish_requests_running"); n != 3 {
		t.Errorf("%v requests are open, want 3", n)
	}
	close(goOn)
	wg.Wait()
	for end := time.Now().Add(patience); value("aerish_requests_running") != 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("requests stay counted after their end")
		}
	}
	before := value("aerish_cpu_seconds_total")
	for start := time.Now(); time.Since(start) < 100*time.Millisecond; {
		_ = strings.Repeat("x", 100)
	}
	if after := value("aerish_cpu_seconds_total"); after <= before || after > before+60 {
		t.Errorf("processor time went from %v to %v", before, after)
	}
}

func TestTelemetryWithManyRequests(t *testing.T) {
	t.Setenv("SECURITY_LOG_DIR", t.TempDir())
	f := newFakeClickHouse(t, alwaysUp)
	lab := startOriginLab(t, site{Domain: "many.test", Mode: "block", Policy: "basic", Origins: []origin{testOrigin(t, answer("ok"))}})
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 25 {
				lab.get("many.test", "/?q="+[]string{"halo", "1%27+OR+1%3D1--+-"}[i%2])
				lab.control("GET", "/metrics", "", "")
				lab.e.status()
			}
		}()
	}
	wg.Wait()
	lab.e.closeTelemetry()
	if n := len(f.stored("waf_events")); n != 200 {
		t.Errorf("%d events", n)
	}
	if n := lab.e.events.security.writtenEvents(); n != 96 {
		t.Errorf("%d events in the security log", n)
	}
}

func BenchmarkTrackAndFinish(b *testing.B) {
	b.Setenv("SECURITY_LOG_DIR", "")
	e := newEngine(filepath.Join(b.TempDir(), "sites.json"), "standard", "")
	defer e.close()
	r := httptest.NewRequest("GET", "/halaman", nil)
	b.ReportAllocs()
	for range b.N {
		q := &reqInfo{start: time.Now(), ip: net.IPv4(192, 0, 2, 1)}
		w := e.track(httptest.NewRecorder(), r, q)
		w.WriteHeader(http.StatusOK)
		e.finish(r, q, wafEvent{RequestID: "x", Action: "allowed", StatusCode: 200}, 0)
	}
}

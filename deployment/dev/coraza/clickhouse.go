package main

// Shipping rows to ClickHouse without ever delaying a request: add() puts a row in
// memory, one goroutine inserts batches. Ordinary traffic waits up to 5 seconds for others,
// because ClickHouse has five times the work with small inserts; an attack waits a second at
// most, so that people see it at once. While the database is away the batch is tried
// again with growing pauses and rows collect up to a fixed amount of memory; then the
// oldest rows go first, ordinary traffic before attacks, and every lost row is counted.
//
// When the connection breaks after ClickHouse stored a batch but before it answered, the batch
// is sent again. Its token tells ClickHouse that it has these rows already; tables of older
// installations do not remember tokens, there request_id tells such rows apart.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	chBatchRows    = 10000
	chBatchBytes   = 4 << 20 // the rows of a flood of long addresses are ten times the usual size
	chWakeRows     = 5000    // insert at once when this many rows wait
	chInterval     = 5 * time.Second
	chAttackWait   = time.Second // between two inserts because of an attack
	chRefusedTries = 3
	chShutdownTime = 5 * time.Second
)

// chTarget is where to insert, from CLICKHOUSE_URL and CLICKHOUSE_DB.
type chTarget struct {
	base       url.URL
	user, pass string
	db         string
}

// chTargetFromEnv returns nil without error when CLICKHOUSE_URL is not set. The error
// never contains the address, because the password is part of it.
func chTargetFromEnv() (*chTarget, error) {
	raw := strings.TrimSpace(os.Getenv("CLICKHOUSE_URL"))
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("CLICKHOUSE_URL is not a valid http or https address")
	}
	t := &chTarget{db: env("CLICKHOUSE_DB", "aerish")}
	if u.User != nil {
		t.user = u.User.Username()
		t.pass, _ = u.User.Password()
		u.User = nil
	}
	u.RawQuery, u.Fragment = "", ""
	t.base = *u
	return t, nil
}

// chLane is a first-in first-out list of encoded rows.
type chLane struct {
	rows [][]byte
	head int
}

func (l *chLane) len() int      { return len(l.rows) - l.head }
func (l *chLane) push(r []byte) { l.rows = append(l.rows, r) }
func (l *chLane) popRow() []byte {
	row := l.rows[l.head]
	l.rows[l.head] = nil
	l.head++
	if l.head > 1024 && l.head*2 > len(l.rows) {
		l.rows = append([][]byte(nil), l.rows[l.head:]...)
		l.head = 0
	}
	return row
}

// chSink ships the rows of one table. A nil *chSink is a sink that is switched off.
type chSink struct {
	table      string
	insertURL  string
	user, pass string
	client     *http.Client
	maxBytes   int
	interval   time.Duration // longest time a row waits for others
	attackWait time.Duration // the same for an attack
	firstPause time.Duration // after the first failure; doubles up to maxPause
	maxPause   time.Duration

	mu        sync.Mutex
	attacks   chLane
	ordinary  chLane
	bytes     int
	inFlight  int // rows taken out of the lanes and not confirmed yet
	dropped   int64
	written   int64
	lastError string
	logged    time.Time // last line about a failure

	starting sync.Once
	stopping sync.Once

	wake chan struct{}
	stop chan struct{}
	done chan struct{}
	life context.Context // ends when the time for the last inserts is over
	kill context.CancelFunc
}

func newCHSink(target *chTarget, table string, maxBytes int) *chSink {
	if target == nil {
		return nil
	}
	u := target.base
	u.RawQuery = url.Values{
		"query": {"INSERT INTO " + target.db + "." + table + " FORMAT JSONEachRow"},
		// Tables of older installations lack columns that this version may send.
		"input_format_skip_unknown_fields": {"1"},
		// So that a token also counts for the table behind the landing table.
		"deduplicate_blocks_in_dependent_materialized_views": {"1"},
	}.Encode()
	s := &chSink{
		table: table, insertURL: u.String(), user: target.user, pass: target.pass,
		client: &http.Client{Timeout: 10 * time.Second}, maxBytes: maxBytes,
		interval: chInterval, attackWait: chAttackWait, firstPause: time.Second, maxPause: 30 * time.Second,
		wake: make(chan struct{}, 1), stop: make(chan struct{}), done: make(chan struct{}),
	}
	s.life, s.kill = context.WithCancel(context.Background())
	log.Printf("[aerish-coraza] shipping %s to ClickHouse at %s", table, target.base.Host)
	return s
}

// add queues one encoded row. It never blocks for longer than a memory copy.
func (s *chSink) add(row []byte, attack bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	if attack {
		s.attacks.push(row)
	} else {
		s.ordinary.push(row)
	}
	s.bytes += len(row)
	for s.bytes > s.maxBytes {
		s.dropOldest()
	}
	now := attack || s.plenty()
	s.mu.Unlock()
	if now {
		select {
		case s.wake <- struct{}{}:
		default:
		}
	}
}

// plenty says that an insert is worth it, or that a small CLICKHOUSE_BUFFER_MB is half full:
// waiting for more would lose rows although the database is there. It needs mu.
func (s *chSink) plenty() bool {
	return s.attacks.len()+s.ordinary.len() >= chWakeRows || s.bytes >= min(chBatchBytes, s.maxBytes/2)
}

func (s *chSink) dropOldest() {
	lane := &s.ordinary
	if lane.len() == 0 {
		lane = &s.attacks
	}
	s.bytes -= len(lane.popRow())
	s.dropped++
}

func (s *chSink) take() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	var batch [][]byte
	for size := 0; len(batch) < chBatchRows && size < chBatchBytes; {
		lane := &s.attacks
		if lane.len() == 0 {
			lane = &s.ordinary
		}
		if lane.len() == 0 {
			break
		}
		row := lane.popRow()
		s.bytes -= len(row)
		size += len(row)
		batch = append(batch, row)
	}
	s.inFlight = len(batch)
	return batch
}

// start begins shipping; it ends with close.
func (s *chSink) start() {
	if s != nil {
		s.starting.Do(func() { go s.ship() })
	}
}

func (s *chSink) ship() {
	defer close(s.done)
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	var last time.Time // insert
	for stopping := false; !stopping; {
		select {
		case <-s.stop:
			stopping = true
		case <-ticker.C:
		case <-s.wake:
			stopping = s.gather(last)
		}
		// Rows that arrive during an insert wait for the next round unless there are many:
		// ClickHouse suffers from a stream of tiny inserts.
		for batch := s.take(); len(batch) > 0; batch = s.take() {
			s.deliver(batch)
			last = time.Now()
			ticker.Reset(s.interval)
			if !stopping && !s.enough() {
				break
			}
		}
	}
}

// gather waits for others that belong into the same insert, because an attack seldom comes
// alone. It returns true when the engine stops.
func (s *chSink) gather(last time.Time) bool {
	timer := time.NewTimer(s.attackWait - time.Since(last))
	defer timer.Stop()
	for !s.enough() {
		select {
		case <-timer.C:
			return false
		case <-s.wake:
		case <-s.stop:
			return true
		}
	}
	return false
}

func (s *chSink) enough() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.plenty()
}

// deliver tries until the batch is stored, refused for good, or time is up at shutdown.
func (s *chSink) deliver(batch [][]byte) {
	body := bytes.Join(batch, nil)
	clear(batch) // the copy is enough
	token := newRequestID()
	pause := s.firstPause
	for try := 1; ; try++ {
		refused, err := s.insert(body, token)
		if err == nil {
			s.settle(len(batch), 0, "")
			return
		}
		s.noteFailure(err)
		// "Bad request" means ClickHouse understood and does not want these rows. Trying
		// for ever would keep all later rows from being stored.
		if refused && try >= chRefusedTries {
			s.settle(0, len(batch), err.Error())
			return
		}
		if !s.pauseBeforeRetry(pause) {
			s.settle(0, len(batch), err.Error())
			return
		}
		pause = min(2*pause, s.maxPause)
	}
}

// pauseBeforeRetry reports false when the time for the last inserts is over.
func (s *chSink) pauseBeforeRetry(pause time.Duration) bool {
	timer := time.NewTimer(pause)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-s.life.Done():
	case <-s.stop: // shutting down: keep trying, but in short steps
		short := time.NewTimer(min(pause, 250*time.Millisecond))
		defer short.Stop()
		select {
		case <-short.C:
		case <-s.life.Done():
		}
	}
	return s.life.Err() == nil
}

func (s *chSink) settle(stored, lost int, lastError string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastError != "" && lastError == "" {
		log.Printf("[aerish-coraza] ClickHouse accepts %s again; rows lost since start: %d", s.table, s.dropped)
	}
	s.inFlight = 0
	s.written += int64(stored)
	s.dropped += int64(lost)
	s.lastError = lastError
	if lastError == "" {
		s.logged = time.Time{}
	}
}

func (s *chSink) noteFailure(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastError = err.Error()
	if now := time.Now(); s.logged.IsZero() || now.Sub(s.logged) >= time.Minute {
		s.logged = now
		log.Printf("[aerish-coraza] ClickHouse does not take %s, will try again (%d rows wait, %d lost since start): %v",
			s.table, s.inFlight+s.attacks.len()+s.ordinary.len(), s.dropped, err)
	}
}

// insert sends a batch. token is the same for each try of it.
func (s *chSink) insert(body []byte, token string) (refused bool, err error) {
	req, err := http.NewRequestWithContext(s.life, http.MethodPost, s.insertURL+"&insert_deduplication_token="+token, bytes.NewReader(body))
	if err != nil {
		return true, errors.New("the ClickHouse address cannot be used")
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	if s.user != "" {
		req.SetBasicAuth(s.user, s.pass)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the address and the SQL text
		}
		return false, err
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 300 {
		return false, nil
	}
	refused = resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusRequestEntityTooLarge
	return refused, fmt.Errorf("HTTP %d%s", resp.StatusCode, chErrorName(answer))
}

var chErrorNames = regexp.MustCompile(`\(([A-Z][A-Z0-9_]{4,60})\)`)

// chErrorName finds the name of the error, for example UNKNOWN_TABLE. The full text may
// quote the rows that were sent, so it is not logged.
func chErrorName(answer []byte) string {
	all := chErrorNames.FindAllSubmatch(answer, -1)
	if len(all) == 0 {
		return ""
	}
	return " " + string(all[len(all)-1][1])
}

// close ships what is queued, for at most limit, and stops the goroutine.
func (s *chSink) close(limit time.Duration) {
	if s == nil {
		return
	}
	s.start()
	timer := time.AfterFunc(limit, s.kill)
	defer timer.Stop()
	s.stopping.Do(func() { close(s.stop) })
	<-s.done
	s.kill()
	if st := s.status(); st.LastError != "" {
		log.Printf("[aerish-coraza] ClickHouse was away at shutdown; %d %s rows lost since start", st.Dropped, s.table)
	}
}

func (s *chSink) status() sinkStatus {
	if s == nil {
		return sinkStatus{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return sinkStatus{
		Enabled: true, Queued: s.inFlight + s.attacks.len() + s.ordinary.len(),
		Dropped: s.dropped, LastError: s.lastError,
	}
}

func (s *chSink) writtenRows() int64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.written
}

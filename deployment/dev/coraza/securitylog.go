package main

// The local security log: what the WAF blocked (blocked-*.jsonl) and what it only
// recognised (detected-*.jsonl: monitor mode, or a score below the blocking threshold).
// The Console reads it, and without ClickHouse it is the only record of attacks, so an
// attacker must not be able to stop it or to push others out of it:
//   - long fields are cut, a line stays below 8 KB;
//   - a flood of the same event is written in full only at first, the rest as one line
//     per minute with "repeat": n (see floodGuard);
//   - a full file is continued in the next one, a full disk is retried with every event.
//
// Never written: query strings, bodies, header and cookie values, user agents, matched
// values. matched_vars holds rule ids and the names of variables only.

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxAuditPath   = 1024
	maxAuditVars   = 1024
	maxAuditHost   = 253
	maxAuditDetail = 256
	maxAuditWord   = 64 // method, address, rule id and other short fields
)

// securityAuditEvent is one line. timestamp is the end of the request.
//
// A line with repeat = n stands for n more events with the same action, host, client_ip,
// threat and rule_id that have no line of their own; they happened between repeat_from
// and repeat_to. request_id, path, status and matched_vars are those of the last one. The
// number of events is therefore the sum of repeat, counting 1 for a line without it.
// client_ip and rule_id are empty in a line that sums up too many different ones. Only the
// rule of error pages keeps its number (see fold).
type securityAuditEvent struct {
	Timestamp   string `json:"timestamp"`
	RequestID   string `json:"request_id"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	ClientIP    string `json:"client_ip"`
	Country     string `json:"country"` // ISO 3166 two letters; empty = unknown
	Action      string `json:"action"`
	Threat      string `json:"threat"`
	RuleID      string `json:"rule_id,omitempty"`
	Severity    string `json:"severity"`
	StatusCode  uint16 `json:"status_code"`
	WAFNode     string `json:"waf_node"`
	MatchedVars string `json:"matched_vars,omitempty"`
	Detail      string `json:"detail,omitempty"` // why a limit or an owner's rule refused it
	Repeat      int64  `json:"repeat,omitempty"`
	RepeatFrom  string `json:"repeat_from,omitempty"`
	RepeatTo    string `json:"repeat_to,omitempty"`
}

// auditQueue is how many events may wait for a slow disk, a few megabytes. Further ones
// are counted as lost.
const auditQueue = 10000

// securityAudit is safe for concurrent use. After start one goroutine writes, because a
// busy disk can hold a single line back for seconds and no visitor should wait for that.
type securityAudit struct {
	mu    sync.Mutex // the files and the flood guard; held while writing
	files *logFiles  // nil = no SECURITY_LOG_DIR, nothing is written
	now   func() time.Time
	flood floodGuard
	echo  io.Writer // SECURITY_LOG_STDOUT=true: the same lines for "kubectl logs"; nil = no

	queueMu sync.RWMutex
	queue   chan securityAuditEvent // nil = write at once
	drained chan struct{}

	stateMu     sync.Mutex // for /status, which must answer while the disk hangs
	written     int64      // events written, repeats included
	lost        int64      // events that could not be written
	lastError   string
	errorLogged time.Time
	probed      time.Time
}

// isAttackAction: only these two are attacks. Browser checks, redirects and allowed
// requests never reach the security log.
func isAttackAction(action string) bool { return action == "blocked" || action == "detected" }

func envAtLeastOne(name string, fallback int) int {
	if n, err := strconv.Atoi(strings.TrimSpace(os.Getenv(name))); err == nil && n >= 1 {
		return n
	}
	return fallback
}

// newSecurityAudit reads SECURITY_LOG_DIR, SECURITY_LOG_RETENTION_DAYS (30),
// SECURITY_LOG_MAX_MB (50, size of one file) and SECURITY_LOG_TOTAL_MB (all files
// together). The default total is what the folder could reach before files were
// continued: MAX_MB for each of the two kinds and each day kept.
func newSecurityAudit() *securityAudit {
	a := &securityAudit{now: time.Now}
	dir := strings.TrimSpace(os.Getenv("SECURITY_LOG_DIR"))
	if dir == "" {
		log.Printf("[aerish-security] local log of blocked and detected requests is off (SECURITY_LOG_DIR is not set)")
		return a
	}
	days := envAtLeastOne("SECURITY_LOG_RETENTION_DAYS", 30)
	fileMB := envAtLeastOne("SECURITY_LOG_MAX_MB", 50)
	totalMB := envAtLeastOne("SECURITY_LOG_TOTAL_MB", 2*days*fileMB)
	if totalMB < 4*fileMB {
		totalMB = 4 * fileMB // the three files being written, and one to delete
	}
	a.files = &logFiles{
		dir: dir, retentionDays: days, now: a.now,
		segmentBytes: int64(fileMB) << 20, totalBytes: int64(totalMB) << 20,
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("SECURITY_LOG_STDOUT")), "true") {
		a.echo = os.Stdout
	}
	a.probe()
	a.files.cleanup()
	log.Printf("[aerish-security] log of blocked and detected requests: dir=%s, kept %d days, %d MiB per file, %d MiB in total", dir, days, fileMB, totalMB)
	return a
}

func (a *securityAudit) enabled() bool { return a != nil && a.files != nil }

func (a *securityAudit) write(ev wafEvent) {
	if !a.enabled() || !isAttackAction(ev.Action) {
		return
	}
	rec := auditRecord(ev)
	rec.Timestamp = a.now().UTC().Format(time.RFC3339Nano)
	a.queueMu.RLock()
	defer a.queueMu.RUnlock()
	if a.queue == nil {
		a.record(rec)
		return
	}
	select {
	case a.queue <- rec:
	default:
		a.count(0, 1)
	}
}

// start moves the writing out of the requests; close ends it.
func (a *securityAudit) start() {
	if !a.enabled() {
		return
	}
	a.queueMu.Lock()
	defer a.queueMu.Unlock()
	if a.queue != nil {
		return
	}
	a.queue, a.drained = make(chan securityAuditEvent, auditQueue), make(chan struct{})
	go func(queue chan securityAuditEvent, drained chan struct{}) {
		defer close(drained)
		for rec := range queue {
			a.record(rec)
		}
	}(a.queue, a.drained)
}

// stop writes what is queued and goes back to writing at once.
func (a *securityAudit) stop() {
	a.queueMu.Lock()
	queue, drained := a.queue, a.drained
	a.queue = nil
	a.queueMu.Unlock()
	if queue != nil {
		close(queue)
		<-drained
	}
}

func (a *securityAudit) record(rec securityAuditEvent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now().UTC()
	a.closeMinute(now)
	if a.flood.fold(rec, now) {
		return
	}
	a.append(rec, now)
}

// tick runs every second: it writes the summaries of the finished minute, removes old
// files after midnight and looks whether a broken folder works again.
func (a *securityAudit) tick() {
	if !a.enabled() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now().UTC()
	a.closeMinute(now)
	if a.files.cleanedDay != now.Format(logDayLayout) {
		a.files.cleanup()
	}
	a.stateMu.Lock()
	broken := a.lastError != "" && now.Sub(a.probed) >= time.Minute
	a.stateMu.Unlock()
	if broken {
		a.probe()
	}
}

func (a *securityAudit) closeMinute(now time.Time) {
	if minute := now.Unix() / 60; minute != a.flood.minute {
		a.writeSummaries(now)
		a.flood.start(minute)
	}
}

func (a *securityAudit) writeSummaries(now time.Time) {
	for _, g := range a.flood.groups {
		if g.repeat == 0 {
			continue
		}
		rec := g.last
		rec.Timestamp = now.Format(time.RFC3339Nano)
		rec.Repeat = g.repeat
		rec.RepeatFrom = g.from.Format(time.RFC3339Nano)
		rec.RepeatTo = g.to.Format(time.RFC3339Nano)
		a.append(rec, now)
	}
}

func (a *securityAudit) append(rec securityAuditEvent, now time.Time) {
	events := max(rec.Repeat, 1)
	line := jsonLine(rec)
	if a.echo != nil {
		_, _ = a.echo.Write(line)
	}
	if a.appendLine(rec.Action, now.Format(logDayLayout), line) {
		a.count(events, 0)
	} else {
		a.count(0, events)
	}
}

func (a *securityAudit) count(written, lost int64) {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	a.written += written
	a.lost += lost
}

// writeStats adds finished lines of the per-minute statistics (stats.go).
func (a *securityAudit) writeStats(lines []minuteStats) {
	if !a.enabled() {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, line := range lines {
		a.appendLine("stats", line.Time[:len(logDayLayout)], jsonLine(line))
	}
}

func (a *securityAudit) appendLine(kind, day string, line []byte) bool {
	err := a.files.append(kind, day, line)
	a.noteResult(err)
	return err == nil
}

func (a *securityAudit) probe() {
	err := a.files.writable()
	a.stateMu.Lock()
	a.probed = a.now()
	a.stateMu.Unlock()
	a.noteResult(err)
}

// noteResult keeps the error for /status and logs changes, at most one error a minute.
func (a *securityAudit) noteResult(err error) {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	if err == nil {
		if a.lastError != "" {
			log.Printf("[aerish-security] the security log can be written again; events lost since start: %d", a.lost)
			a.lastError, a.errorLogged = "", time.Time{}
		}
		return
	}
	a.lastError = err.Error()
	if now := a.now(); a.errorLogged.IsZero() || now.Sub(a.errorLogged) >= time.Minute {
		a.errorLogged = now
		log.Printf("[aerish-security] cannot write the security log, traffic is served as before: %v", err)
	}
}

func (a *securityAudit) status() sinkStatus {
	if !a.enabled() {
		return sinkStatus{}
	}
	a.queueMu.RLock()
	queued := len(a.queue)
	a.queueMu.RUnlock()
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	return sinkStatus{Enabled: true, Queued: queued, Dropped: a.lost, LastError: a.lastError}
}

func (a *securityAudit) writtenEvents() int64 {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()
	return a.written
}

// close writes everything that waits, and the summaries of the running minute.
func (a *securityAudit) close() {
	if !a.enabled() {
		return
	}
	a.stop()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.writeSummaries(a.now().UTC())
	a.flood.start(0)
	a.files.close()
}

// ---- Floods -------------------------------------------------------------------

// Lines per minute stay bounded whatever arrives, about 8,000 per kind:
//   - the first floodFullLines events of one group are written in full, as long as all
//     groups of that kind together have fewer than floodAllFullLines;
//   - the first event of a new group is always written in full, so one more attacker is
//     seen in the middle of somebody else's flood;
//   - an address opens at most floodGroupsPerClient groups and all addresses at most
//     floodGroups. What comes on top is only counted, per host and threat.
const (
	floodFullLines       = 20
	floodAllFullLines    = 2000
	floodGroupsPerClient = 200
	floodGroups          = 3000
)

type floodKey struct{ action, host, client, threat, rule string }

type floodGroup struct {
	seen     int
	repeat   int64 // events without a line of their own
	from, to time.Time
	last     securityAuditEvent
}

// floodGuard decides per event whether it gets its own line. It covers one minute.
type floodGuard struct {
	minute    int64 // unix minute
	groups    map[floodKey]*floodGroup
	perClient map[[2]string]int // groups by action and client
	perAction map[string]int    // groups by action
	full      map[string]int    // full lines by action
}

func (f *floodGuard) start(minute int64) {
	f.minute = minute
	if len(f.groups) == 0 && f.groups != nil {
		return
	}
	f.groups = map[floodKey]*floodGroup{}
	f.perClient = map[[2]string]int{}
	f.perAction = map[string]int{}
	f.full = map[string]int{}
}

// fold reports whether rec was only counted; false means: write it.
func (f *floodGuard) fold(rec securityAuditEvent, now time.Time) bool {
	key := floodKey{rec.Action, rec.Host, floodClient(rec.ClientIP), rec.Threat, rec.RuleID}
	g := f.groups[key]
	if g == nil {
		owner := [2]string{rec.Action, key.client}
		if f.perAction[rec.Action] < floodGroups && f.perClient[owner] < floodGroupsPerClient {
			f.perAction[rec.Action]++
			f.perClient[owner]++
			f.groups[key] = &floodGroup{seen: 1}
			f.full[rec.Action]++
			return false
		}
		key.client, rec.ClientIP, rec.Country = "", "", ""
		// When a server is down, thousands of ordinary visitors get an error page. Whoever counts
		// attacks must be able to tell them apart.
		if rec.RuleID != errorPage {
			key.rule, rec.RuleID = "", ""
		}
		if g = f.groups[key]; g == nil {
			g = &floodGroup{seen: floodFullLines}
			f.groups[key] = g
		}
	}
	g.seen++
	if g.seen <= floodFullLines && f.full[rec.Action] < floodAllFullLines {
		f.full[rec.Action]++
		return false
	}
	if g.repeat == 0 {
		g.from = now
	}
	g.repeat++
	g.to, g.last = now, rec
	return true
}

// floodClient treats the addresses of one IPv6 network (/64) as one visitor: a single
// connection usually owns the whole network and could use a new address every time.
func floodClient(ip string) string {
	if !strings.Contains(ip, ":") {
		return ip
	}
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() != nil {
		return ip
	}
	return parsed.Mask(net.CIDRMask(64, 128)).String()
}

// ---- Fields -------------------------------------------------------------------

func auditRecord(ev wafEvent) securityAuditEvent {
	return securityAuditEvent{
		RequestID: logText(ev.RequestID, maxAuditWord), Host: logText(ev.Host, maxAuditHost),
		Method: logText(ev.Method, maxAuditWord), Path: auditPath(ev.Path),
		ClientIP: logText(ev.ClientIP, maxAuditWord), Country: logText(ev.Country, 2),
		Action: ev.Action, Threat: logText(ev.Threat, maxAuditWord), RuleID: logText(ev.RuleID, maxAuditWord),
		Severity: logText(ev.Severity, maxAuditWord), StatusCode: ev.StatusCode,
		WAFNode: logText(ev.WafNode, maxAuditHost), MatchedVars: logText(ev.MatchedVars, maxAuditVars),
		Detail: logText(ev.Detail, maxAuditDetail),
	}
}

// logText cuts s to max bytes and replaces control characters and broken UTF-8, so a
// visitor can neither blow up a line nor send commands to the terminal of whoever reads
// it. The result never shares memory with s, which may be part of a huge request line.
func logText(s string, max int) string {
	kept := cutText(s, max)
	if len(kept) < len(s) {
		return logClean(kept) + "...[+" + strconv.Itoa(len(s)-len(kept)) + " bytes]"
	}
	return logClean(s)
}

func logClean(s string) string {
	return strings.Clone(strings.Map(func(r rune) rune {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) {
			return utf8.RuneError
		}
		return r
	}, s))
}

// cutText returns at most max bytes of s without splitting a character.
func cutText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && cut > max-utf8.UTFMax && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// A path segment that looks like a token, and the beginning of one that was cut.
var (
	sensitivePathSegment = regexp.MustCompile(`(?i)^(?:[a-f0-9]{24,}|[a-z0-9_-]{32,})$`)
	tokenPathStart       = regexp.MustCompile(`(?i)^[a-z0-9_-]+$`)
)

// auditPath hides path segments that are probably secrets (long random words, whatever
// follows /token/, /password/ and the like) and cuts long paths.
func auditPath(path string) string {
	if path == "" {
		return "/"
	}
	// Look a bit further than what is kept, so that a token at the edge is recognised.
	const window = 4 * maxAuditPath
	shown := cutText(path, window)
	parts := strings.Split(shown, "/")
	hideNext := false
	for i, part := range parts {
		cutOff := len(shown) < len(path) && i == len(parts)-1
		if hideNext || sensitivePathSegment.MatchString(part) || (cutOff && tokenPathStart.MatchString(part)) {
			parts[i] = "[redacted]"
			hideNext = false
			continue
		}
		switch strings.ToLower(part) {
		case "token", "secret", "password", "apikey", "api-key":
			hideNext = true
		}
	}
	hidden := strings.Join(parts, "/")
	kept := cutText(hidden, maxAuditPath)
	left := len(hidden) - len(kept) + len(path) - len(shown)
	if left == 0 {
		return logClean(kept)
	}
	return logClean(kept) + "...[+" + strconv.Itoa(left) + " bytes]"
}

// jsonLine encodes v as one line. '&', '<' and '>' stay one byte instead of six.
func jsonLine(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil // only plain structs come here; they always encode
	}
	return buf.Bytes()
}

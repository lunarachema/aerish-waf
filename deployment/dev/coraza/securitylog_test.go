package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aerish.com/coraza-waf/crs"
	"github.com/corazawaf/coraza/v3"
)

func testAudit(dir string, segment int64, now *time.Time) *securityAudit {
	clock := func() time.Time { return *now }
	return &securityAudit{now: clock, files: &logFiles{dir: dir, retentionDays: 30, segmentBytes: segment, totalBytes: 1 << 30, now: clock}}
}

func TestSecurityAuditWritesOnlyRedactedBlocks(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 13, 10, 0, 0, 0, time.UTC)
	a := testAudit(dir, 1<<20, &now)
	a.write(wafEvent{Action: "allowed", Host: "ignored.example"})
	a.write(wafEvent{
		RequestID: "req-1", Host: "api.example.com", Method: "GET",
		Path:      "/reset/token/abcdefghijklmnopqrstuvwxyz1234567890/profile",
		UserAgent: "secret-agent", ClientIP: "192.0.2.1",
		Action: "blocked", Threat: "xss", RuleID: "941100",
		Severity: "warning", StatusCode: 403, WafNode: "waf-1",
	})
	b, err := os.ReadFile(filepath.Join(dir, "blocked-2026-11-13.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	for _, forbidden := range []string{"must-not-appear", "secret-agent", "abcdefghijklmnopqrstuvwxyz1234567890"} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("sensitive value leaked: %q in %s", forbidden, text)
		}
	}
	var got securityAuditEvent
	if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &got); err != nil {
		t.Fatal(err)
	}
	if got.Action != "blocked" || got.StatusCode != 403 || got.Path != "/reset/token/[redacted]/profile" {
		t.Fatalf("unexpected audit event: %+v", got)
	}
}

func TestSecurityAuditRetention(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"blocked-2026-10-14.jsonl", "blocked-2026-10-15.jsonl", "notes.txt"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	testAudit(dir, 1<<20, &now).files.cleanup()
	if _, err := os.Stat(filepath.Join(dir, "blocked-2026-10-14.jsonl")); !os.IsNotExist(err) {
		t.Fatal("expired log was not removed")
	}
	if _, err := os.Stat(filepath.Join(dir, "blocked-2026-10-15.jsonl")); err != nil {
		t.Fatal("boundary log should be retained")
	}
	if _, err := os.Stat(filepath.Join(dir, "notes.txt")); err != nil {
		t.Fatal("unrelated file should be retained")
	}
}

// waitAuditRows reads the log of a running engine, which writes in the background: on a busy
// computer long after the answer. It waits for n rows; a row too many shows up as well.
func waitAuditRows(t *testing.T, path string, n int) []securityAuditEvent {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if b, _ := os.ReadFile(path); strings.Count(string(b), "\n") >= n {
			break
		}
	}
	return readAuditRows(t, path)
}

func readAuditRows(t *testing.T, path string) []securityAuditEvent {
	t.Helper()
	b, err := os.ReadFile(path)
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); { // written in the background
		time.Sleep(100 * time.Millisecond)
		before := len(b)
		if b, err = os.ReadFile(path); err == nil && len(b) == before {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	var rows []securityAuditEvent
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var row securityAuditEvent
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("bad audit row %q: %v", line, err)
		}
		rows = append(rows, row)
	}
	return rows
}

func TestSecurityAuditWritesDetectedToOwnDailyFile(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 26, 9, 30, 0, 0, time.UTC)
	a := testAudit(dir, 1<<20, &now)
	a.write(wafEvent{Action: "allowed", Host: "ignored.example"})
	a.write(wafEvent{Action: "challenged", Host: "ignored.example"})
	a.write(wafEvent{
		RequestID: "req-detected", Host: "api.example.com", Method: "POST",
		Path:     "/upload/token/abcdefghijklmnopqrstuvwxyz1234567890",
		ClientIP: "192.0.2.7",
		Action:   "detected", Threat: "file_upload", RuleID: "10043",
		Severity: "critical", StatusCode: 200, WafNode: "waf-1",
	})
	a.write(wafEvent{RequestID: "req-blocked", Action: "blocked", RuleID: "941100", StatusCode: 403})

	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Fatalf("want exactly blocked + detected files, got %v", entries)
	}
	detected := readAuditRows(t, filepath.Join(dir, "detected-2026-11-26.jsonl"))
	if len(detected) != 1 {
		t.Fatalf("detected rows = %+v", detected)
	}
	got := detected[0]
	if got.Action != "detected" || got.RuleID != "10043" || got.StatusCode != 200 ||
		got.Path != "/upload/token/[redacted]" || got.RequestID != "req-detected" {
		t.Fatalf("unexpected detected row: %+v", got)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "detected-2026-11-26.jsonl"))
	if strings.Contains(string(raw), "must-not-appear") {
		t.Fatalf("sensitive value leaked into detected log: %s", raw)
	}
	blocked := readAuditRows(t, filepath.Join(dir, "blocked-2026-11-26.jsonl"))
	if len(blocked) != 1 || blocked[0].RequestID != "req-blocked" {
		t.Fatalf("blocked rows = %+v", blocked)
	}
}

// dash2, gotls22: a full file is continued in the next one, and the noise of one kind
// removes its own old files, not the record of blocks.
func TestSecurityLogContinuesWhenAFileIsFull(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 26, 9, 30, 0, 0, time.UTC)
	a := testAudit(dir, 2000, &now)
	a.files.totalBytes = 8000
	a.write(wafEvent{RequestID: "real-block", Host: "a.test", Action: "blocked", RuleID: "941100", StatusCode: 403})
	for i := range 200 {
		a.write(wafEvent{RequestID: "noise-" + itoa(i), Host: "a.test", ClientIP: "192.0.2." + itoa(i), Action: "detected", RuleID: "932200"})
	}
	stored, _ := a.files.list()
	total := int64(0)
	for _, f := range stored {
		if total += f.size; f.size > 2000 {
			t.Errorf("%s has %d bytes", f.name, f.size)
		}
	}
	if total > 8000+2000 { // checked when a file is started
		t.Errorf("folder has %d bytes", total)
	}
	newest := ""
	for _, f := range stored {
		if f.kind == "detected" {
			for _, row := range readAuditRows(t, filepath.Join(dir, f.name)) {
				if row.RequestID == "noise-199" {
					newest = f.name
				}
			}
		}
	}
	if newest == "" {
		t.Error("the last event is missing")
	}
	if rows := readAuditRows(t, filepath.Join(dir, "blocked-2026-11-26.jsonl")); len(rows) != 1 || rows[0].RequestID != "real-block" {
		t.Errorf("blocked rows = %+v", rows)
	}
}

// dash2: 34 requests with a huge path filled the file of a day.
func TestSecurityLogLinesStaySmall(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 26, 9, 30, 0, 0, time.UTC)
	a := testAudit(dir, 1<<20, &now)
	long := "/" + strings.Repeat("&", 256<<10)
	a.write(wafEvent{Action: "blocked", Host: long, Method: long, Path: long, RuleID: long, MatchedVars: long, Threat: long})
	st, err := os.Stat(filepath.Join(dir, "blocked-2026-11-26.jsonl"))
	if err != nil || st.Size() > 8<<10 {
		t.Fatalf("size %d, %v", st.Size(), err)
	}
}

// gotls22: a flood is summed up, another attacker in the middle of it is still seen, and
// the number of events is right.
func TestSecurityLogSumsUpFloods(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 26, 9, 30, 0, 0, time.UTC)
	a := testAudit(dir, 50<<20, &now)
	for range 5000 {
		a.write(wafEvent{Action: "blocked", Host: "a.test", ClientIP: "192.0.2.1", RuleID: "942100", Threat: "sql_injection"})
	}
	a.write(wafEvent{Action: "blocked", Host: "a.test", ClientIP: "192.0.2.99", RuleID: "932100", Threat: "rce", RequestID: "other"})
	now = now.Add(time.Minute)
	a.tick()
	var lines, events int64
	other := false
	for _, row := range readAuditRows(t, filepath.Join(dir, "blocked-2026-11-26.jsonl")) {
		lines++
		events += max(row.Repeat, 1)
		other = other || row.RequestID == "other"
	}
	if lines > 50 || events != 5001 || !other {
		t.Fatalf("%d lines for %d events, other attacker seen: %v", lines, events, other)
	}
}

// A server that is down meets more visitors than the log has lines for. The summary still says
// that they only got an error page.
func TestSummaryOfErrorPagesKeepsTheRule(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 26, 9, 30, 0, 0, time.UTC)
	a := testAudit(dir, 50<<20, &now)
	for i := range 2 * floodGroups {
		a.write(wafEvent{Action: "detected", Host: "a.test", ClientIP: fmt.Sprintf("10.0.%d.%d", i>>8, i&255), RuleID: errorPage, Threat: "disclosure"})
	}
	for i := range 70 {
		a.write(wafEvent{Action: "detected", Host: "a.test", ClientIP: "10.1.0." + itoa(i), RuleID: "10030", Threat: "disclosure"})
	}
	now = now.Add(time.Minute)
	a.tick()
	events := map[string]int64{}
	for _, row := range readAuditRows(t, filepath.Join(dir, "detected-2026-11-26.jsonl")) {
		events[row.RuleID] += max(row.Repeat, 1)
	}
	if events[errorPage] != 2*floodGroups || events[""] != 70 || len(events) != 2 {
		t.Errorf("events by rule: %v", events)
	}
}

// A folder that cannot be written is reported, counted, and used again when it works.
func TestSecurityLogRecovers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	if err := os.WriteFile(dir, nil, 0o600); err != nil { // a file where the folder should be
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 26, 9, 30, 0, 0, time.UTC)
	a := testAudit(dir, 1<<20, &now)
	a.write(wafEvent{Action: "blocked", RequestID: "lost"})
	if st := a.status(); st.Dropped != 1 || st.LastError == "" {
		t.Fatalf("status = %+v", st)
	}
	_ = os.Remove(dir)
	a.write(wafEvent{Action: "blocked", RequestID: "kept"})
	if st := a.status(); st.Dropped != 1 || st.LastError != "" {
		t.Fatalf("status after repair = %+v", st)
	}
}

// A clock that is wrong for a moment must not cost the whole log. When the date is right, for
// example after the computer slept for a week, the old files go an hour later.
func TestRetentionSurvivesAJumpOfTheClock(t *testing.T) {
	dir := t.TempDir()
	start := time.Date(2026, 11, 13, 22, 30, 0, 0, time.UTC)
	files := map[string]bool{}
	for _, name := range []string{"blocked-2026-10-15.jsonl", "blocked-2026-11-01.jsonl", "detected-2026-11-12.jsonl"} {
		files[name] = true
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	left := func() (n int) {
		for name := range files {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
				n++
			}
		}
		return n
	}
	now := start
	a := testAudit(dir, 1<<20, &now)
	at := func(when time.Time, want int, what string) {
		t.Helper()
		now = when
		a.tick()
		a.write(wafEvent{Action: "blocked", Host: "a.test"}) // a new file is a reason to clean up too
		if n := left(); n != want {
			t.Errorf("%s: %d old files, want %d", what, n, want)
		}
	}
	at(start, 3, "at the start")
	for range 2 {
		at(start.AddDate(0, 0, 60), 3, "60 days ahead")
		at(start.AddDate(0, 0, 60).Add(59*time.Minute), 3, "60 days ahead for an hour")
		at(start.Add(time.Minute), 3, "right again")
	}
	at(start.Add(2*time.Hour), 2, "the next day, as always")
	at(start.AddDate(0, 0, 60), 2, "60 days later")
	at(start.AddDate(0, 0, 60).Add(time.Hour), 0, "60 days later and an hour")
}

func TestSecurityAuditRetentionCoversDetected(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"detected-2026-10-14.jsonl", "detected-2026-10-15.jsonl", "detected-notes.jsonl"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	testAudit(dir, 1<<20, &now).files.cleanup()
	if _, err := os.Stat(filepath.Join(dir, "detected-2026-10-14.jsonl")); !os.IsNotExist(err) {
		t.Fatal("expired detected log was not removed")
	}
	for _, keep := range []string{"detected-2026-10-15.jsonl", "detected-notes.jsonl"} {
		if _, err := os.Stat(filepath.Join(dir, keep)); err != nil {
			t.Fatalf("%s should be retained", keep)
		}
	}
}

// Monitor mode end to end: a DetectionOnly site lets the request through and the
// emitter (the same path main.go uses for every serveCoraza result) persists it
// as a detected row even though ClickHouse is not configured.
func TestMonitorModeDetectionReachesLocalAuditLog(t *testing.T) {
	rules, err := os.ReadFile(filepath.Join("..", "..", "local", "waf", "aerish-managed-rules.conf"))
	if err != nil {
		t.Fatal(err)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(crs.FS).WithDirectives(strings.Join([]string{
		"Include @coraza.conf-recommended",
		"SecRuleEngine DetectionOnly",
		string(rules),
	}, "\n")))
	if err != nil {
		t.Fatal(err)
	}
	res := managedRequest(t, waf, "application/json", "acunetix-product", `{}`)
	if res.Blocked || res.Action != "detected" || res.RuleID != "10040" {
		t.Fatalf("monitor-mode result = %#v, want detected rule 10040", res)
	}

	dir := t.TempDir()
	now := time.Date(2026, 11, 26, 9, 30, 0, 0, time.UTC)
	em := &emitter{security: testAudit(dir, 1<<20, &now), stats: newTrafficStats()}
	em.emit(wafEvent{
		RequestID: "monitor-1", Host: "api.example.com", Method: http.MethodPost, Path: "/api/aerish-waf-probe",
		Action: res.Action, Threat: res.Threat, Severity: res.Severity, StatusCode: uint16(res.Status),
		RuleID: res.RuleID,
	})
	rows := readAuditRows(t, filepath.Join(dir, "detected-2026-11-26.jsonl"))
	if len(rows) != 1 || rows[0].RuleID != "10040" || rows[0].StatusCode != http.StatusOK {
		t.Fatalf("detected audit rows = %+v", rows)
	}
}

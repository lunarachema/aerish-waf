package main

// The files behind the security log: one JSON object per line, one file per kind and
// UTC day (blocked-2026-12-23.jsonl), continued in blocked-2026-12-23.2.jsonl, .3 and so
// on when a file is full. Old files go when they pass the retention time or when all
// files together pass the total size.
//
// Several engines may share one folder on a local disk or a Docker volume: every line is
// one append (O_APPEND) of a few kilobytes, which the kernel does not mix with others,
// and each line names its engine in waf_node (node in the statistics). Network file
// systems do not promise that; there, give every engine its own folder.

import (
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

const logDayLayout = "2006-01-02"

var logFileNames = regexp.MustCompile(`^(blocked|detected|stats)-(\d{4}-\d{2}-\d{2})(?:\.(\d{1,9}))?\.jsonl$`)

// logFiles is not safe for concurrent use; securityAudit holds its lock around it.
type logFiles struct {
	dir           string
	retentionDays int
	segmentBytes  int64 // one file
	totalBytes    int64 // all files together
	now           func() time.Time
	open          map[string]*logFile // by kind
	cleanedDay    string
	heldUntil     time.Time // nothing is deleted by age before; zero = no reason to wait
}

// clockHold is how long a new date has to stay after the clock has skipped days. For a moment it
// may be wrong, and what was deleted then does not come back.
const clockHold = time.Hour

// logFile is the file a kind is currently written to.
type logFile struct {
	f       *os.File
	path    string
	day     string
	size    int64
	checked time.Time // when path was last seen to be this file
}

// storedLog is one existing file of the log folder.
type storedLog struct {
	name    string
	kind    string
	day     string
	segment int
	size    int64
}

func logFileName(kind, day string, segment int) string {
	if segment <= 1 {
		return kind + "-" + day + ".jsonl"
	}
	return kind + "-" + day + "." + strconv.Itoa(segment) + ".jsonl"
}

// append adds one line, which must end in a newline, to the file of that kind and day.
func (l *logFiles) append(kind, day string, line []byte) error {
	lf, err := l.fileFor(kind, day, int64(len(line)))
	if err != nil {
		return err
	}
	n, err := lf.f.Write(line)
	lf.size += int64(n)
	if err != nil {
		l.closeKind(kind) // the next line opens the file again and repairs a cut line
	}
	return err
}

func (l *logFiles) fileFor(kind, day string, need int64) (*logFile, error) {
	if lf := l.open[kind]; lf != nil {
		if lf.day == day && l.stillCurrent(lf) && lf.size+need <= l.segmentBytes {
			return lf, nil
		}
		l.closeKind(kind)
	}
	if err := os.MkdirAll(l.dir, 0o755); err != nil {
		return nil, err
	}
	stored, err := l.list()
	if err != nil {
		return nil, err
	}
	segment, isNew := nextSegment(stored, kind, day, need, l.segmentBytes)
	lf, err := openLogFile(filepath.Join(l.dir, logFileName(kind, day, segment)))
	if err != nil {
		return nil, err
	}
	lf.day, lf.checked = day, l.now()
	if l.open == nil {
		l.open = map[string]*logFile{}
	}
	l.open[kind] = lf
	if isNew {
		l.cleanup()
	}
	return lf, nil
}

// stillCurrent looks once a second whether the open file still has its name (somebody
// may have deleted it) and how large it is now (other engines append to it too).
func (l *logFiles) stillCurrent(lf *logFile) bool {
	now := l.now()
	if d := now.Sub(lf.checked); d >= 0 && d < time.Second {
		return true
	}
	atPath, err := os.Stat(lf.path)
	if err != nil {
		return false
	}
	mine, err := lf.f.Stat()
	if err != nil || !os.SameFile(atPath, mine) {
		return false
	}
	lf.size, lf.checked = atPath.Size(), now
	return true
}

// nextSegment picks the newest segment of the day, or a new one when that is full.
func nextSegment(stored []storedLog, kind, day string, need, limit int64) (segment int, isNew bool) {
	size := int64(0)
	for _, s := range stored {
		if s.kind == kind && s.day == day && s.segment > segment {
			segment, size = s.segment, s.size
		}
	}
	if segment == 0 {
		return 1, true
	}
	if size > 0 && size+need > limit {
		return segment + 1, true
	}
	return segment, false
}

// openLogFile opens for appending. A line that was cut off by a full disk or a crash
// gets its missing newline, so it cannot spoil the line after it.
func openLogFile(path string) (*logFile, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_RDWR, 0o644)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	lf := &logFile{f: f, path: path, size: st.Size()}
	last := []byte{'\n'}
	if lf.size > 0 {
		_, _ = f.ReadAt(last, lf.size-1)
	}
	if last[0] != '\n' {
		if _, err := f.Write([]byte{'\n'}); err != nil {
			f.Close()
			return nil, err
		}
		lf.size++
	}
	return lf, nil
}

func (l *logFiles) closeKind(kind string) {
	if lf := l.open[kind]; lf != nil {
		_ = lf.f.Close()
		delete(l.open, kind)
	}
}

func (l *logFiles) close() {
	for kind := range l.open {
		l.closeKind(kind)
	}
}

// writable tries to write a small file, so a full or read-only folder is noticed before
// the first attack has to be recorded.
func (l *logFiles) writable() error {
	if err := os.MkdirAll(l.dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(l.dir, ".write-test-*")
	if err != nil {
		return err
	}
	_, err = f.Write(make([]byte, 4096))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	_ = os.Remove(f.Name())
	return err
}

func (l *logFiles) list() ([]storedLog, error) {
	entries, err := os.ReadDir(l.dir)
	if err != nil {
		return nil, err
	}
	var out []storedLog
	for _, entry := range entries {
		m := logFileNames.FindStringSubmatch(entry.Name())
		if m == nil || entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			if os.IsNotExist(err) {
				continue // another engine cleaned up at the same moment
			}
			return nil, err
		}
		if info.Mode()&fs.ModeType != 0 {
			continue
		}
		segment := 1
		if m[3] != "" {
			segment, _ = strconv.Atoi(m[3])
		}
		out = append(out, storedLog{name: entry.Name(), kind: m[1], day: m[2], segment: segment, size: info.Size()})
	}
	return out, nil
}

// cleanupDue: once a day, and when the wait after a jump of the clock is over.
func (l *logFiles) cleanupDue(now time.Time) bool {
	return l.cleanedDay != now.Format(logDayLayout) || !l.heldUntil.IsZero() && !now.Before(l.heldUntil)
}

// hold notes a jump of the clock and says whether files may not be deleted by age yet.
func (l *logFiles) hold(now time.Time) bool {
	before, today := l.cleanedDay, now.Format(logDayLayout)
	switch {
	case before != "" && today > before && before < now.AddDate(0, 0, -1).Format(logDayLayout):
		l.heldUntil = now.Add(clockHold)
		log.Printf("[aerish-security] the date went from %s to %s at once; old logs are deleted in an hour if that is right", before, today)
	case today < before || !now.Before(l.heldUntil):
		l.heldUntil = time.Time{}
	}
	l.cleanedDay = today
	return !l.heldUntil.IsZero()
}

// cleanup deletes files past the retention time, then the oldest ones above the total size.
func (l *logFiles) cleanup() {
	now := l.now().UTC()
	hold := l.hold(now)
	firstKept := now.AddDate(0, 0, -(l.retentionDays - 1)).Format(logDayLayout)
	stored, err := l.list()
	if err != nil {
		return
	}
	var kept []storedLog
	for _, s := range stored {
		_, dateErr := time.Parse(logDayLayout, s.day)
		if dateErr == nil && s.day < firstKept && !hold {
			_ = os.Remove(filepath.Join(l.dir, s.name))
			continue
		}
		kept = append(kept, s)
	}
	l.enforceTotal(kept)
}

// enforceTotal deletes the oldest file of the kind that uses the most space until the
// rest fits. A noisy kind (monitor-mode detections) thus removes its own files and not
// the record of real blocks. The newest file of each kind always stays.
func (l *logFiles) enforceTotal(stored []storedLog) {
	for l.totalBytes > 0 {
		used := map[string]int64{}
		oldest, newest := map[string]storedLog{}, map[string]storedLog{}
		total := int64(0)
		for _, s := range stored {
			total += s.size
			used[s.kind] += s.size
			if o, ok := oldest[s.kind]; !ok || s.before(o) {
				oldest[s.kind] = s
			}
			if n, ok := newest[s.kind]; !ok || n.before(s) {
				newest[s.kind] = s
			}
		}
		victim := storedLog{}
		for kind, o := range oldest {
			if o != newest[kind] && (victim.name == "" || used[kind] > used[victim.kind]) {
				victim = o
			}
		}
		if total <= l.totalBytes || victim.name == "" {
			return
		}
		if err := os.Remove(filepath.Join(l.dir, victim.name)); err != nil && !os.IsNotExist(err) {
			return
		}
		log.Printf("[aerish-security] deleted %s: the log folder reached SECURITY_LOG_TOTAL_MB (%d MiB)", victim.name, l.totalBytes>>20)
		for i, s := range stored {
			if s == victim {
				stored = append(stored[:i], stored[i+1:]...)
				break
			}
		}
	}
}

func (s storedLog) before(o storedLog) bool {
	if s.day != o.day {
		return s.day < o.day
	}
	return s.segment < o.segment
}

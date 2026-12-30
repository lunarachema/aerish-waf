package main

import (
	"bufio"
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- Both ends of a WebSocket ------------------------------------------------------------

// wireFrame is one frame as it is on the wire. The tests have a reader and a writer of their
// own, so a mistake in websocket_frames.go is not on both sides.
type wireFrame struct {
	last   bool
	op     byte
	masked bool
	data   []byte
}

func readWireFrame(r *bufio.Reader) (f wireFrame, err error) {
	var b [8]byte
	if _, err = io.ReadFull(r, b[:2]); err != nil {
		return f, err
	}
	f.last, f.op, f.masked = b[0]>>7 == 1, b[0]&15, b[1]>>7 == 1
	size := uint64(b[1] & 127)
	if size == 126 {
		_, err = io.ReadFull(r, b[:2])
		size = uint64(binary.BigEndian.Uint16(b[:2]))
	} else if size == 127 {
		_, err = io.ReadFull(r, b[:8])
		size = binary.BigEndian.Uint64(b[:8])
	}
	if err != nil {
		return f, err
	}
	var key [4]byte
	if f.masked {
		if _, err = io.ReadFull(r, key[:]); err != nil {
			return f, err
		}
	}
	if size > 64<<20 {
		return f, fmt.Errorf("frame of %d bytes", size)
	}
	f.data = make([]byte, size)
	_, err = io.ReadFull(r, f.data)
	for i := range f.data {
		f.data[i] ^= key[i%4]
	}
	return f, err
}

// wire writes a frame of a visitor.
func wire(last bool, op byte, data string) []byte {
	return wireWith(last, op, data, [4]byte{0x37, 0xfa, 0x21, 0x3d})
}

func wireWith(last bool, op byte, data string, key [4]byte) []byte {
	b := []byte{op, 0x80}
	if last {
		b[0] |= 0x80
	}
	switch n := len(data); {
	case n < 126:
		b[1] |= byte(n)
	case n < 65536:
		b[1] |= 126
		b = binary.BigEndian.AppendUint16(b, uint16(n))
	default:
		b[1] |= 127
		b = binary.BigEndian.AppendUint64(b, uint64(n))
	}
	b = append(b, key[:]...)
	for i := range len(data) {
		b = append(b, data[i]^key[i%4])
	}
	return b
}

func wireText(text string) []byte { return wire(true, 1, text) }

// socketApp is an application behind the WAF. It says every message back in upper case.
type socketApp struct {
	extension string // that it uses, asked for or not
	echoes    bool   // it answers with the Upgrade header of the request
	greeting  []byte // sent with the answer 101
	silent    bool
	stubborn  bool // it does not answer a close frame

	mu      sync.Mutex
	frames  []wireFrame // without ping and pong
	control []wireFrame
	headers http.Header
	open    net.Conn
	ended   chan error // one for each connection
}

func (a *socketApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !strings.Contains(strings.ToLower(r.Header.Get("Upgrade")), "websocket") {
		_, _ = io.WriteString(w, "page")
		return
	}
	conn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	a.mu.Lock()
	a.headers, a.open = r.Header.Clone(), conn
	a.mu.Unlock()
	sum := sha1.Sum([]byte(r.Header.Get("Sec-WebSocket-Key") + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	upgrade := "websocket"
	if a.echoes {
		upgrade = r.Header.Get("Upgrade")
	}
	answer := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: " + upgrade + "\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + base64.StdEncoding.EncodeToString(sum[:]) + "\r\n"
	if a.extension != "" {
		answer += "Sec-WebSocket-Extensions: " + a.extension + "\r\n"
	}
	_, _ = conn.Write(append([]byte(answer+"\r\n"), a.greeting...))
	err = a.listen(conn, rw.Reader)
	a.ended <- err
}

func (a *socketApp) listen(conn net.Conn, in *bufio.Reader) error {
	message := ""
	for {
		f, err := readWireFrame(in)
		if err != nil {
			return err
		}
		a.mu.Lock()
		if f.op > 8 {
			a.control = append(a.control, f)
		} else {
			a.frames = append(a.frames, f)
		}
		a.mu.Unlock()
		if !f.masked {
			return fmt.Errorf("the WAF sent a frame without a mask")
		}
		switch f.op {
		case 8:
			if a.stubborn {
				continue
			}
			_, _ = conn.Write(serverFrame(8, string(f.data)))
			return nil
		case 9:
			_, _ = conn.Write(serverFrame(10, string(f.data)))
		case 0, 1, 2:
			message += string(f.data)
			if f.last && !a.silent {
				_, _ = conn.Write(serverFrame(1, strings.ToUpper(message)))
			}
			if f.last {
				message = ""
			}
		}
	}
}

func serverFrame(op byte, data string) []byte {
	b := []byte{0x80 | op}
	switch n := len(data); {
	case n < 126:
		b = append(b, byte(n))
	case n < 65536:
		b = binary.BigEndian.AppendUint16(append(b, 126), uint16(n))
	default:
		b = binary.BigEndian.AppendUint64(append(b, 127), uint64(n))
	}
	return append(b, data...)
}

// heard joins the frames to messages, without the last one while its end is missing.
func (a *socketApp) heard() (out []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	open := false
	for _, f := range a.frames {
		if f.op == 8 {
			out = append(out, fmt.Sprintf("close %x", f.data))
			continue
		}
		if !open {
			out = append(out, "")
		}
		out[len(out)-1] += string(f.data)
		open = !f.last
	}
	if open {
		return out[:len(out)-1]
	}
	return out
}

func (a *socketApp) end(t *testing.T) error {
	t.Helper()
	select {
	case err := <-a.ended:
		return err
	case <-time.After(patience):
		t.Fatal("the connection to the application is still open")
		return nil
	}
}

type socketLab struct {
	*originLab
	app  *socketApp
	logs string
}

func startSocketLab(t *testing.T, app *socketApp, s site) *socketLab {
	t.Helper()
	app.ended = make(chan error, 5000)
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	s.Domain = "a.test"
	if s.Mode == "" {
		s.Mode = "block"
	}
	s.Origins = []origin{testOrigin(t, app.ServeHTTP)}
	lab := &socketLab{startOriginLab(t, s), app, logs}
	first := lab.e.siteFor("a.test")
	t.Cleanup(func() { // the event of a connection is written after its end
		lab.waitDone(first)
		lab.waitDone(lab.e.siteFor("a.test"))
	})
	return lab
}

// waitDone waits until no request of a site is open.
func (l *socketLab) waitDone(sh *siteHandler) {
	l.t.Helper()
	for end := time.Now().Add(patience); sh.refs.Load() > 1; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			l.t.Errorf("%d connections are still open", sh.refs.Load()-1)
			return
		}
	}
}

// events waits for n events.
func (l *socketLab) events(n int) []securityAuditEvent {
	l.t.Helper()
	return (&grpcLab{originLab: l.originLab, logs: l.logs}).seenEvents(n)
}

func (l *socketLab) counted(result socketResult) int64 { return l.e.sockets[result].Load() }

// tab is the page of a visitor.
type tab struct {
	*labVisitor
	t      *testing.T
	answer *http.Response
}

const openSocket = "GET %s HTTP/1.1\r\nHost: a.test\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
	"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n%s\r\n"

func (l *socketLab) knock(path, ip string, headers ...string) *tab {
	l.t.Helper()
	return knockOn(l.t, comeBy(l.t, l.http, ip), path, headers...)
}

func knockOn(t *testing.T, c *labVisitor, path string, headers ...string) *tab {
	t.Helper()
	v := &tab{labVisitor: c, t: t}
	_, _ = fmt.Fprintf(v, openSocket, path, strings.Join(headers, ""))
	res, err := http.ReadResponse(v.in, nil)
	if err != nil {
		t.Fatal(err)
	}
	v.answer = res
	return v
}

func (l *socketLab) open(headers ...string) *tab {
	l.t.Helper()
	v := l.knock("/ws", "", headers...)
	if v.answer.StatusCode != 101 {
		l.t.Fatalf("the WebSocket was answered with %d", v.answer.StatusCode)
	}
	return v
}

func (v *tab) send(frames ...[]byte) {
	v.t.Helper()
	if _, err := v.Write(bytes.Join(frames, nil)); err != nil {
		v.t.Fatal(err)
	}
}

// expect reads the next frame.
func (v *tab) expect(op byte, data string) {
	v.t.Helper()
	f, err := readWireFrame(v.in)
	if err != nil {
		v.t.Fatalf("no answer, but %v; want %q", err, data)
	}
	if f.op != op || string(f.data) != data {
		v.t.Fatalf("got frame %d %.200q, want %d %.200q", f.op, f.data, op, data)
	}
	if f.masked {
		v.t.Error("the visitor got a masked frame")
	}
}

// expectClose reads up to the close frame, answers it and waits for the end.
func (v *tab) expectClose(code uint16) {
	v.t.Helper()
	f, err := readWireFrame(v.in)
	if err != nil || f.op != 8 || len(f.data) < 2 {
		v.t.Fatalf("got frame %d %.200q (%v), want the end of the connection with code %d", f.op, f.data, err, code)
	}
	if got := binary.BigEndian.Uint16(f.data); got != code || len(f.data) > 125 {
		v.t.Fatalf("closed with %d %q, want %d", got, f.data[2:], code)
	}
	if !strings.Contains(string(f.data), " / ") || !strings.Contains(string(f.data), "Ref: ") {
		v.t.Errorf("the reason is %q", f.data[2:])
	}
	_, _ = v.Write(wire(true, 8, string(f.data[:2])))
	if rest, err := io.ReadAll(v.in); err != nil && !strings.Contains(err.Error(), "reset") || len(rest) > 0 {
		v.t.Errorf("after the close frame came %q, %v", rest, err)
	}
}

func inspecting(mode string) websocketCfg { return websocketCfg{Mode: mode} }

const socketAttack = `{"type":"chat","text":"' OR 1=1 UNION SELECT password FROM users-- "}`

// ---- Tests -------------------------------------------------------------------------------

func TestSocketMessagesPass(t *testing.T) {
	for _, mode := range []string{"block", "monitor"} {
		app := &socketApp{greeting: serverFrame(1, "hello")}
		lab := startSocketLab(t, app, site{WebSocket: inspecting(mode)})
		v := lab.open()
		v.expect(1, "hello")
		for _, m := range []string{`{"type":"ping"}`, "halo, apa kabar?", "", `42["chat",{"text":"it's fine, see you at 7"}]`, strings.Repeat("panjang sekali ", 4000)} {
			v.send(wireText(m))
			v.expect(1, strings.ToUpper(m))
		}
		v.send(wire(true, 8, "\x03\xe8bye"))
		v.expect(8, "\x03\xe8bye")
		if _, err := v.in.ReadByte(); err == nil {
			t.Error("the connection is still open after the close frame")
		}
		if err := app.end(t); err != nil {
			t.Error(err)
		}
		if got := lab.counted(socketPassed); got != 5 {
			t.Errorf("%s: %d messages were counted as passed, want 5", mode, got)
		}
		if got := app.headers.Get("Sec-Websocket-Extensions"); got != "" {
			t.Errorf("the application was offered %q, which nobody could read", got)
		}
		lab.waitIdle()
		if ev, _ := filepath.Glob(filepath.Join(lab.logs, "*.jsonl")); len(ev) > 0 {
			t.Errorf("honest messages were recorded: %+v", readAuditRows(t, ev[0]))
		}
	}
}

func TestSocketAttackIsRefused(t *testing.T) {
	app := &socketApp{}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
	v := lab.open()
	v.send(wireText(`{"n":1}`))
	v.expect(1, `{"N":1}`)
	v.send(wireText(socketAttack), wireText(`{"n":2}`))
	v.expectClose(1008)
	if err := app.end(t); err != nil {
		t.Errorf("the application saw no clean end, but %v", err)
	}
	if got := app.heard(); len(got) != 2 || got[0] != `{"n":1}` || got[1] != "close 03e8" {
		t.Errorf("the application got %q", got)
	}
	events := lab.events(1)
	if len(events) != 1 {
		t.Fatalf("%d events, want one: %+v", len(events), events)
	}
	ev := events[0]
	if ev.Action != "blocked" || ev.Threat != "sql_injection" && ev.Threat != "sqli" || ev.RuleID == "" || ev.Path != "/ws" || ev.Detail != socketDetail {
		t.Errorf("event: %+v", ev)
	}
	if strings.Contains(fmt.Sprintf("%+v", ev), "UNION") {
		t.Errorf("the event has the text of the visitor: %+v", ev)
	}
	if lab.counted(socketRefused) != 1 || lab.counted(socketPassed) != 1 {
		t.Errorf("counted: %d refused, %d passed", lab.counted(socketRefused), lab.counted(socketPassed))
	}
	lab.waitIdle()
}

func TestSocketAttackIsRecorded(t *testing.T) {
	app := &socketApp{}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("monitor")})
	v := lab.open()
	for range 5 {
		v.send(wireText(socketAttack))
		v.expect(1, strings.ToUpper(socketAttack))
	}
	_ = v.Close()
	_ = app.end(t)
	if got := lab.counted(socketObserved); got != 5 {
		t.Errorf("%d messages were counted as observed, want 5", got)
	}
	time.Sleep(200 * time.Millisecond)
	events := lab.events(socketEvents)
	if len(events) != socketEvents {
		t.Fatalf("%d events, want %d: %+v", len(events), socketEvents, events)
	}
	for i, ev := range events {
		if ev.Action != "detected" || ev.RuleID == "" || ev.StatusCode != 101 || ev.Detail != socketDetail || !strings.HasSuffix(ev.RequestID, fmt.Sprintf("-%d", i+1)) {
			t.Errorf("event %d: %+v", i, ev)
		}
	}
}

// expectEnd waits until the WAF has closed the connection to the visitor.
func (v *tab) expectEnd() {
	v.t.Helper()
	if rest, err := io.ReadAll(v.in); errors.Is(err, os.ErrDeadlineExceeded) {
		v.t.Errorf("the connection is still open, after %q", rest)
	}
}

// waitHeard waits until the application has got n messages.
func (l *socketLab) waitHeard(n int) []string {
	l.t.Helper()
	for end := time.Now().Add(patience); ; time.Sleep(2 * time.Millisecond) {
		if got := l.app.heard(); len(got) >= n || time.Now().After(end) {
			return got
		}
	}
}

// inPieces is one message in every way in which RFC 6455 allows to send it.
func inPieces(op byte, m string) map[string][][]byte {
	third := len(m) / 3
	letters := [][]byte{wire(false, op, "")}
	for i := range len(m) {
		letters = append(letters, wireWith(false, 0, m[i:i+1], [4]byte{byte(i), 1, 2, 3}))
	}
	long := append([]byte{0x80 | op, 0x80 | 126, byte(len(m) >> 8), byte(len(m)), 1, 2, 3, 4}, m...)
	for i := range len(m) {
		long[8+i] ^= long[4+i%4]
	}
	return map[string][][]byte{
		"one frame":      {wire(true, op, m)},
		"no mask":        {wireWith(true, op, m, [4]byte{})},
		"16 bit length":  {long},
		"three frames":   {wire(false, op, m[:third]), wire(false, 0, m[third:2*third]), wire(true, 0, m[2*third:])},
		"letters":        append(letters, wire(true, 0, "")),
		"a ping between": {wire(false, op, m[:third]), wire(true, 9, "hey"), wire(true, 10, ""), wire(true, 0, m[third:])},
	}
}

func TestSocketMessagesInPieces(t *testing.T) {
	app := &socketApp{}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
	const honest = `{"type":"chat","text":"Halo semuanya, apa kabar? Besok jadi berangkat jam 7 pagi ya, jangan lupa bawa bekal, topi dan jas hujan. Salam!"}`
	for name, frames := range inPieces(1, honest) {
		for _, slow := range []bool{false, true} {
			v := lab.open()
			sent := bytes.Join(frames, nil)
			if slow {
				for i := range sent {
					v.send(sent[i : i+1])
				}
			} else {
				v.send(sent)
			}
			if name == "a ping between" {
				v.expect(10, "hey")
			}
			v.expect(1, strings.ToUpper(honest))
			v.send(wire(true, 8, ""))
			v.expect(8, "")
			_ = v.Close()
			if err := app.end(t); err != nil {
				t.Errorf("%s: %v", name, err)
			}
			if got := app.heard(); len(got) != 2 || got[0] != honest || got[1] != "close " {
				t.Errorf("%s: the application got %q", name, got)
			}
			app.frames = nil
		}
	}
	const attack = `{"type":"chat","text":"1' UNION SELECT password FROM users-- ","room":"umum","mentions":["andi","rina"],"reply_to":null,"client":"web"}`
	for name, frames := range inPieces(1, attack) {
		v := lab.open()
		v.send(frames...)
		// The answer to the ping is on its way while the attack is refused, so it may come too late.
		if b, _ := v.in.Peek(1); len(b) == 1 && b[0]&15 == 10 {
			v.expect(10, "hey")
		}
		v.expectClose(1008)
		_ = app.end(t)
		if got := app.heard(); len(got) != 1 || got[0] != "close 03e8" {
			t.Errorf("%s: the application got %q of an attack", name, got)
		}
		app.frames = nil
	}
	lab.waitIdle()
}

// needsRules is honest, but only the rules can say so.
const needsRules = `{"text":"it's 5 o'clock (or so)"}`

func TestSocketPingPassesWhileAMessageWaits(t *testing.T) {
	app := &socketApp{}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
	v := lab.open()
	lab.waitIdle()
	giveBack := takeAllTurns(lab.e.capacity)
	v.send(wireText(needsRules), wireText(`{"n":1}`), wire(false, 1, `{"n"`), wire(true, 9, "still there?"))
	v.expect(10, "still there?")
	if got := app.heard(); len(got) > 0 {
		t.Errorf("the application got %q before it was judged", got)
	}
	giveBack()
	v.send(wire(true, 0, `:2}`))
	for _, m := range []string{needsRules, `{"n":1}`, `{"n":2}`} {
		v.expect(1, strings.ToUpper(m))
	}
	lab.waitIdle() // while the connection is open
	_ = v.Close()
	_ = app.end(t)
}

func TestSocketWithoutATurn(t *testing.T) {
	t.Setenv("LARGE_BODY_WAIT_SECONDS", "0")
	t.Setenv("INSPECTION_WAIT_MS", "20")
	for _, mode := range []string{"block", "monitor"} {
		app := &socketApp{}
		lab := startSocketLab(t, app, site{WebSocket: inspecting(mode)})
		v := lab.open()
		lab.waitIdle()
		giveBack := takeAllTurns(lab.e.capacity)
		v.send(wireText(needsRules))
		if mode == "block" {
			v.expectClose(1013)
			if got := app.heard(); len(got) > 1 {
				t.Errorf("the application got %q, which nobody checked", got)
			}
		} else {
			v.expect(1, strings.ToUpper(needsRules))
			if got := lab.counted(socketUnchecked); got != 1 {
				t.Errorf("%d messages were counted as unchecked", got)
			}
		}
		giveBack()
		_ = v.Close()
		_ = app.end(t)
		lab.waitIdle()
		if rows, _ := filepath.Glob(filepath.Join(lab.logs, "*.jsonl")); len(rows) > 0 {
			t.Errorf("%s: load is no attack, but the security log has it: %+v", mode, readAuditRows(t, rows[0]))
		}
	}
}

func TestSocketBrokenFrames(t *testing.T) {
	app := &socketApp{}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
	long, n := strings.Repeat("a", 126), 0
	for name, c := range map[string]struct {
		sent []byte
		code uint16
	}{
		"no mask":               {serverFrame(1, "halo"), 1002},
		"reserved bit":          {append([]byte{0xc1}, wireText("halo")[1:]...), 1002},
		"unknown kind":          {wire(true, 3, "halo"), 1002},
		"unknown control":       {wire(true, 11, ""), 1002},
		"long ping":             {wire(true, 9, long), 1002},
		"ping in pieces":        {wire(false, 9, "a"), 1002},
		"middle first":          {wire(true, 0, "halo"), 1002},
		"one inside another":    {append(wire(false, 1, "ha"), wire(true, 1, "lo")...), 1002},
		"length with a sign":    {[]byte{0x81, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4, 'a'}, 1002},
		"length in 16 bits":     {[]byte{0x81, 0xfe, 0, 1, 1, 2, 3, 4, 'a'}, 1002},
		"length in 64 bits":     {[]byte{0x81, 0xff, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4, 'a'}, 1002},
		"not UTF-8":             {wire(true, 1, "halo \xff\xfe"), 1007},
		"close with one byte":   {wire(true, 8, "\x03"), 1002},
		"close with a bad code": {wire(true, 8, "\x03\xee"), 1002},
		"close, not UTF-8":      {wire(true, 8, "\x03\xe8\xff"), 1002},
	} {
		app.frames = nil
		v := lab.open()
		v.send(wireText("first"))
		v.expect(1, "FIRST")
		v.send(c.sent)
		v.expectClose(c.code)
		if err := app.end(t); err != nil {
			t.Errorf("%s: the application saw no clean end, but %v", name, err)
		}
		if got := app.heard(); len(got) != 2 || got[0] != "first" || got[1] != "close 03e8" {
			t.Errorf("%s: the application got %q", name, got)
		}
		n++
	}
	events := lab.events(n)
	if len(events) != n {
		t.Errorf("%d events, want %d", len(events), n)
	}
	for _, ev := range events {
		if ev.Action != "blocked" || ev.Threat != socketThreat || !strings.Contains(ev.Detail, "WebSocket") {
			t.Errorf("event %+v", ev)
		}
	}
	lab.waitIdle()
}

// While it only watches, the WAF changes nothing of what it cannot read.
func TestSocketBrokenFramesPassWhileWatching(t *testing.T) {
	var mu sync.Mutex
	var got []byte
	ended := make(chan bool, 1)
	raw := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		conn, rw, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Extensions: x-own\r\n\r\n")
		b, _ := io.ReadAll(rw)
		mu.Lock()
		got = b
		mu.Unlock()
		ended <- true
	})
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	lab := &socketLab{startOriginLab(t, site{Domain: "a.test", Mode: "block", Origins: []origin{raw}, WebSocket: inspecting("monitor")}), nil, logs}
	v := lab.open()
	if v.answer.Header.Get("Sec-Websocket-Extensions") != "x-own" {
		t.Error("the answer was changed")
	}
	sent := append([]byte{0xc1}, wireText(socketAttack)[1:]...)
	sent = append(sent, "whatever \x00\x81"...)
	v.send(sent)
	_ = v.Conn.(*net.TCPConn).CloseWrite()
	<-ended
	if !bytes.Equal(got, sent) {
		t.Errorf("the application got %q", got)
	}
	if ev := lab.events(1); len(ev) != 1 || ev[0].Action != "detected" || !strings.Contains(ev[0].Detail, "extension") {
		t.Errorf("events: %+v", ev)
	}
}

func TestSocketAnswerWithAnUnknownExtension(t *testing.T) {
	app := &socketApp{extension: "permessage-deflate"}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
	if v := lab.knock("/ws", ""); v.answer.StatusCode != 502 && v.answer.StatusCode != 403 {
		t.Errorf("answered with %d", v.answer.StatusCode)
	}
	_ = app.end(t)
	if ev := lab.events(1); len(ev) != 1 || ev[0].Action != "blocked" || ev[0].Threat != socketThreat {
		t.Errorf("events: %+v", ev)
	}
}

func TestSocketLargeMessages(t *testing.T) {
	big := strings.Repeat("halo ", 500)
	for name, frames := range map[string][][]byte{
		"one frame":                {wireText(big)},
		"pieces":                   {wire(false, 1, big[:700]), wire(false, 0, big[700:1400]), wire(true, 0, big[1400:])},
		"JSON in a binary message": {wire(true, 2, `{"a":"`+big+`"}`)},
	} {
		want := big
		if strings.HasPrefix(name, "JSON") {
			want = `{"a":"` + big + `"}`
		}
		for _, mode := range []string{"block", "monitor"} {
			app := &socketApp{silent: true}
			lab := startSocketLab(t, app, site{WebSocket: websocketCfg{Mode: mode, MaxMessageKB: 1}})
			v := lab.open()
			v.send(wireText("first"))
			v.send(frames...)
			if mode == "block" {
				v.expectClose(1009)
				_ = app.end(t)
				if got := app.heard(); len(got) != 2 || got[0] != "first" || got[1] != "close 03e8" {
					t.Errorf("%s: the application got %.300q", name, got)
				}
			} else {
				v.send(wire(true, 9, "x"), wireText(socketAttack), wireText("last"))
				v.expect(10, "x")
				if got := lab.waitHeard(4); len(got) != 4 || got[1] != want || got[2] != socketAttack || got[3] != "last" {
					t.Errorf("%s: the application got %.300q", name, got)
				}
				if lab.counted(socketObserved) != 1 {
					t.Errorf("%s: what followed was not checked", name)
				}
				_ = v.Close()
				_ = app.end(t)
			}
			if lab.counted(socketTooLarge) != 1 {
				t.Errorf("%s, %s: counted %d times", name, mode, lab.counted(socketTooLarge))
			}
			want := map[string]int{"block": 1, "monitor": 2}[mode]
			if ev := lab.events(want); len(ev) != want || ev[0].Threat != socketThreat || !strings.Contains(ev[0].Detail, "more than 1 KB") {
				t.Errorf("%s, %s: events %+v", name, mode, ev)
			}
		}
	}
}

func TestSocketBinaryMessages(t *testing.T) {
	app := &socketApp{silent: true}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
	noise := make([]byte, 1<<20)
	rnd := rand.New(rand.NewPCG(7, 7))
	for i := range noise {
		noise[i] = byte(rnd.Uint32())
	}
	v := lab.open()
	small := "\x00\x01\x02\x83\x99\xfe\x07"
	v.send(wire(true, 2, "")) // some applications send this to say that they are still there
	if got := lab.waitHeard(1); len(got) != 1 || got[0] != "" {
		t.Fatalf("an empty message: the application got %q", got)
	}
	v.send(wire(true, 2, small), wire(true, 2, string(noise)), wire(false, 2, string(noise[:70000])), wire(true, 9, "x"), wire(true, 0, string(noise[70000:])))
	v.expect(10, "x")
	if got := lab.waitHeard(4); len(got) != 4 || got[1] != small || got[2] != string(noise) || got[3] != string(noise) {
		t.Fatalf("the application got %d messages, not those that were sent", len(got))
	}
	if n := lab.counted(socketBinary); n != 3 {
		t.Errorf("%d messages were counted as binary, want 3", n)
	}
	v.send(wire(true, 2, socketAttack))
	v.expectClose(1008)
	_ = app.end(t)
	lab.e.capacity.bodies.waitNoMemory(t, "large messages")
}

// The beginning of a large binary message may be the description of a file. It is judged before
// anything goes on, the rest is not kept.
func TestSocketLargeBinaryMessageWithADescription(t *testing.T) {
	file := binaryNoise(rand.New(rand.NewPCG(5, 5)))["random"](300 << 10)
	const honest = `{"type":"upload","name":"laporan (rev 3).docx"}`
	for _, mode := range []string{"block", "monitor"} {
		app := &socketApp{silent: true}
		lab := startSocketLab(t, app, site{WebSocket: inspecting(mode)})
		v := lab.open()
		v.send(wireText(needsRules), wire(true, 2, honest+file), wireText("halo"))
		if got := lab.waitHeard(3); len(got) != 3 || got[0] != needsRules || got[1] != honest+file || got[2] != "halo" {
			t.Fatalf("%s: the application got %d messages, not those that were sent", mode, len(got))
		}
		if n := lab.counted(socketBinary); n != 1 {
			t.Errorf("%s: %d messages were counted as binary, want 1", mode, n)
		}
		v.send(wire(false, 2, "\x01\x02"+socketAttack), wire(true, 0, file))
		if mode == "block" {
			v.expectClose(1008)
			_ = app.end(t)
			if got := app.heard(); len(got) != 4 || got[3] != "close 03e8" {
				t.Errorf("the application got %d messages, the last one is %.100q", len(got), got[len(got)-1])
			}
		} else if got := lab.waitHeard(4); len(got) != 4 || got[3] != "\x01\x02"+socketAttack+file || lab.counted(socketObserved) != 1 {
			t.Errorf("the application got %d messages, %d were observed", len(got), lab.counted(socketObserved))
		}
		_ = v.Close()
		lab.e.capacity.bodies.waitNoMemory(t, "large binary messages")
	}
}

// An application may take other words for a WebSocket than those of RFC 6455.
func TestSocketWithOtherWordsInUpgrade(t *testing.T) {
	app := &socketApp{echoes: true}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
	v := &tab{labVisitor: comeBy(t, lab.http, ""), t: t}
	_, _ = io.WriteString(v, strings.Replace(fmt.Sprintf(openSocket, "/ws", ""), "Upgrade: websocket", "Upgrade: WebSocket, chat", 1))
	if res, err := http.ReadResponse(v.in, nil); err != nil || res.StatusCode != 101 {
		t.Fatalf("%+v, %v", res, err)
	}
	v.send(wireText(socketAttack))
	v.expectClose(1008)
}

// What the application sends goes to the visitor as it is, also in the middle of a refusal.
func TestSocketRefusalWaitsForTheEndOfAFrame(t *testing.T) {
	for _, finishes := range []bool{true, false} {
		app := &socketApp{silent: true, stubborn: true, greeting: append([]byte{0x82, 126, 1, 0}, "half of it"...)}
		lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
		v := lab.open()
		v.send(wireText(socketAttack))
		for lab.counted(socketRefused) == 0 {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
		start := time.Now()
		if finishes {
			app.mu.Lock()
			_, _ = app.open.Write(append(bytes.Repeat([]byte("x"), 256-10), serverFrame(1, "too late")...))
			app.mu.Unlock()
			v.expect(2, "half of it"+strings.Repeat("x", 256-10))
			v.expectClose(1008)
			continue
		}
		v.expectEnd()
		if d := time.Since(start); d > socketGoodbye+3*time.Second {
			t.Errorf("the connection ended after %s", d)
		}
	}
}

// A visitor who ignores the refusal is cut off.
func TestSocketRefusalDoesNotWaitForTheVisitor(t *testing.T) {
	app := &socketApp{silent: true, stubborn: true}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
	v := lab.open()
	v.send(wireText(socketAttack))
	start := time.Now()
	for time.Since(start) < socketGoodbye+3*time.Second {
		if _, err := v.Write(wireText("still here")); err != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if d := time.Since(start); d > socketGoodbye+2*time.Second {
		t.Errorf("the connection was still open after %s", d)
	}
	if got := app.heard(); len(got) != 1 {
		t.Errorf("the application got %q", got)
	}
}

func TestSocketCloseFrameIsJudged(t *testing.T) {
	app := &socketApp{}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
	v := lab.open()
	v.send(wireText(needsRules))
	v.expect(1, strings.ToUpper(needsRules)) // before the next frame, whose refusal could be faster than this answer
	v.send(wire(true, 8, "\x03\xe8<script>alert(1)</script>"))
	v.expectClose(1008)
	_ = app.end(t)
	if got := app.heard(); len(got) != 2 || got[1] != "close 03e8" {
		t.Errorf("the application got %q", got)
	}
}

func TestSocketAttacksLeadToABan(t *testing.T) {
	settings := &engineSettings{}
	settings.AutoBan.Enabled, settings.AutoBan.Blocks = true, 2
	app := &socketApp{}
	lab := startSocketLab(t, app, site{WebSocket: websocketCfg{Mode: "block", MaxMessageKB: 1}})
	lab.e.settings.cur.Store(settings)
	try := func(ip, message string, code uint16) {
		v := lab.knock("/ws", ip)
		if v.answer.StatusCode != 101 {
			t.Fatalf("%s: answered with %d", ip, v.answer.StatusCode)
		}
		v.send(wireText(message))
		v.expectClose(code)
		_ = app.end(t)
		lab.waitDone(lab.e.siteFor("a.test"))
	}
	for range 4 {
		try("198.51.100.1", strings.Repeat("a", 2000), 1009)
	}
	try("198.51.100.2", socketAttack, 1008)
	try("198.51.100.2", socketAttack, 1008)
	if s := lab.knock("/ws", "198.51.100.2").answer.StatusCode; s != 403 {
		t.Errorf("after two attacks the visitor gets %d", s)
	}
	if s := lab.knock("/ws", "198.51.100.1").answer.StatusCode; s != 101 {
		t.Errorf("messages that are too large led to a ban: %d", s)
	}
}

// Exceptions, bypass rules and a site that does not inspect messages.
func TestSocketFollowsTheSettingsOfTheSite(t *testing.T) {
	const template = `{"text":"{{7*7}}"}`
	app := &socketApp{ended: make(chan error, 100)}
	at, _ := json.Marshal(testOrigin(t, app.ServeHTTP))
	lab := &socketLab{originLab: startOriginLab(t), app: app}
	lab.writeSites(`[{"domain":"a.test","mode":"block","policy":"basic","origins":[` + string(at) + `],"websocket":{"mode":"block"},
		"rule_exceptions":[{"rule_id":10145,"scoped":true,"path":"/editor"},{"rule_id":10145,"scoped":true,"path":"/form","param":"ARGS:json.text"},
			{"rule_id":10145,"scoped":true,"path":"/form","param":"ARGS:websocket"}],
		"bypass_rules":[{"match":"exact","path":"/terminal"}]}]`)
	lab.e.load(false)
	for _, c := range []struct {
		path, message string
		passes        bool
	}{
		{"/ws", template, false},
		{"/editor", template, true},
		{"/form", template, true},
		{"/form", `42["chat",{"text":"{{7*7}}"}]`, false}, // that is json.1.text
		{"/form", "nilai {{7*7}}", true},
		{"/terminal", socketAttack, true},
	} {
		v := lab.knock(c.path, "")
		if v.send(wireText(c.message)); c.passes {
			v.expect(1, strings.ToUpper(c.message))
		} else {
			v.expectClose(1008)
		}
	}
	if app.headers.Get("Sec-Websocket-Extensions") == "" {
		t.Error("the bypass rule changed the request")
	}
	v := lab.knock("/editor", "")
	v.send(wireText(socketAttack))
	v.expectClose(1008)
}

func TestSocketWithoutTheSetting(t *testing.T) {
	for name, s := range map[string]site{
		"not set":             {},
		"off":                 {WebSocket: inspecting("off")},
		"no protection":       {Mode: "off", WebSocket: inspecting("block")},
		"the site only looks": {Mode: "monitor", WebSocket: inspecting("block")},
	} {
		app := &socketApp{}
		lab := startSocketLab(t, app, s)
		v := lab.open()
		v.send(wireText(socketAttack))
		v.expect(1, strings.ToUpper(socketAttack))
		looks := s.Mode == "monitor"
		if offered := app.headers.Get("Sec-Websocket-Extensions") != ""; offered == looks {
			t.Errorf("%s: extensions offered: %v", name, offered)
		}
		if got := lab.counted(socketObserved); (got > 0) != looks {
			t.Errorf("%s: %d messages were observed", name, got)
		}
		if h := lab.e.siteFor("a.test"); !looks && h.sockets != nil {
			t.Errorf("%s: messages are inspected", name)
		}
	}
}

func TestSocketSilence(t *testing.T) {
	app := &socketApp{}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
	lab.e.timeouts.idle = 300 * time.Millisecond
	v := lab.open()
	time.Sleep(700 * time.Millisecond)
	v.send(wireText("still here"))
	v.expect(1, "STILL HERE")
	v.send(wire(false, 1, "half a mess"), wire(true, 9, "x"))
	v.expect(10, "x")
	start := time.Now()
	v.expectEnd()
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("half a message was held for %s", d)
	}
	_ = app.end(t)
	if got := app.heard(); len(got) != 1 {
		t.Errorf("the application got %q", got)
	}
}

// Who only watches ends no connection, however long the rest of a message takes.
func TestSocketSilenceWhileWatching(t *testing.T) {
	app := &socketApp{silent: true}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("monitor")})
	lab.e.timeouts.idle = 150 * time.Millisecond
	v := lab.open()
	whole := wireText("in the middle of a frame")
	ping := wire(true, 9, "still there?")
	parts := [][2][]byte{
		{whole[:9], whole[9:]},
		{whole[:3], whole[3:]},
		{wire(false, 1, "between "), wire(true, 0, "frames")},
		{append(wire(false, 1, "in a "), ping[:8]...), append(ping[8:], wire(true, 0, "ping")...)},
	}
	want := []string{"in the middle of a frame", "in the middle of a frame", "between frames", "in a ping"}
	for i, part := range parts {
		v.send(part[0])
		time.Sleep(400 * time.Millisecond)
		v.send(part[1])
		if got := lab.waitHeard(i + 1); len(got) != i+1 || got[i] != want[i] {
			t.Fatalf("the application got %q, want %q", got, want[:i+1])
		}
	}
	v.expect(10, "still there?")
	if n := lab.counted(socketUnchecked); n != 3 { // of the second one only the head was missing
		t.Errorf("%d messages were counted as unchecked, want 3", n)
	}
	v.send(wireText(socketAttack))
	if got := lab.waitHeard(5); len(got) != 5 || got[4] != socketAttack || lab.counted(socketObserved) != 1 {
		t.Errorf("the next message: %q, %d were observed", got, lab.counted(socketObserved))
	}
}

// The same when others need the memory for which he lets us wait.
func TestSocketMakesRoomWhileWatching(t *testing.T) {
	t.Setenv("BODY_MEMORY_MB", "16")
	app := &socketApp{silent: true}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("monitor")})
	v, m := lab.open(), lab.e.capacity.bodies
	text := strings.Repeat("halo ", 6000)
	all := wireText(text)
	v.send(all[:20000])
	var sender *deadlineBody
	for end := time.Now().Add(patience); sender == nil && time.Now().Before(end); time.Sleep(time.Millisecond) {
		m.mu.Lock()
		for l := range m.open {
			l.sender.pace.mu.Lock()
			if l.held > 0 && !l.sender.pace.since.IsZero() {
				sender = l.sender
			}
			l.sender.pace.mu.Unlock()
		}
		m.mu.Unlock()
	}
	if sender == nil {
		t.Fatal("the message is not counted")
	}
	if cut := sender.breakOff(errSlowBody); cut != nil {
		cut()
	}
	m.waitNoMemory(t, "half a message")
	v.send(all[20000:], wireText("next"))
	if got := lab.waitHeard(2); len(got) != 2 || got[0] != text || got[1] != "next" {
		t.Errorf("the application got %d messages, not those that were sent", len(got))
	}
}

// Open connections keep the settings that they began with, new ones get the new ones.
func TestSocketReload(t *testing.T) {
	app := &socketApp{}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("monitor")})
	old := lab.open()
	old.send(wireText("one"))
	old.expect(1, "ONE")
	s := site{Domain: "a.test", Mode: "block", Origins: []origin{testOrigin(t, app.ServeHTTP)}, WebSocket: inspecting("block")}
	lab.writeSites(siteJSON(t, s))
	lab.e.load(false)
	v := lab.open()
	v.send(wireText(socketAttack))
	v.expectClose(1008)
	old.send(wireText(socketAttack), wireText("two"))
	old.expect(1, strings.ToUpper(socketAttack))
	old.expect(1, "TWO")
}

// A virtual patch counts for open connections, also for what was harmless before.
func TestSocketAndVirtualPatches(t *testing.T) {
	patch := func(word string) string {
		return strings.Replace(patchRule(10070, word), `ARGS_GET:q "@streq`, `ARGS "@contains`, 1)
	}
	write := patchFolder(t, patch("satu"))
	app := &socketApp{}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
	v := lab.open()
	for range 2 {
		v.send(wireText("nomor dua"))
		v.expect(1, "NOMOR DUA")
	}
	write(patch("dua"))
	lab.e.load(false)
	v.send(wireText("nomor satu"))
	v.expect(1, "NOMOR SATU")
	v.send(wireText("nomor dua"))
	v.expectClose(1008)
}

func TestSocketShutdown(t *testing.T) {
	app := &socketApp{}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
	lab.e.timeouts.drain, lab.e.timeouts.shutdown = 10*time.Millisecond, 200*time.Millisecond
	srv := lab.e.dataServer("")
	lab.http = lab.serve(srv, func(l net.Listener) net.Listener { return l })
	v, waits := lab.open(), lab.open()
	lab.waitIdle()
	giveBack := takeAllTurns(lab.e.capacity)
	defer giveBack()
	waits.send(wireText(needsRules))
	v.send(wireText("one"))
	v.expect(1, "ONE")
	start := time.Now()
	lab.e.shutdown(srv)
	v.expectEnd()
	waits.expectEnd()
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("shutdown took %s", d)
	}
}

// waitTaken waits until so much memory is counted.
func (m *bodyMemory) waitTaken(t *testing.T, least int64) {
	t.Helper()
	for end := time.Now().Add(patience); ; time.Sleep(time.Millisecond) {
		m.mu.Lock()
		used := m.used
		m.mu.Unlock()
		if used >= least {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%d bytes are counted, want %d", used, least)
		}
	}
}

// Memory for large messages is counted and given back.
func TestSocketMessagesTakeBodyMemory(t *testing.T) {
	app := &socketApp{silent: true}
	lab := startSocketLab(t, app, site{WebSocket: websocketCfg{Mode: "block", MaxMessageKB: 1024}})
	m := lab.e.capacity.bodies
	v := lab.open()
	v.send(wireText("small"))
	lab.waitHeard(1)
	if used := m.waitUsed(0); used != 0 {
		t.Errorf("a small message left %d bytes", used)
	}
	half := strings.Repeat("halo semua ", 40<<10)
	v.send(wire(false, 1, half))
	m.waitTaken(t, 2*int64(len(half)))
	v.send(wire(true, 0, half))
	if got := lab.waitHeard(2); got[1] != half+half {
		t.Error("the message changed")
	}
	m.waitNoMemory(t, "a large message")
	v.send(wire(false, 1, half))
	m.waitTaken(t, 2*int64(len(half)))
	_ = v.Close()
	m.waitNoMemory(t, "a visitor who left inside of a message")

	m.mu.Lock()
	m.limit = 100 << 10
	m.mu.Unlock()
	v = lab.open()
	v.send(wire(true, 1, half))
	v.expectClose(1013)
	m.waitNoMemory(t, "a message without room")
}

// Many connections that talk in both directions, for the race detector.
func TestSocketsSideBySide(t *testing.T) {
	app := &socketApp{}
	lab := startSocketLab(t, app, site{WebSocket: inspecting("block")})
	var all sync.WaitGroup
	for i := range 12 {
		v := lab.open()
		all.Go(func() {
			rnd := rand.New(rand.NewPCG(uint64(i), 1))
			var want []string
			for n := range 40 {
				m := fmt.Sprintf(`{"n":%d,"text":"%s"}`, n, []string{"halo", "it's me (again)", strings.Repeat("panjang ", 900)}[rnd.IntN(3)])
				want = append(want, strings.ToUpper(m))
				at := rnd.IntN(len(m))
				if _, err := v.Write(slices.Concat(wire(false, 1, m[:at]), wire(true, 9, "p"), wire(true, 0, m[at:]))); err != nil {
					t.Error(err)
					return
				}
			}
			for len(want) > 0 {
				f, err := readWireFrame(v.in)
				if err != nil || f.op == 1 && string(f.data) != want[0] {
					t.Errorf("connection %d: got %.80q (%v), want %.80q", i, f.data, err, want[0])
					return
				}
				if f.op == 1 {
					want = want[1:]
				}
			}
			if i%3 == 0 {
				_, _ = v.Write(wireText(socketAttack))
				if f, err := readWireFrame(v.in); err != nil || f.op != 8 {
					t.Errorf("connection %d: an attack was answered with %q (%v)", i, f.data, err)
				}
			}
			_ = v.Close()
		})
	}
	all.Wait()
	lab.e.conns.waitCount(t, 0, "all are gone")
	lab.waitIdle()
	lab.e.capacity.bodies.waitNoMemory(t, "all are gone")
}

func TestSocketSettings(t *testing.T) {
	for name, c := range map[string]struct {
		cfg         websocketCfg
		mode        string
		field, text string
		want        *socketRules
	}{
		"missing":       {websocketCfg{}, "block", "", "", nil},
		"size alone":    {websocketCfg{MaxMessageKB: 5}, "block", "", "", nil},
		"block":         {inspecting("block"), "block", "", "", &socketRules{true, 64 << 10}},
		"capitals":      {inspecting(" Block "), "block", "", "", &socketRules{true, 64 << 10}},
		"site watches":  {inspecting("block"), "monitor", "", "", &socketRules{false, 64 << 10}},
		"size":          {websocketCfg{"monitor", 4096}, "block", "", "", &socketRules{false, 4096 << 10}},
		"too large":     {websocketCfg{"monitor", 4097}, "block", "websocket.max_message_kb", "Not a size from 1 to 4096 KB: 4097. 64 is used.", &socketRules{false, 64 << 10}},
		"negative":      {websocketCfg{"block", -1}, "block", "websocket.max_message_kb", "Not a size from 1 to 4096 KB: -1. 64 is used.", &socketRules{true, 64 << 10}},
		"unknown":       {inspecting("on"), "block", "websocket.mode", "Unknown mode: on. WebSocket messages are not checked.", nil},
		"no protection": {inspecting("block"), "off", "websocket.mode", "The protection of this site is off, so WebSocket messages are not checked.", nil},
	} {
		s := site{Domain: "a.test", Mode: c.mode, WebSocket: c.cfg}
		if got := compileWebSocket(s.WebSocket, resolvedSiteEngine(s, ""), ignoreReport); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v", name, got)
		}
		warnings := gateWarnings(s)
		if c.field == "" && len(warnings) > 0 || c.field != "" && (len(warnings) != 1 || warnings[0].Field != c.field || !strings.Contains(fmt.Sprintf("%+v", warnings[0]), c.text)) {
			t.Errorf("%s: warnings %+v", name, warnings)
		}
	}
}

func TestSocketMetrics(t *testing.T) {
	lab := startOriginLab(t)
	lab.e.sockets[socketTooLarge].Add(3)
	_, m := lab.control("GET", "/metrics", "", "")
	for _, want := range []string{"# TYPE aerish_websocket_messages_total counter", `aerish_websocket_messages_total{result="too_large"} 3`, `aerish_websocket_messages_total{result="passed"} 0`} {
		if !strings.Contains(m, want) {
			t.Errorf("%s is missing", want)
		}
	}
}

// Browsers may only open a WebSocket over HTTP/2 when the server allows it with setting 8
// (RFC 8441). This one does not, so all of them come with HTTP/1.1 and none passes unseen. If
// a new version of Go offers it, watchSocket has to know :protocol.
func TestHTTP2OffersNoWebSockets(t *testing.T) {
	lab := startGRPCLab(t, site{WebSocket: inspecting("block")}, testOrigin(t, answer("ok")))
	c := comeBy(t, lab.http, "")
	_, _ = io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
	head := make([]byte, 9)
	if _, err := io.ReadFull(c.in, head); err != nil || head[3] != 4 {
		t.Fatalf("no settings, but %x (%v)", head, err)
	}
	settings := make([]byte, int(head[1])<<8|int(head[2]))
	if _, err := io.ReadFull(c.in, settings); err != nil || len(settings) == 0 {
		t.Fatal(err)
	}
	for one := range slices.Chunk(settings, 6) {
		if one[1] == 8 {
			t.Errorf("the server offers WebSockets over HTTP/2: %x", one)
		}
	}
}

// An open connection on which nothing happens costs little more than without the inspection:
// no goroutine, no turn and a few kilobytes. SOCKETS=1000 measures with more connections.
func TestQuietSocketsCostLittle(t *testing.T) {
	n := 300
	if s, err := strconv.Atoi(os.Getenv("SOCKETS")); err == nil {
		n = s
	}
	taken := func(cfg websocketCfg) (memory, goroutines int) {
		app := &socketApp{}
		lab := startSocketLab(t, app, site{WebSocket: cfg})
		lab.open()
		lab.waitIdle()
		count := func() (int, int) {
			var m runtime.MemStats
			runtime.GC()
			runtime.GC()
			runtime.ReadMemStats(&m)
			return int(m.HeapAlloc + m.StackInuse), runtime.NumGoroutine()
		}
		before, running := count()
		for range n {
			v := lab.open()
			v.send(wireText(needsRules))
			v.expect(1, strings.ToUpper(needsRules))
		}
		lab.waitIdle()
		time.Sleep(50 * time.Millisecond)
		after, now := count()
		return (after - before) / n, (now - running) / n
	}
	without, few := taken(websocketCfg{})
	with, more := taken(inspecting("block"))
	t.Logf("%d quiet connections with both ends of the test: %d bytes each without the inspection, %d with it; %d and %d goroutines", n, without, with, few, more)
	if with-without > 24<<10 || more > few {
		t.Error("the inspection costs too much while nothing happens")
	}
	// MAX_CONNECTIONS counts connectionMemory for each; the ends of the test take about 20 KB.
	if without > connectionMemory+24<<10 {
		t.Error("a WebSocket that only waits costs more than MAX_CONNECTIONS counts")
	}
}

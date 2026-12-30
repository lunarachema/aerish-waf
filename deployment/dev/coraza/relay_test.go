package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// lent is how many large buffers are out.
func (b *relayBuffers) lent(of int64) int64 { return of - b.free.Load() }

func waitLent(t *testing.T, b *relayBuffers, of, want int64, when string) {
	t.Helper()
	for end := time.Now().Add(patience); b.lent(of) != want; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s: %d large buffers are lent, want %d", when, b.lent(of), want)
		}
	}
}

func TestRelayBuffersFollowTheMemory(t *testing.T) {
	for memory, want := range map[int64]int64{0: 4096, 32 << 20: 64, 1 << 30: 1024, 8 << 30: 8192} {
		if got := newRelayBuffers(memory).free.Load(); got != want {
			t.Errorf("%d bytes of memory: %d buffers, want %d", memory, got, want)
		}
	}
}

// relayed starts a relay between two connections and returns their outer ends.
func relayed(t *testing.T, buffers *relayBuffers) (from, to net.Conn, done chan error) {
	t.Helper()
	pair := func() (a, b net.Conn) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		if a, err = net.Dial("tcp", ln.Addr().String()); err == nil {
			b, err = ln.Accept()
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = a.Close(), b.Close() })
		return a, b
	}
	from, in := pair()
	out, to := pair()
	done = make(chan error, 1)
	go func() {
		_, err := relay(out, in, in.SetReadDeadline, buffers)
		_ = out.Close()
		done <- err
	}()
	return from, to, done
}

// Every byte arrives, in whatever pieces it comes and with whatever buffer.
func TestRelayPassesEverything(t *testing.T) {
	for name, buffers := range map[string]*relayBuffers{"with large buffers": newRelayBuffers(1 << 30), "without": {}, "no limit": nil} {
		from, to, done := relayed(t, buffers)
		sent := make([]byte, 3<<20)
		for i := range sent {
			sent[i] = byte(rand.Uint32())
		}
		go func() {
			for rest := sent; len(rest) > 0; {
				n := min(len(rest), []int{1, 100, relayBuffer - 1, relayBuffer, relayBuffer + 1, 5000, copyBuffer, 70000}[rand.IntN(8)])
				_, _ = from.Write(rest[:n])
				rest = rest[n:]
			}
			_ = from.Close()
		}()
		if got, err := io.ReadAll(to); err != nil || !bytes.Equal(got, sent) {
			t.Errorf("%s: %d bytes of %d arrived, or others (%v)", name, len(got), len(sent), err)
		}
		if err := <-done; err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A large buffer is lent only while much is coming, and a connection stays open without it.
func TestRelayGivesLargeBuffersBack(t *testing.T) {
	const all = 1024
	buffers := newRelayBuffers(1 << 30)
	from, to, _ := relayed(t, buffers)
	pass := func(n int) {
		t.Helper()
		_, _ = from.Write(bytes.Repeat([]byte("a"), n))
		if _, err := io.CopyN(io.Discard, to, int64(n)); err != nil {
			t.Fatal(err)
		}
	}
	pass(100)
	waitLent(t, buffers, all, 0, "after 100 bytes")
	// Exactly as much as the small one takes: nobody can know that nothing follows.
	pass(relayBuffer)
	waitLent(t, buffers, all, 1, "after a full small buffer")
	waitLent(t, buffers, all, 0, "when nothing has come for a while")
	time.Sleep(relayQuiet + 50*time.Millisecond) // no time limit was left behind
	pass(200 << 10)
	pass(10)
	waitLent(t, buffers, all, 1, "after a few bytes")
	for range relayLittle {
		pass(10)
	}
	waitLent(t, buffers, all, 0, "after a few bytes, again and again")
	pass(200 << 10)
	_ = from.Close()
	waitLent(t, buffers, all, 0, "after the end")
}

// Who does not take what he asked for keeps a large buffer; the others go on without.
func TestRelayWhenAllLargeBuffersAreLent(t *testing.T) {
	buffers := &relayBuffers{}
	buffers.free.Store(1)
	stuck, _, _ := relayed(t, buffers)
	go func() { _, _ = stuck.Write(make([]byte, 64<<20)) }()
	waitLent(t, buffers, 1, 1, "somebody does not read")
	from, to, _ := relayed(t, buffers)
	go func() { _, _ = from.Write(make([]byte, 1<<20)) }()
	if _, err := io.CopyN(io.Discard, to, 1<<20); err != nil {
		t.Fatal(err)
	}
	if buffers.lent(1) != 1 {
		t.Errorf("%d buffers are lent, and there is one", buffers.lent(1))
	}
}

func TestRelayReportsErrors(t *testing.T) {
	broken := errors.New("broken")
	noLimit := func(time.Time) error { return nil }
	if n, err := relay(io.Discard, io.MultiReader(strings.NewReader("abc"), failingReader{broken}), noLimit, nil); n != 3 || err != broken {
		t.Errorf("the source broke: %d bytes, %v", n, err)
	}
	if _, err := relay(failingWriter{broken}, strings.NewReader("abc"), noLimit, nil); err != broken {
		t.Errorf("the other side broke: %v", err)
	}
}

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

type failingWriter struct{ err error }

func (f failingWriter) Write([]byte) (int, error) { return 0, f.err }

// Behind TLS, with and without the inspection of messages, a connection lives on after its
// large buffer was taken away in the middle of a silence, and also what is large arrives.
func TestSocketLivesOnAfterSilence(t *testing.T) {
	long := strings.Repeat("panjang sekali ", 3000)
	for _, mode := range []string{"off", "monitor", "block"} {
		certs := t.TempDir()
		t.Setenv("CERTS_DIR", certs)
		cert, key := newTestCA(t).issue(t, false, "a.test", "a.test")
		storeCert(t, certs, "a.test", cert, key)
		lab := startSocketLab(t, &socketApp{}, site{WebSocket: inspecting(mode)})
		c := tls.Client(comeBy(t, lab.https, "").Conn, &tls.Config{InsecureSkipVerify: true, ServerName: "a.test"})
		v := knockOn(t, &labVisitor{c, bufio.NewReader(c)}, "/ws")
		say := func(text string) {
			t.Helper()
			v.send(wireText(text))
			v.expect(1, strings.ToUpper(text))
		}
		all := newRelayBuffers(memoryLimit()).free.Load()
		say("halo")
		say(long)
		v.send(wireText(strings.Repeat("x", 2*relayBuffer))[:relayBuffer]) // a full small buffer, then silence
		waitLent(t, lab.e.capacity.relays, all, 0, mode+": after a silence")
		v.send(wireText(strings.Repeat("x", 2*relayBuffer))[relayBuffer:])
		v.expect(1, strings.Repeat("X", 2*relayBuffer))
		say("halo lagi")
		say(long)
	}
}

// The event of a WebSocket is written at its end and says the same as that of any other
// request, although the rules forgot the request when the connection was open.
func TestSocketEventOfTheRequest(t *testing.T) {
	const attack = "/ws?id=1%27%20UNION%20SELECT%20password%20FROM%20users--%20-"
	events := func(s site, upgrade bool) securityAuditEvent {
		lab := startSocketLab(t, &socketApp{}, s)
		if upgrade {
			v := lab.knock(attack, "")
			if v.answer.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("answered with %d", v.answer.StatusCode)
			}
			v.send(wireText("halo"))
			v.expect(1, "HALO")
			if got := lab.events(0); len(got) != 0 {
				t.Errorf("before the end: %+v", got)
			}
			_ = v.Close()
		} else if status := lab.get("a.test", attack); status != 200 {
			t.Fatalf("answered with %d", status)
		}
		return lab.events(1)[0]
	}
	for _, s := range []site{{Mode: "monitor"}, {Mode: "monitor", WebSocket: inspecting("monitor")}} {
		page, socket := events(s, false), events(s, true)
		if socket.Action != "detected" || socket.Threat != "sql_injection" || socket.StatusCode != http.StatusSwitchingProtocols {
			t.Errorf("%+v", socket)
		}
		if socket.RuleID != page.RuleID || socket.MatchedVars != page.MatchedVars || socket.Severity != page.Severity || socket.Path != page.Path {
			t.Errorf("the WebSocket: %+v\nthe page: %+v", socket, page)
		}
	}
}

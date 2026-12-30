package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
)

// readStream is what a strict server makes of the bytes of a visitor. It reads slowly and
// simply, from the text of RFC 6455 and not from websocket.go.
type readStream struct {
	messages []string // complete ones: the kind and the content
	control  []string // ping and pong
	partial  string   // of the message that was running
	waits    bool     // the last frame is not complete
	broken   bool     // the stream breaks a rule
	rest     []byte   // from the frame on that breaks it
}

func (s readStream) String() string {
	return fmt.Sprintf("%q control %q partial %q broken %v rest %q", s.messages, s.control, s.partial, s.broken, s.rest)
}

func readLikeAServer(data []byte) (s readStream) {
	inside := false
	for len(data) > 0 {
		f, n, ok := cutFrame(data)
		if n == 0 {
			s.waits = true
			return s
		}
		if !ok || f.op == 0 && !inside || (f.op == 1 || f.op == 2) && inside {
			s.broken, s.rest = true, data
			return s
		}
		if n > len(data) {
			s.waits = true
			return s
		}
		data = data[n:]
		switch {
		case f.op == 8:
			s.messages = append(s.messages, "8"+string(f.data))
			return s
		case f.op > 8:
			s.control = append(s.control, string('0'+rune(f.op))+string(f.data))
			continue
		case f.op > 0:
			s.partial = string('0' + rune(f.op))
		}
		s.partial += string(f.data)
		if inside = !f.last; f.last {
			s.messages, s.partial = append(s.messages, s.partial), ""
		}
	}
	return s
}

// cutFrame returns the first frame and its length, 0 while the head is not complete. ok =
// false: no visitor may send such a frame.
func cutFrame(b []byte) (f wireFrame, n int, ok bool) {
	if len(b) < 2 {
		return f, 0, true
	}
	f = wireFrame{last: b[0]&128 != 0, op: b[0] & 15, masked: b[1]&128 != 0}
	size, at := uint64(b[1]&127), 2
	wide := map[uint64]int{126: 2, 127: 8}[size]
	key := 0
	if f.masked {
		key = 4
	}
	if len(b) < at+wide+key {
		return f, 0, true
	}
	if wide > 0 {
		size = 0
		for _, c := range b[at : at+wide] {
			size = size<<8 | uint64(c)
		}
		at += wide
	}
	short := wide == 2 && size < 126 || wide == 8 && size < 65536
	ok = f.masked && b[0]&0x70 == 0 && !short && size>>63 == 0 && slices.Contains([]byte{0, 1, 2, 8, 9, 10}, f.op) && (f.op < 8 || f.last && size < 126)
	if size > uint64(len(b)) {
		return f, len(b) + 1, ok
	}
	n = at + key + int(size)
	if n <= len(b) && f.masked {
		f.data = slices.Clone(b[at+4 : n])
		for i := range f.data {
			f.data[i] ^= b[at+i%4]
		}
	}
	return f, n, ok
}

// loopback is both an application and a visitor that keep what they get.
type loopback struct {
	net.Conn
	mu  sync.Mutex
	got []byte
}

func (l *loopback) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.got = append(l.got, p...)
	return len(p), nil
}

func (l *loopback) Close() error                     { return nil }
func (l *loopback) SetReadDeadline(time.Time) error  { return nil }
func (l *loopback) SetWriteDeadline(time.Time) error { return nil }

// frameLab passes streams through a guard whose only rule refuses the word attack.
type frameLab struct {
	e   *engine
	waf coraza.WAF
}

func newFrameLab(t testing.TB) *frameLab {
	waf, err := newSiteWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\nSecRequestBodyAccess On\nSecRule ARGS \"@rx attack\" \"id:1,phase:2,deny,status:403,log,msg:'x',severity:'CRITICAL',tag:'attack-generic'\""))
	if err != nil {
		t.Fatal(err)
	}
	rxCompiled.prepare()
	e := newEngine(t.TempDir()+"/none.json", "standard", "")
	t.Cleanup(e.close)
	return &frameLab{e, waf}
}

func (l *frameLab) guard(rules socketRules) (g *socketGuard, app, visitor *loopback) {
	q := &reqInfo{id: "0123456789abcdef", site: &siteHandler{sockets: &rules}, capacity: l.e.capacity}
	q.site.rules.Store(&liveRules{waf: l.waf})
	r := httptest.NewRequest("GET", "/ws", nil)
	r.Header.Set("Upgrade", "websocket")
	r = r.WithContext(context.WithValue(r.Context(), reqInfoKey{}, q))
	g = l.e.watchSocket(r, q)
	g.begin(&inspection{waf: l.waf, r: r})
	app, visitor = &loopback{}, &loopback{}
	g.app = app
	g.guard(visitor)
	return g, app, visitor
}

func (l *frameLab) pass(rules socketRules, chunk int, data []byte) (app, visitor []byte) {
	g, a, v := l.guard(rules)
	out := &socketApplication{ReadWriteCloser: a, g: g}
	for part := range slices.Chunk(data, chunk) {
		if _, err := out.Write(slices.Clone(part)); err != nil {
			break
		}
	}
	g.settle()
	g.leave()
	g.close()
	return a.got, v.got
}

// lastWords is a visitor whose last bytes come together with the end of the connection.
type lastWords struct {
	loopback
	words []byte
}

func (l *lastWords) Read(p []byte) (int, error) {
	n := copy(p, l.words)
	l.words = l.words[n:]
	return n, io.EOF
}

func TestSocketLastMessageIsNotLost(t *testing.T) {
	lab := newFrameLab(t)
	g, app, _ := lab.guard(socketRules{block: true, most: 1 << 10})
	from := g.guard(&lastWords{words: slices.Concat(wireText("one"), wireText("two (it's the last)"))})
	if _, err := io.Copy(&socketApplication{ReadWriteCloser: app, g: g}, from); err != nil {
		t.Error(err)
	}
	g.close()
	if got := readLikeAServer(app.got); !slices.Equal(got.messages, []string{"1one", "1two (it's the last)"}) {
		t.Errorf("the application got %v", got)
	}
}

// A mistake in our reader must end the connection and not leave it hanging for ever.
func TestSocketEndsAfterABug(t *testing.T) {
	lab := newFrameLab(t)
	g, app, _ := lab.guard(socketRules{block: true, most: 1 << 10})
	g.waf, g.known = lab.waf, &knownFields{} // writing to its map panics
	if _, err := (&socketApplication{ReadWriteCloser: app, g: g}).Write(wireText("halo")); err == nil {
		t.Error("the copying goes on")
	}
	ended := make(chan bool)
	go func() { g.close(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(patience):
		t.Fatal("close waits for a judge who is gone")
	}
	if len(app.got) > 0 {
		t.Errorf("the application got %q", app.got)
	}
}

// FuzzSocketStream: whatever a visitor sends, the application reads the same messages, but
// only up to the first one that is refused.
func FuzzSocketStream(f *testing.F) {
	lab := newFrameLab(f)
	for _, m := range []string{"halo", "an attack", strings.Repeat("a long text ", 40), ""} {
		for _, frames := range inPieces(1, m) {
			f.Add(bytes.Join(append(frames, wire(true, 2, "\x00\xff"), wire(true, 8, "\x03\xe8bye"), wire(true, 1, "too late")), nil), false)
			f.Add(bytes.Join(append(frames, wire(true, 2, m), []byte("\xff\xff\xffbroken")), nil), true)
		}
	}
	f.Add(slices.Concat(wire(false, 1, strings.Repeat("x", 900)), wire(true, 9, "p"), wire(true, 0, strings.Repeat("y", 900)), wireText("halo")), true)
	f.Add(slices.Concat(wire(false, 2, strings.Repeat("\x01", 900)), wire(false, 0, strings.Repeat("\x02", 900)), wire(true, 0, "z"), wire(true, 0, "z")), true)
	f.Fuzz(func(t *testing.T, data []byte, watches bool) {
		if len(data) > 8<<10 {
			return
		}
		in := readLikeAServer(data)
		var first readStream
		for i, chunk := range []int{8 << 10, 1, 7} {
			app, visitor := lab.pass(socketRules{block: !watches, most: 1 << 10}, chunk, data)
			out := readLikeAServer(app)
			if i == 0 {
				first = out
			} else if !slices.Equal(out.messages, first.messages) || out.partial != first.partial || !bytes.Equal(out.rest, first.rest) {
				t.Fatalf("in pieces of %d bytes the application reads %v, at once %v", chunk, out, first)
			}
			if watches {
				if !slices.Equal(out.messages, in.messages) || !slices.Equal(out.control, in.control) || !bytes.Equal(out.rest, in.rest) || in.broken && out.partial != in.partial {
					t.Fatalf("the application reads\n%v\ninstead of\n%v", out, in)
				}
				if len(visitor) > 0 {
					t.Fatalf("the visitor got %q", visitor)
				}
				continue
			}
			if out.broken {
				t.Fatalf("the application got %q, which breaks the rules", app)
			}
			passed := out.messages
			if len(visitor) > 0 { // refused
				if len(passed) == 0 || passed[len(passed)-1] != "8\x03\xe8" {
					t.Fatalf("the application was not told that the connection is over: %q", passed)
				}
				passed = passed[:len(passed)-1]
				if end, err := readWireFrame(bufio.NewReader(bytes.NewReader(visitor))); err != nil || end.op != 8 || len(end.data) > longestControl || len(visitor) != 2+len(end.data) {
					t.Fatalf("the visitor got %q", visitor)
				}
				if len(passed) == len(in.messages) && !in.broken && !in.waits && in.partial == "" && len(data) < 1<<10 {
					t.Fatalf("a correct stream was refused with %q", visitor)
				}
			} else if len(passed) != len(in.messages) || in.broken {
				t.Fatalf("the application reads %v instead of %v", out, in)
			}
			if len(passed) > len(in.messages) || !slices.Equal(passed, in.messages[:len(passed)]) || len(out.control) > len(in.control) || !slices.Equal(out.control, in.control[:len(out.control)]) {
				t.Fatalf("the application reads\n%v\ninstead of\n%v", out, in)
			}
			for _, m := range passed {
				if strings.Contains(m, "attack") && m[0] != '2' {
					t.Fatalf("an attack reached the application: %q", m)
				}
			}
		}
	})
}

// FuzzFrameFollower: the ends of the frames are found, however the bytes are cut.
func FuzzFrameFollower(f *testing.F) {
	f.Add(slices.Concat(serverFrame(1, "halo"), serverFrame(2, strings.Repeat("x", 300)), serverFrame(9, ""), serverFrame(8, "\x03\xe8")), uint8(3))
	f.Add(append(serverFrame(2, strings.Repeat("x", 70000)), 0x81), uint8(200))
	f.Add([]byte{0x81, 127, 255, 255, 255, 255, 255, 255, 255, 255, 1}, uint8(1))
	f.Fuzz(func(t *testing.T, data []byte, chunk uint8) {
		var want []int
		closed := false
		for at := 0; ; {
			frame, n, _ := cutFrame(data[at:])
			if n == 0 || at+n > len(data) {
				break
			}
			at += n
			closed = closed || frame.op == 8
			want = append(want, at)
		}
		var got []int
		follow, at := new(frameFollower), 0
		for part := range slices.Chunk(data, int(chunk)+1) {
			for n := 0; n < len(part); {
				k := follow.next(part[n:])
				if k <= 0 || k > len(part)-n {
					t.Fatalf("%d of %d bytes", k, len(part)-n)
				}
				n += k
				if follow.between() {
					got = append(got, at+n)
				}
			}
			at += len(part)
		}
		if !slices.Equal(got, want) || follow.closed != closed {
			t.Errorf("ends at %v, closed %v; want %v, %v", got, follow.closed, want, closed)
		}
	})
}

func TestFrameHeads(t *testing.T) {
	key := [4]byte{1, 2, 3, 4}
	for _, size := range []uint64{0, 1, 125, 126, 127, 65535, 65536, 1 << 40} {
		for _, k := range []*[4]byte{nil, &key} {
			b := appendHead(nil, size%2 == 0, 2, size, k)
			for n := range b {
				if headSize(b[:n]) <= n {
					t.Errorf("%d bytes are enough for a head of %d", n, len(b))
				}
			}
			h := readHead(b)
			if headSize(b) != len(b) || h.size != size || h.padded || h.last != (size%2 == 0) || h.op != 2 || h.masked != (k != nil) || k != nil && h.key != key {
				t.Errorf("%d: %x is read as %+v", size, b, h)
			}
		}
	}
	text := []byte("Hello from RFC 6455, a bit longer than eight bytes")
	for n := range text {
		b := slices.Clone(text)
		mask(b[:n], key)
		mask(b[n:], shifted(key, uint64(n)))
		for i := range b {
			if b[i] != text[i]^key[i%4] {
				t.Fatalf("cut at %d, byte %d is wrong", n, i)
			}
		}
	}
	// The example of RFC 6455, 5.7.
	if f, err := readWireFrame(bufio.NewReader(bytes.NewReader([]byte{0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58}))); err != nil || string(f.data) != "Hello" {
		t.Errorf("the reader of the tests: %+v %v", f, err)
	}
	if a, b := newKey(), newKey(); a == b {
		t.Error("the mask is always the same")
	}
}

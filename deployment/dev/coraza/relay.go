package main

// The bytes behind an upgrade (WebSocket). Nearly all of these connections only wait, most of
// the time, and the proxy of Go would keep 32 KB for each direction until they end. Here a
// connection waits with 1 KB for each. When that was filled more is coming, so it borrows a
// large buffer, until only little comes several times in a row, or nothing for a second.
//
// How many large ones there are is limited, because somebody who does not read what he asked
// for keeps his. Without one the bytes go on in small pieces.

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"
)

const (
	relayBuffer = 1 << 10
	relayQuiet  = time.Second
	relayLittle = 8    // times
	relayShare  = 32   // of the memory, for large buffers
	mostRelays  = 4096 // when nothing says how much memory there is
	leastRelays = 64
)

// relayBuffers counts the large buffers that are lent. nil = no limit.
type relayBuffers struct{ free atomic.Int64 }

func newRelayBuffers(memory int64) *relayBuffers {
	b, n := &relayBuffers{}, int64(mostRelays)
	if memory > 0 {
		n = max(leastRelays, memory/relayShare/copyBuffer)
	}
	b.free.Store(n)
	return b
}

func (b *relayBuffers) borrow() []byte {
	if b != nil && b.free.Add(-1) < 0 {
		b.free.Add(1)
		return nil
	}
	return copyBuffers.Get()
}

func (b *relayBuffers) giveBack(buf []byte) {
	copyBuffers.Put(buf)
	if b != nil {
		b.free.Add(1)
	}
}

// relay copies from src to dst until src ends. limit sets the time until which src may wait.
func relay(dst io.Writer, src io.Reader, limit func(time.Time) error, buffers *relayBuffers) (written int64, err error) {
	small := make([]byte, relayBuffer)
	var large []byte
	var until time.Time
	little := 0 // times in a row that a small buffer would have been enough
	quiet := func() {
		buffers.giveBack(large)
		large = nil
		_ = limit(time.Time{})
	}
	defer func() {
		if large != nil {
			buffers.giveBack(large)
		}
	}()
	for {
		buf := small
		if large != nil {
			if now := time.Now(); until.Sub(now) < relayQuiet/2 {
				until = now.Add(relayQuiet)
				_ = limit(until)
			}
			buf = large
		}
		n, err := src.Read(buf)
		if n > 0 {
			w, failed := dst.Write(buf[:n])
			if written += int64(w); failed == nil && w < n {
				failed = io.ErrShortWrite
			}
			if failed != nil {
				return written, failed
			}
		}
		switch {
		case err == io.EOF:
			return written, nil
		case err != nil && (large == nil || !errors.Is(err, os.ErrDeadlineExceeded)):
			return written, err
		case large == nil && n == relayBuffer:
			large, until, little = buffers.borrow(), time.Time{}, 0
		case large != nil && n >= relayBuffer:
			little = 0
		case large != nil:
			if little++; err != nil || little == relayLittle {
				quiet()
			}
		}
	}
}

// originSocket is the connection to the application behind an upgrade.
type originSocket struct {
	io.ReadWriteCloser
	conn    net.Conn // the same, for the time limit
	buffers *relayBuffers
}

// relays are the large buffers of the engine that serves the request.
func (q *reqInfo) relays() *relayBuffers {
	if q == nil || q.capacity == nil {
		return nil
	}
	return q.capacity.relays
}

func (s *originSocket) WriteTo(w io.Writer) (int64, error) {
	return relay(w, s.ReadWriteCloser, s.conn.SetReadDeadline, s.buffers)
}

func (s *originSocket) CloseWrite() error { return closeWrite(s.ReadWriteCloser) }

// WriteTo is called when the answer 101 is out. From then on nobody uses the two buffers of
// net/http, which it would keep as long as the connection.
func (c *upgradedConn) WriteTo(w io.Writer) (int64, error) {
	c.forgetBuffers()
	return relay(w, c.Conn, c.Conn.SetReadDeadline, c.owner.buffers)
}

func (c *upgradedConn) forgetBuffers() {
	if c.answer != nil {
		*c.answer.Reader, *c.answer.Writer = bufio.Reader{}, bufio.Writer{}
		c.answer = nil
	}
	conn := c.Conn
	if t, ok := conn.(*tls.Conn); ok {
		conn = t.NetConn()
	}
	if o, ok := conn.(*openingConn); ok {
		conn = o.Conn
	}
	if p, ok := conn.(*proxyConn); ok {
		p.forgetBuffer()
	}
}

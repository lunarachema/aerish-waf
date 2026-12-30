package main

// PROXY protocol v1 and v2: a TCP load balancer in front of the WAF announces the real
// client address in a short header before the first byte of the connection (HAProxy
// "send-proxy"). It is read only from trusted peers; from anybody else it stays part of
// the stream and fails as a bad request.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"
)

// proxyReadTimeout bounds the wait for the header. A trusted peer that sends nothing in
// that time (a pre-opened connection) is treated as a plain connection. Not shorter: a load
// balancer may send the header only together with the first data of the visitor.
const proxyReadTimeout = 10 * time.Second

var v2Signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}
var v1Prefix = []byte("PROXY ")

// proxyProtoListener must be the outermost layer: the header comes before the TLS
// ClientHello.
func proxyProtoListener(inner net.Listener, trusted []*net.IPNet, unfolds *unfolding) net.Listener {
	return &proxyListener{Listener: inner, trusted: trusted, unfolds: unfolds}
}

type proxyListener struct {
	net.Listener
	trusted []*net.IPNet
	unfolds *unfolding
	heard   func(conn net.Conn, visitor net.IP) // gets every address that is announced; nil = nobody
}

// Accept never reads: one silent connection must not keep others waiting. The header is
// read by the goroutine that serves the connection.
func (l *proxyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	p := &proxyConn{Conn: c, trusted: l.trusted, heard: l.heard}
	p.unfolds.of = l.unfolds
	return p, nil
}

type proxyConn struct {
	net.Conn
	trusted []*net.IPNet
	heard   func(conn net.Conn, visitor net.IP)

	once   sync.Once
	reader *bufio.Reader
	client net.Addr // announced address; nil = none
	err    error    // broken header: the connection is unusable

	read    bool // something of the visitor was read
	unfolds unfoldingConn
}

// readHeader runs before the first use of the connection. net/http asks for RemoteAddr
// before it sets any deadline, so clearing ours afterwards loses nothing.
func (c *proxyConn) readHeader() {
	c.once.Do(func() {
		c.reader = bufio.NewReader(c.Conn)
		peer := addrIP(c.Conn.RemoteAddr().String())
		if !matchNet(c.trusted, peer) {
			return
		}
		_ = c.Conn.SetReadDeadline(time.Now().Add(proxyReadTimeout))
		client, _, err := parseProxyHeader(c.reader)
		_ = c.Conn.SetReadDeadline(time.Time{})
		if err != nil && !errors.Is(err, errNoProxyHeader) {
			c.err = err
			return
		}
		if c.client = client; client != nil && c.heard != nil {
			c.heard(c.Conn, addrIP(client.String()))
		}
	})
}

func (c *proxyConn) Read(b []byte) (int, error) {
	c.readHeader()
	if c.err != nil {
		return 0, c.err
	}
	c.unfolds.giveBack()
	if c.reader == nil {
		return c.Conn.Read(b)
	}
	n, err := c.reader.Read(b)
	if n > 0 {
		if !c.read {
			c.read = true
			if opensHTTP2(b[:n]) {
				c.unfolds.http2.Store(true)
			}
		}
		c.unfolds.slowDown(n)
		c.unfolds.take()
	}
	return n, err
}

// forgetBuffer is for a connection that will wait for long, after an upgrade. Nobody may read
// from it at the same time.
func (c *proxyConn) forgetBuffer() {
	if c.readHeader(); c.reader != nil && c.reader.Buffered() == 0 {
		c.reader = nil
	}
}

func (c *proxyConn) Close() error {
	c.unfolds.close()
	return c.Conn.Close()
}

// RemoteAddr is the announced client, or the peer when none was announced.
func (c *proxyConn) RemoteAddr() net.Addr {
	c.readHeader()
	if c.client != nil {
		return c.client
	}
	return c.Conn.RemoteAddr()
}

func (c *proxyConn) announced() bool {
	c.readHeader()
	return c.client != nil
}

// errNoProxyHeader signals "these opening bytes are not a PROXY preamble" - the
// caller then treats the connection as plain and leaves the peeked bytes buffered.
var errNoProxyHeader = errors.New("proxyproto: no PROXY protocol header")

// parseProxyHeader detects and consumes a v1 or v2 PROXY header from r. It returns
// the source (real client) address, whether a header was consumed, and an error.
// Distinct outcomes:
//
//   - (addr, true, nil)         : header parsed; addr is the real client (or nil for
//     a LOCAL/UNKNOWN header, where consumed is still true).
//   - (nil, false, errNoProxyHeader): opening bytes match neither signature -> plain
//     connection; nothing consumed from the buffered reader.
//   - (nil, false, <other err>) : the signature matched but the header is malformed
//     or truncated -> a real framing fault (caller drops the connection).
func parseProxyHeader(r *bufio.Reader) (net.Addr, bool, error) {
	// Peek the 12-byte v2 signature length (also long enough to hold "PROXY ").
	head, err := r.Peek(len(v2Signature))
	if err != nil {
		// Fewer than 12 bytes available. It may still be a v1 line (v1 can be as
		// short as "PROXY UNKNOWN\r\n" = 15 bytes, so a short peek is unusual) or
		// simply not a PROXY connection. Try v1 on whatever prefix we can see.
		if short, _ := r.Peek(len(v1Prefix)); bytes.HasPrefix(short, v1Prefix) {
			return parseProxyV1(r)
		}
		return nil, false, errNoProxyHeader
	}

	if bytes.Equal(head, v2Signature) {
		return parseProxyV2(r)
	}
	if bytes.HasPrefix(head, v1Prefix) {
		return parseProxyV1(r)
	}
	return nil, false, errNoProxyHeader
}

// ---- PROXY protocol v1 (ASCII) ----------------------------------------------
//
// Format (RFC / HAProxy spec):
//
//	PROXY TCP4 <srcIP> <dstIP> <srcPort> <dstPort>\r\n
//	PROXY TCP6 <srcIP> <dstIP> <srcPort> <dstPort>\r\n
//	PROXY UNKNOWN\r\n                                  (source not conveyed)
//
// The line is at most 107 bytes including CRLF; we bound the read accordingly so a
// trusted peer can't stream an unbounded "line" at us.
const v1MaxLen = 107

// parseProxyV1 reads and parses one v1 header line from r (the "PROXY " prefix is
// still buffered, not yet consumed). It consumes exactly through the terminating
// CRLF, leaving the following request bytes in r.
func parseProxyV1(r *bufio.Reader) (net.Addr, bool, error) {
	raw, err := r.ReadSlice('\n') // at most the size of the buffer
	line := string(raw)
	if err != nil {
		return nil, false, errors.New("proxyproto v1: header not terminated: " + err.Error())
	}
	if len(line) > v1MaxLen {
		return nil, false, errors.New("proxyproto v1: header line too long")
	}
	// Must end in CRLF, not a bare LF (strict per spec; a trusted proxy gets it right).
	if len(line) < 2 || line[len(line)-2] != '\r' {
		return nil, false, errors.New("proxyproto v1: header not CRLF-terminated")
	}
	fields := splitFields(line[:len(line)-2]) // drop CRLF, split on single spaces

	// fields[0] == "PROXY" guaranteed by the caller's prefix match.
	if len(fields) < 2 {
		return nil, false, errors.New("proxyproto v1: truncated header")
	}
	switch fields[1] {
	case "UNKNOWN":
		// Source deliberately not conveyed; consume the line, keep the transport peer.
		return nil, true, nil
	case "TCP4", "TCP6":
		if len(fields) != 6 {
			return nil, false, errors.New("proxyproto v1: expected 6 fields for " + fields[1])
		}
		srcIP := net.ParseIP(fields[2])
		if srcIP == nil {
			return nil, false, errors.New("proxyproto v1: bad source IP " + strconv.Quote(fields[2]))
		}
		// Enforce the declared family so a spoofed/garbled line is rejected.
		if fields[1] == "TCP4" && srcIP.To4() == nil {
			return nil, false, errors.New("proxyproto v1: TCP4 with non-IPv4 source")
		}
		port, perr := strconv.Atoi(fields[4])
		if perr != nil || port < 0 || port > 65535 {
			return nil, false, errors.New("proxyproto v1: bad source port " + strconv.Quote(fields[4]))
		}
		return &net.TCPAddr{IP: srcIP, Port: port}, true, nil
	default:
		return nil, false, errors.New("proxyproto v1: unknown protocol " + strconv.Quote(fields[1]))
	}
}

// splitFields splits a v1 header on single ASCII spaces (the spec mandates exactly
// one space between fields; we do not collapse runs, so a doubled space surfaces as
// an empty field and fails validation - a trusted proxy never emits that).
func splitFields(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

// ---- PROXY protocol v2 (binary) ---------------------------------------------
//
// Layout after the 12-byte signature:
//
//	byte 12   : version(hi nibble)=2 | command(lo nibble): 0=LOCAL, 1=PROXY
//	byte 13   : family(hi nibble) | transport(lo nibble)
//	            family:  0=UNSPEC 1=AF_INET 2=AF_INET6 3=AF_UNIX
//	byte 14-15: length of the address block that follows (big-endian uint16)
//	byte 16.. : address block (len bytes)
//	             AF_INET : src[4] dst[4] srcPort[2] dstPort[2]  (12 bytes)
//	             AF_INET6: src[16] dst[16] srcPort[2] dstPort[2] (36 bytes)
const (
	v2HeaderLen  = 16 // signature(12) + verCmd(1) + famProto(1) + len(2)
	v2CmdLocal   = 0x00
	v2CmdProxy   = 0x01
	v2FamInet    = 0x1
	v2FamInet6   = 0x2
	v2AddrLenV4  = 12 // 4 + 4 + 2 + 2
	v2AddrLenV6  = 36 // 16 + 16 + 2 + 2
	v2MaxAddrLen = 1024
)

// parseProxyV2 reads and parses one binary v2 header from r (the 12-byte signature
// is still buffered). It consumes the fixed 16-byte header plus the declared
// address block, leaving the following request bytes in r.
func parseProxyV2(r *bufio.Reader) (net.Addr, bool, error) {
	hdr := make([]byte, v2HeaderLen)
	if _, err := readFull(r, hdr); err != nil {
		return nil, false, errors.New("proxyproto v2: truncated header: " + err.Error())
	}
	// hdr[0:12] is the signature (already matched by the caller). Validate version.
	verCmd := hdr[12]
	if verCmd>>4 != 0x2 {
		return nil, false, errors.New("proxyproto v2: unsupported version")
	}
	cmd := verCmd & 0x0F
	famProto := hdr[13]
	family := famProto >> 4
	addrLen := int(binary.BigEndian.Uint16(hdr[14:16]))
	if addrLen > v2MaxAddrLen {
		return nil, false, errors.New("proxyproto v2: address block too large")
	}

	// Always consume the declared address block, even for LOCAL/UNSPEC, so the byte
	// stream stays framed and the request bytes that follow are read correctly.
	addr := make([]byte, addrLen)
	if _, err := readFull(r, addr); err != nil {
		return nil, false, errors.New("proxyproto v2: truncated address block: " + err.Error())
	}

	// LOCAL (health-check / LB-originated) connections carry no client address; the
	// spec says to use the real transport peer. Consumed, but no override.
	if cmd == v2CmdLocal {
		return nil, true, nil
	}
	if cmd != v2CmdProxy {
		return nil, false, errors.New("proxyproto v2: unknown command " + strconv.Itoa(int(cmd)))
	}

	switch family {
	case v2FamInet:
		if addrLen < v2AddrLenV4 {
			return nil, false, errors.New("proxyproto v2: short IPv4 address block")
		}
		srcIP := net.IP(append([]byte(nil), addr[0:4]...))
		srcPort := int(binary.BigEndian.Uint16(addr[8:10]))
		return &net.TCPAddr{IP: srcIP, Port: srcPort}, true, nil
	case v2FamInet6:
		if addrLen < v2AddrLenV6 {
			return nil, false, errors.New("proxyproto v2: short IPv6 address block")
		}
		srcIP := net.IP(append([]byte(nil), addr[0:16]...))
		srcPort := int(binary.BigEndian.Uint16(addr[32:34]))
		return &net.TCPAddr{IP: srcIP, Port: srcPort}, true, nil
	default:
		// AF_UNIX / AF_UNSPEC: no IP client to attribute; consume and keep the peer.
		return nil, true, nil
	}
}

// readFull fills buf from r or returns an error. bufio.Reader.Read may short-read,
// so loop until buf is full (io.ReadFull would work too, but keeping the read on the
// bufio.Reader ensures the header comes from the SAME buffered stream as later Reads).
func readFull(r *bufio.Reader, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

package main

// The frames of WebSocket connections (RFC 6455, section 5), read from the visitor and
// written to both sides.

import (
	"encoding/binary"
	"math/rand/v2"
)

const (
	frameMore   = 0 // the next piece of a message
	frameText   = 1
	frameBinary = 2
	frameClose  = 8
	framePing   = 9
	framePong   = 10

	longestHead    = 14  // 2 bytes, 8 for the length, 4 for the mask
	longestControl = 125 // content of close, ping and pong
)

// frameHead is what stands in front of the content of a frame.
type frameHead struct {
	last     bool // of the message
	reserved bool // a bit that only an extension may set
	op       byte
	masked   bool
	key      [4]byte
	size     uint64
	padded   bool // the length is written with more bytes than it needs
}

func (h *frameHead) control() bool { return h.op >= frameClose }

// headSize says how long the head is that begins with b. While b is too short to know it,
// the answer is how many bytes are needed at least.
func headSize(b []byte) int {
	if len(b) < 2 {
		return 2
	}
	n := 2
	switch b[1] & 0x7f {
	case 126:
		n += 2
	case 127:
		n += 8
	}
	if b[1]&0x80 != 0 {
		n += 4
	}
	return n
}

// readHead reads a complete head, headSize(b) bytes.
func readHead(b []byte) frameHead {
	h := frameHead{last: b[0]&0x80 != 0, reserved: b[0]&0x70 != 0, op: b[0] & 0x0f, masked: b[1]&0x80 != 0, size: uint64(b[1] & 0x7f)}
	b = b[2:]
	switch h.size {
	case 126:
		h.size = uint64(binary.BigEndian.Uint16(b))
		h.padded = h.size < 126
		b = b[2:]
	case 127:
		h.size = binary.BigEndian.Uint64(b)
		h.padded = h.size < 1<<16
		b = b[8:]
	}
	if h.masked {
		copy(h.key[:], b)
	}
	return h
}

// appendHead writes a head. A key makes it one of a visitor: only those are masked.
func appendHead(b []byte, last bool, op byte, size uint64, key *[4]byte) []byte {
	if last {
		op |= 0x80
	}
	mask := byte(0)
	if key != nil {
		mask = 0x80
	}
	switch {
	case size < 126:
		b = append(b, op, mask|byte(size))
	case size < 1<<16:
		b = binary.BigEndian.AppendUint16(append(b, op, mask|126), uint16(size))
	default:
		b = binary.BigEndian.AppendUint64(append(b, op, mask|127), size)
	}
	if key != nil {
		b = append(b, key[:]...)
	}
	return b
}

// newKey: nobody outside may be able to guess it (RFC 6455, 5.3).
func newKey() (key [4]byte) {
	binary.LittleEndian.PutUint32(key[:], rand.Uint32())
	return key
}

// shifted is the key for what follows after n bytes.
func shifted(key [4]byte, n uint64) (out [4]byte) {
	for i := range out {
		out[i] = key[(n+uint64(i))&3]
	}
	return out
}

// mask puts the mask on b or takes it off. key is the one for the first byte of b.
func mask(b []byte, key [4]byte) {
	wide := uint64(binary.LittleEndian.Uint32(key[:]))
	wide |= wide << 32
	for len(b) >= 8 {
		binary.LittleEndian.PutUint64(b, binary.LittleEndian.Uint64(b)^wide)
		b = b[8:]
	}
	for i := range b {
		b[i] ^= key[i&3]
	}
}

// frameFollower finds the ends of the frames of the application, between which another frame
// may stand. It looks at the lengths and at nothing else.
type frameFollower struct {
	head   [longestHead]byte
	have   int
	left   uint64
	op     byte
	closed bool // the application has said goodbye
}

func (f *frameFollower) between() bool { return f.have == 0 && f.left == 0 }

// next returns how many bytes of p belong to the frame that is running or begins here.
func (f *frameFollower) next(p []byte) int {
	n := 0
	for n < len(p) {
		if f.left == 0 {
			f.head[f.have] = p[n]
			f.have++
			n++
			if f.have < headSize(f.head[:f.have]) {
				continue
			}
			h := readHead(f.head[:f.have])
			f.have, f.left, f.op = 0, h.size, h.op
		}
		k := min(f.left, uint64(len(p)-n))
		f.left -= k
		n += int(k)
		if f.left == 0 && f.have == 0 {
			f.closed = f.closed || f.op == frameClose
			return n
		}
	}
	return n
}

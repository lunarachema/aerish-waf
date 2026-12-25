package main

import (
	"encoding/binary"
	"math/bits"
	"net"
)

// addressNumber is an address as a number: 32 bits for IPv4, 128 for IPv6.
type addressNumber[N any] interface {
	comparable
	less(N) bool
	next() N // only when it is not the last one
	previous() N
	minus(N) N
	last() N
}

type num32 uint32

func (a num32) less(b num32) bool   { return a < b }
func (a num32) next() num32         { return a + 1 }
func (a num32) previous() num32     { return a - 1 }
func (a num32) minus(b num32) num32 { return a - b }
func (a num32) last() num32         { return 1<<32 - 1 }

type num128 struct{ high, low uint64 }

func num128Of(ip net.IP) num128 {
	ip = ip.To16()
	return num128{binary.BigEndian.Uint64(ip[:8]), binary.BigEndian.Uint64(ip[8:])}
}

func (a num128) less(b num128) bool {
	return a.high < b.high || a.high == b.high && a.low < b.low
}
func (a num128) next() num128     { n, _ := a.plus(num128{0, 1}); return n }
func (a num128) previous() num128 { return a.minus(num128{0, 1}) }
func (a num128) minus(b num128) num128 {
	low, borrow := bits.Sub64(a.low, b.low, 0)
	high, _ := bits.Sub64(a.high, b.high, borrow)
	return num128{high, low}
}
func (a num128) last() num128 { return num128{1<<64 - 1, 1<<64 - 1} }

// plus reports false when the sum is more than an address can be.
func (a num128) plus(b num128) (num128, bool) {
	low, carry := bits.Add64(a.low, b.low, 0)
	high, over := bits.Add64(a.high, b.high, carry)
	return num128{high, low}, over == 0
}

// parseNum128 reads a decimal number without a sign.
func parseNum128(text string) (n num128, ok bool) {
	if text == "" || len(text) > 39 {
		return n, false
	}
	for _, c := range []byte(text) {
		if c < '0' || c > '9' {
			return num128{}, false
		}
		carry, low := bits.Mul64(n.low, 10)
		over, high := bits.Mul64(n.high, 10)
		high, more := bits.Add64(high, carry, 0)
		if over != 0 || more != 0 {
			return num128{}, false
		}
		if n, ok = (num128{high, low}).plus(num128{0, uint64(c - '0')}); !ok {
			return num128{}, false
		}
	}
	return n, true
}

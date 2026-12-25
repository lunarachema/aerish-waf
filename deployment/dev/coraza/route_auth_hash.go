package main

// The kinds of password hash that htpasswd files hold: bcrypt, {SHA}, {SSHA}, $1$, $apr1$,
// $5$ and $6$. The last four are the crypt() formats of md5-crypt, Apache and
// https://www.akkadia.org/drepper/SHA-crypt.txt.

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// Whoever writes a hash also chooses how long one check takes. More than this (about a
// second) would let a few visitors keep the engine busy.
const (
	maxBcryptCost  = 14
	maxCryptRounds = 1_000_000
)

type passwordHash struct {
	text   string
	slow   bool // worth a place in the queue and in the memory (route_auth_basic.go)
	verify func(password []byte) bool
}

var (
	bcryptHash = regexp.MustCompile(`^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$`)
	md5Hash    = regexp.MustCompile(`^(\$1\$|\$apr1\$)([^$]{0,8})\$([./A-Za-z0-9]{22})$`)
	shaHash    = regexp.MustCompile(`^\$([56])\$(?:rounds=([0-9]{1,9})\$)?([^$]{0,16})\$([./A-Za-z0-9]+)$`)
)

var errUnknownHash = errors.New("this kind of password hash is not supported; use bcrypt (htpasswd -B)")

func parsePasswordHash(text string) (*passwordHash, error) {
	switch {
	case strings.HasPrefix(text, "$2"):
		return parseBcrypt(text)
	case strings.HasPrefix(text, "{SHA}"), strings.HasPrefix(text, "{SSHA}"):
		return parseSHA1(text)
	}
	if m := md5Hash.FindStringSubmatch(text); m != nil {
		magic, salt := m[1], []byte(m[2])
		return cryptHash(text, m[3], func(p []byte) string { return md5Crypt(p, magic, salt) }), nil
	}
	if m := shaHash.FindStringSubmatch(text); m != nil {
		return parseSHACrypt(text, m[1], m[2], m[3], m[4])
	}
	return nil, errUnknownHash
}

func parseBcrypt(text string) (*passwordHash, error) {
	if !bcryptHash.MatchString(text) {
		return nil, errors.New("the bcrypt hash is damaged")
	}
	cost, err := bcrypt.Cost([]byte(text))
	if err != nil {
		return nil, errors.New("the bcrypt hash is damaged")
	}
	if cost > maxBcryptCost {
		return nil, fmt.Errorf("the bcrypt cost %d is too high, at most %d", cost, maxBcryptCost)
	}
	return &passwordHash{text: text, slow: true, verify: func(p []byte) bool {
		return bcrypt.CompareHashAndPassword([]byte(text), p) == nil
	}}, nil
}

// parseSHA1 reads {SHA}base64(sha1(password)) and {SSHA}base64(sha1(password+salt)+salt).
func parseSHA1(text string) (*passwordHash, error) {
	kind, encoded, _ := strings.Cut(text, "}")
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) < sha1.Size || (kind == "{SHA") != (len(raw) == sha1.Size) {
		return nil, fmt.Errorf("the %s} hash is damaged", kind)
	}
	want, salt := raw[:sha1.Size], raw[sha1.Size:]
	return &passwordHash{text: text, verify: func(p []byte) bool {
		h := sha1.New()
		h.Write(p)
		h.Write(salt)
		return subtle.ConstantTimeCompare(h.Sum(nil), want) == 1
	}}, nil
}

func parseSHACrypt(text, kind, roundsText, salt, want string) (*passwordHash, error) {
	rounds := 5000
	if roundsText != "" {
		rounds, _ = strconv.Atoi(roundsText)
		if rounds > maxCryptRounds {
			return nil, fmt.Errorf("the hash has %d rounds, at most %d", rounds, maxCryptRounds)
		}
	}
	newHash, order := sha256.New, sha256Order
	if kind == "6" {
		newHash, order = sha512.New, sha512Order
	}
	if len(want) != (newHash().Size()*8+5)/6 {
		return nil, errors.New("the password hash is damaged")
	}
	return cryptHash(text, want, func(p []byte) string { return shaCrypt(newHash, order, p, []byte(salt), rounds) }), nil
}

func cryptHash(text, want string, compute func([]byte) string) *passwordHash {
	return &passwordHash{text: text, slow: true, verify: func(p []byte) bool {
		return subtle.ConstantTimeCompare([]byte(compute(p)), []byte(want)) == 1
	}}
}

// ---- crypt() ---------------------------------------------------------------------------

// The order in which crypt() writes the bytes of a digest, in groups of three.
var (
	md5Order    = []int{0, 6, 12, 1, 7, 13, 2, 8, 14, 3, 9, 15, 4, 10, 5, 11}
	sha256Order = []int{0, 10, 20, 21, 1, 11, 12, 22, 2, 3, 13, 23, 24, 4, 14, 15, 25, 5, 6, 16, 26, 27, 7, 17, 18, 28, 8, 9, 19, 29, 31, 30}
	sha512Order = []int{0, 21, 42, 22, 43, 1, 44, 2, 23, 3, 24, 45, 25, 46, 4, 47, 5, 26, 6, 27, 48, 28, 49, 7, 50, 8, 29, 9, 30, 51, 31, 52, 10, 53, 11, 32, 12, 33, 54, 34, 55, 13, 56, 14, 35, 15, 36, 57, 37, 58, 16, 59, 17, 38, 18, 39, 60, 40, 61, 19, 62, 20, 41, 63}
)

const cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// cryptEncode is the base64 of crypt(): another alphabet, and the low bits come first.
func cryptEncode(digest []byte, order []int) string {
	out := make([]byte, 0, len(digest)*4/3+1)
	for len(order) > 0 {
		group := order[:min(3, len(order))]
		order = order[len(group):]
		bits := 0
		for _, i := range group {
			bits = bits<<8 | int(digest[i])
		}
		for range len(group) + 1 {
			out = append(out, cryptAlphabet[bits&63])
			bits >>= 6
		}
	}
	return string(out)
}

// repeatTo returns the first n bytes of b, b, b ...
func repeatTo(b []byte, n int) []byte {
	if n == 0 {
		return nil
	}
	return bytes.Repeat(b, n/len(b)+1)[:n]
}

func md5Crypt(password []byte, magic string, salt []byte) string {
	h := md5.New()
	h.Write(password)
	h.Write(salt)
	h.Write(password)
	mixed := h.Sum(nil)

	h.Reset()
	h.Write(password)
	h.Write([]byte(magic))
	h.Write(salt)
	h.Write(repeatTo(mixed, len(password)))
	for i := len(password); i > 0; i >>= 1 {
		if i&1 == 1 {
			h.Write([]byte{0})
		} else {
			h.Write(password[:1])
		}
	}
	return cryptEncode(cryptRounds(h, h.Sum(nil), password, salt, 1000), md5Order)
}

func shaCrypt(newHash func() hash.Hash, order []int, password, salt []byte, rounds int) string {
	salt = salt[:min(16, len(salt))]
	h := newHash()
	h.Write(password)
	h.Write(salt)
	h.Write(password)
	mixed := h.Sum(nil)

	h.Reset()
	h.Write(password)
	h.Write(salt)
	h.Write(repeatTo(mixed, len(password)))
	for i := len(password); i > 0; i >>= 1 {
		if i&1 == 1 {
			h.Write(mixed)
		} else {
			h.Write(password)
		}
	}
	digest := h.Sum(nil)

	h.Reset()
	for range len(password) {
		h.Write(password)
	}
	p := repeatTo(h.Sum(nil), len(password))
	h.Reset()
	for range 16 + int(digest[0]) {
		h.Write(salt)
	}
	s := repeatTo(h.Sum(nil), len(salt))
	return cryptEncode(cryptRounds(h, digest, p, s, max(1000, rounds)), order)
}

// cryptRounds is the slow part, the same in all these formats.
func cryptRounds(h hash.Hash, digest, password, salt []byte, rounds int) []byte {
	for i := range rounds {
		h.Reset()
		if i&1 == 1 {
			h.Write(password)
		} else {
			h.Write(digest)
		}
		if i%3 != 0 {
			h.Write(salt)
		}
		if i%7 != 0 {
			h.Write(password)
		}
		if i&1 == 1 {
			h.Write(digest)
		} else {
			h.Write(password)
		}
		digest = h.Sum(digest[:0])
	}
	return digest
}

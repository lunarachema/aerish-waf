package main

// t:base64DecodeText is t:base64Decode of Coraza without the noise.
//
// Rules 10134 and 10135 look for injections inside base64. Up to 3.8.1 Coraza stopped
// decoding at the first character that is no base64. Since 3.9.0 it skips such characters,
// like the decoders of most languages, so that a stray one cannot hide an attack. But then
// everything is decoded to its end that is no base64 at all or only partly: sentences, and
// photos from forms that do not escape the "+", which arrives as a blank. The result is
// noise, and in noise libinjection finds a comment or a tag sooner or later: in most photos
// of 50 KB, and in one of a few hundred sentences.
//
// An injection is text. So where noise is to be expected only the parts with text are kept.
// Short values that are base64 from end to end are kept as they are.

import (
	"strings"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
)

const (
	textIsLong    = 384 // bytes; base64 that decodes to less is kept as it is
	textHead      = 8   // characters at the beginning, where SQL has to start, that make it a text
	textInARow    = 14  // ASCII characters in a row make a text
	textStray     = 3   // so many of them are needed to make up for one byte that is no text
	textAroundRow = 12  // bytes kept on both sides of a text

	// textGap stands where something was left out in front of a text. libinjection judges SQL
	// by its first five words, so that texts from different places do not make one statement,
	// and a text from the middle is not taken for the beginning. SQL from the middle is only
	// found if it has a quote: libinjection also reads a value as if it began inside one.
	textGap = " \x80 \x80 \x80 \x80 \x80 "
)

func init() {
	plugins.RegisterTransformation("base64DecodeText", func(value string) (string, bool, error) {
		return base64Text(value), true, nil
	})
}

func base64Text(value string) string {
	kind, data, found := strings.Cut(value, ";base64,")
	if !found || len(kind) < 5 || !strings.EqualFold(kind[:5], "data:") {
		return decodedText(value)
	}
	// The letters of "data:image/png" would shift what follows. What they hold themselves is
	// put behind it, and nothing if that is no text: "admin'--" is only found at the very end.
	// SQL among them is therefore only seen if the data is no text.
	text := decodedText(data)
	if hidden := decodedText(kind); hidden != "" {
		text += " " + hidden
	}
	return text
}

func decodedText(value string) string {
	text := looseBase64(value)
	if len(text) < textIsLong && isBase64(value) {
		return text
	}
	return textParts(text)
}

var base64Digits = func() (t [256]byte) {
	for i := range t {
		t[i] = 0xff
	}
	for i, c := range []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") {
		t[c] = byte(i)
	}
	return t
}()

// isBase64 allows line breaks, and "=" at the end.
func isBase64(s string) bool {
	s = strings.TrimRight(s, "=\r\n")
	for i := range len(s) {
		if base64Digits[s[i]] == 0xff && s[i] != '\r' && s[i] != '\n' {
			return false
		}
	}
	return true
}

// looseBase64 skips every byte outside the alphabet and "=", as t:base64Decode does.
func looseBase64(s string) string {
	out := make([]byte, 0, len(s)/4*3+2)
	bits, digits := uint32(0), 0
	for i := range len(s) {
		d := base64Digits[s[i]]
		if d == 0xff {
			continue
		}
		bits = bits<<6 | uint32(d)
		if digits++; digits == 4 {
			out = append(out, byte(bits>>16), byte(bits>>8), byte(bits))
			bits, digits = 0, 0
		}
	}
	switch digits {
	case 2:
		out = append(out, byte(bits>>4))
	case 3:
		out = append(out, byte(bits>>10), byte(bits>>2))
	}
	return string(out)
}

// textParts returns the beginning of s, if it is text, and what is around each text in s,
// with textGap for what is left out in front of it. What is text from end to end is returned
// as it is.
func textParts(s string) string {
	if isAllText(s) {
		return s
	}
	isText := beginsAsText(s)
	// The tables of a JPEG are text for some qualities and may follow right after its first bytes.
	isJPEG := !isText && strings.Contains(s[:min(len(s), 2*textAroundRow)], "\xff\xd8\xff")
	var out strings.Builder
	from, to := 0, 0 // the part that is kept next
	keep := func(start, end int) {
		start = max(0, start-textAroundRow)
		if start > to+len(textGap) || to == 0 && isJPEG {
			out.WriteString(s[from:to])
			out.WriteString(textGap)
			from = start
		}
		to = min(len(s), end+textAroundRow)
	}
	if isText {
		keep(0, 2*textHead)
	}
	row, start := 0, 0
	isText = false
	for i := 0; i < len(s); {
		weight, size := textWeight(s[i:])
		if row == 0 {
			start = i
		}
		if row = min(row+weight, textInARow); row == textInARow {
			isText = true
		}
		if i += size; row <= 0 {
			if isText {
				keep(start, i)
			}
			row, isText = 0, false
		}
	}
	if isText {
		keep(start, len(s))
	}
	out.WriteString(s[from:to])
	return out.String()
}

func isAllText(s string) bool {
	for i := 0; i < len(s); {
		weight, size := textWeight(s[i:])
		if weight < 0 {
			return false
		}
		i += size
	}
	return true
}

// beginsAsText wants textHead ASCII characters, or among the first 2*textHead bytes three of
// them for each byte that is no text. What counts neither way is left out.
func beginsAsText(s string) bool {
	text, stray := 0, 0
	for i := 0; i < min(len(s), 2*textHead) && (text < textHead || stray > 0); {
		weight, size := textWeight(s[i:])
		if i += size; weight > 0 {
			text++
		} else if weight < 0 {
			stray++
		}
	}
	return text > 0 && text >= 3*stray
}

// textWeight judges the first character of s. Letters of other languages count neither for
// nor against a text, and neither do NUL, which is in every second place of UTF-16, and
// 0xa0, which is a blank for some databases.
func textWeight(s string) (weight, size int) {
	switch c := s[0]; {
	case c >= ' ' && c < 0x7f || c >= '\t' && c <= '\r':
		return 1, 1
	case c == 0, c == 0xa0:
		return 0, 1
	case c >= 0xc2: // may begin a letter
		if r, size := utf8.DecodeRuneInString(s); r != utf8.RuneError || size > 1 {
			return 0, size
		}
	}
	return -textStray, 1
}

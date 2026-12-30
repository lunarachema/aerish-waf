package main

// The names and values found in a request body, prepared for the rules.

import (
	"bytes"
	"encoding/base64"
	"hash/maphash"
	"net/url"
	"strconv"
	"strings"

	"github.com/corazawaf/libinjection-go"
)

type field struct{ name, value string }

// fieldBatch is what the rules look at in one go.
type fieldBatch struct {
	args     []field
	headers  []field // of the parts of a multipart body
	files    []field // name = form field, value = file name
	form     []byte  // a whole form or XML document that Coraza reads itself
	xml      bool
	problems []string // see bodyProblems
	size     int
	upload   *uploadProblem // the first file that is not what it says
	notes    *fileNotes     // what the body says about files, see uploadbeside.go; nil = not checked

	known  *knownFields
	plain  []int // of args: these may be joined when no rule cares, see joinSilent
	asked  patchCount
	joined strings.Builder
}

// knownFields is remembered over all batches of one request.
type knownFields struct {
	seed       maphash.Seed
	seen       map[uint64]bool
	alone      int
	suspicious int
	patches    *patchFields    // what the virtual patches have to see alone; nil = nothing
	chosen     map[string]bool // names a patch asks for, see wantedByPatch
}

const mostRemembered = 50000

// jsonPrefix is in front of every name in JSON.
const jsonPrefix = "json."

// joinedName is the name of the variable with values that are checked together.
const joinedName = "aerish.joined"

func newFieldBatch() *fieldBatch {
	return &fieldBatch{known: &knownFields{seed: maphash.MakeSeed(), seen: map[uint64]bool{}}}
}

func (b *fieldBatch) follow() *fieldBatch { return &fieldBatch{known: b.known, notes: b.notes} }

func (b *fieldBatch) empty() bool {
	return len(b.args) == 0 && len(b.headers) == 0 && len(b.files) == 0 && len(b.form) == 0 && len(b.problems) == 0 && b.joined.Len() == 0 && b.upload == nil
}

func (b *fieldBatch) problem(name string) {
	for _, have := range b.problems {
		if have == name {
			return
		}
	}
	b.problems = append(b.problems, name)
}

// isNew reports whether something was not seen yet in this request.
func (k *knownFields) isNew(kind byte, a, c string) bool {
	var h maphash.Hash
	h.SetSeed(k.seed)
	_ = h.WriteByte(kind)
	_, _ = h.WriteString(a)
	_ = h.WriteByte(0)
	_, _ = h.WriteString(c)
	sum := h.Sum64()
	if k.seen[sum] {
		return false
	}
	if len(k.seen) < mostRemembered {
		k.seen[sum] = true
	}
	return true
}

// add takes one value. kind is the name without array numbers: the rows of a list have
// the same names, and those are checked once.
func (b *fieldBatch) add(name, kind, value string) {
	if b.known == nil {
		return // only the files are looked at, see jsonScanner.takeText
	}
	newName := b.known.isNew('n', kind, "")
	value = shortenBase64(value)
	if b.wantedByPatch(name, kind, value, newName) {
		if b.known.isNew('v', kind, value) || newName {
			b.size += len(name) + len(value)
			b.known.alone++
			b.args = append(b.args, field{name, value})
		}
		return
	}
	if harmlessValue(value) {
		if newName {
			b.place(name, value)
		}
		return
	}
	if b.known.isNew('v', kind, value) || newName {
		b.place(name, value)
	}
}

func (b *fieldBatch) place(name, value string) {
	k := b.known
	b.size += len(name) + len(value)
	if k.alone < fieldsAlone {
		if k.alone++; k.alone > plainAlone && strings.HasPrefix(name, jsonPrefix) {
			b.plain = append(b.plain, len(b.args))
		}
		b.args = append(b.args, field{name, value})
		return
	}
	if k.suspicious < mostSuspicious && (looksLikeInjection(name) || looksLikeInjection(value) || strings.Contains(name, "$")) {
		k.suspicious++
		b.args = append(b.args, field{name, value})
		return
	}
	b.joined.WriteString(name)
	b.joined.WriteByte('\n')
	b.joined.WriteString(value)
	b.joined.WriteByte('\n')
	if b.joined.Len() >= joinedSize {
		b.flush()
	}
}

func (b *fieldBatch) flush() {
	if b.joined.Len() > 0 {
		b.args = append(b.args, field{joinedName, b.joined.String()})
		b.joined.Reset()
	}
}

func (b *fieldBatch) header(part, line string) {
	if b.known.isNew('h', "", line) {
		b.size += len(line)
		b.headers = append(b.headers, field{part, line})
	}
}

func (b *fieldBatch) file(form, name string) {
	b.size += len(name)
	b.files = append(b.files, field{form, name})
}

// looksLikeInjection is the part of the rules that needs a value on its own: libinjection
// judges a text from its beginning.
func looksLikeInjection(s string) bool {
	if len(s) < 3 || !strings.ContainsAny(s, "'\"`<>()=;%&#-/*|") {
		return false
	}
	if sqli, _ := libinjection.IsSQLi(s); sqli || libinjection.IsXSS(s) || certainSQL.matches(s) || mongoScript(s) {
		return true
	}
	if !strings.Contains(s, "%") {
		return false
	}
	decoded, err := url.QueryUnescape(s)
	if err != nil || decoded == s {
		return false
	}
	sqli, _ := libinjection.IsSQLi(decoded)
	return sqli || libinjection.IsXSS(decoded) || certainSQL.matches(decoded)
}

// harmlessValue: numbers, true, false and null.
func harmlessValue(s string) bool {
	switch s {
	case "", "true", "false", "null":
		return true
	}
	if len(s) > 24 || s[0] != '-' && (s[0] < '0' || s[0] > '9') {
		return false
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil && !strings.ContainsAny(s, "xX_")
}

// ---- Encoded files inside a value --------------------------------------------------------

const longBase64 = 512

// shortenBase64 replaces long base64 blocks (photos, signatures, fonts) by their
// beginning. Hundreds of kilobytes of random letters contain every short command name and
// many "words" of the rules, but cannot be code by themselves. A block that decodes to
// text stays, because an application may decode it.
func shortenBase64(s string) string {
	if len(s) < 64 {
		return s
	}
	var out strings.Builder
	from := 0
	for i := 0; i < len(s); {
		if !base64Byte[s[i]] {
			i++
			continue
		}
		end := i
		for end < len(s) && base64Byte[s[end]] {
			end++
		}
		if start, isMedia := dataURIStart(s[:i]); isMedia && end-i >= 32 && start >= from || end-i >= longBase64 {
			if !isMedia || start < from {
				start = i
			}
			if !decodesToText(s[i:end]) && !namesSystemPath(s[i:end]) {
				out.WriteString(s[from:start])
				out.WriteString("[data]")
				from = end
			}
		}
		i = end
	}
	if from == 0 {
		return s
	}
	out.WriteString(s[from:])
	return out.String()
}

var base64Byte = func() (t [256]bool) {
	for _, c := range []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-") {
		t[c] = true
	}
	return t
}()

// dataURIStart finds "data:image/png;base64," at the end of s and returns where it starts.
func dataURIStart(s string) (int, bool) {
	const longest = 100
	if !strings.HasSuffix(s, ";base64,") {
		return 0, false
	}
	at := strings.LastIndex(s[max(0, len(s)-longest):], "data:")
	if at < 0 {
		return 0, false
	}
	at += max(0, len(s)-longest)
	media := s[at+len("data:") : len(s)-len(";base64,")]
	for i := 0; i < len(media); i++ {
		if c := media[i]; !base64Byte[c] && !strings.ContainsRune(".;", rune(c)) {
			return 0, false
		}
	}
	return at, true
}

// decodesToText looks at the first and at the last kilobyte of a base64 block.
func decodesToText(s string) bool {
	return textSample(s[:min(len(s), 1024)/4*4]) || len(s) > 1024 && textSample(s[(len(s)-1024)/4*4:])
}

func textSample(s string) bool {
	s = strings.TrimRight(strings.NewReplacer("-", "+", "_", "/").Replace(s), "=")
	raw, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil || len(raw) == 0 {
		return false
	}
	text := 0
	for _, c := range raw {
		if c >= 0x20 && c < 0x7f || c == '\n' || c == '\r' || c == '\t' {
			text++
		}
	}
	return text*10 >= len(raw)*8
}

func namesSystemPath(s string) bool {
	for _, dir := range []string{"/etc/", "/proc/", "/var/", "/usr/", "/bin/", "/home/", "/root/"} {
		if strings.Contains(s, dir) {
			return true
		}
	}
	return false
}

// ---- Long values -------------------------------------------------------------------------

// longValue collects a value that arrives in pieces and hands it to a batch, in
// overlapping windows when it is long.
type longValue struct {
	name, kind string
	text       []byte
	cut        bool // an earlier window was handed over
	seen       int  // so much of text was already in that window
	file       *fileValue
	noFiles    bool // files in it are not looked for
}

func (v *longValue) start(name, kind string) {
	v.name, v.kind, v.text, v.cut, v.seen, v.file = name, kind, v.text[:0], false, 0, nil
}

func (v *longValue) hand(b *fieldBatch, decode func([]byte) string) {
	if len(v.text) >= valueWindow+valueOverlap {
		next := len(v.text) - valueOverlap
		if i := bytes.IndexByte(v.text[next-2:next], '%'); i >= 0 {
			next += i - 2 // %2B stays together
		}
		v.look(b, v.text[:next], decode, false)
		b.add(v.name, v.kind, decode(v.text))
		v.text = append(v.text[:0], v.text[next:]...)
		v.seen = len(v.text)
		v.cut = true
	}
}

func (v *longValue) finish(b *fieldBatch, decode func([]byte) string) {
	v.look(b, v.text, decode, true)
	if !v.cut || len(v.text) > v.seen {
		b.add(v.name, v.kind, decode(v.text))
	}
	v.text = v.text[:0]
}

// look searches the value for files, every byte of it once.
func (v *longValue) look(b *fieldBatch, part []byte, decode func([]byte) string, last bool) {
	if b.notes == nil || v.noFiles {
		return
	}
	if v.file == nil {
		v.file = b.notes.value(v.kind)
	}
	if v.file.take(b, decode(part), last); last {
		v.file = nil
	}
}

func plainText(b []byte) string { return string(b) }

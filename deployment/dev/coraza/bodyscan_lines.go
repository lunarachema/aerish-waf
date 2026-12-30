package main

// The reader for calendars (text/calendar) and address books (text/vcard).
//
// Both are made of lines like DTSTART;TZID=Asia/Jakarta:20270104T080000, and a line goes on
// behind a line break with a blank. Read as one text, their semicolons and line breaks look
// like commands in a row, and every calendar would be refused. So each value and parameter is
// checked on its own, like the fields of a form.

import (
	"bufio"
	"bytes"
	"strconv"
	"strings"
)

// isLines: a body that only claims to be a calendar is read as text.
func isLines(media string, start []byte) bool {
	switch media {
	case "text/calendar":
		return hasPrefixFold(string(start), "BEGIN:VCALENDAR")
	case "text/vcard":
		return hasPrefixFold(string(start), "BEGIN:VCARD")
	}
	return false
}

// mostLineNames is how many different names of lines are counted.
const mostLineNames = 1000

type lineScanner struct {
	in      *bufio.Reader
	head    []byte // name and parameters
	quoted  bool   // in a parameter in quotes, which may contain a colon
	inValue bool
	value   longValue
	times   map[string]int // how often a name occurred
}

func (s *lineScanner) next(b *fieldBatch) (int, error) {
	for range valueWindow {
		c, err := s.in.ReadByte()
		if err != nil {
			s.finish(b)
			return 0, err
		}
		if c == '\r' {
			if after, _ := s.in.Peek(1); len(after) == 1 && after[0] == '\n' {
				continue
			}
		}
		if c == '\n' {
			if after, _ := s.in.Peek(1); len(after) == 1 && (after[0] == ' ' || after[0] == '\t') {
				_, _ = s.in.Discard(1)
				continue
			}
			s.finish(b)
			continue
		}
		s.take(b, c)
	}
	return s.in.Buffered(), nil
}

func (s *lineScanner) take(b *fieldBatch, c byte) {
	switch {
	case s.inValue:
		s.value.text = append(s.value.text, c)
		s.value.hand(b, plainText)
	case c == ':' && !s.quoted:
		s.begin(b)
	default:
		if c == '"' {
			s.quoted = !s.quoted
		}
		if s.head = append(s.head, c); len(s.head) == valueWindow {
			s.beginText() // no line has such a long name
		}
	}
}

// begin hands over the parameters and starts the value.
func (s *lineScanner) begin(b *fieldBatch) {
	name, parameters, _ := bytes.Cut(s.head, []byte(";"))
	if len(name) > longestName {
		b.add("name", "name", string(name))
		name = name[:longestName]
	}
	field := "body." + string(name)
	kind := field
	// A calendar has many lines BEGIN and ATTENDEE. Fields with the same name look like an
	// attempt to confuse the application (CRS 921180), so they are numbered.
	if s.times == nil {
		s.times = map[string]int{}
	}
	if len(s.times) < mostLineNames || s.times[kind] > 0 {
		s.times[kind]++
	}
	if n := s.times[kind]; n != 1 {
		field += "." + strconv.Itoa(n)
	}
	for _, p := range splitOutsideQuotes(parameters) {
		of, value, found := strings.Cut(p, "=")
		if !found || len(of) > longestName {
			of, value = "", p
		}
		b.add(field+"."+of, kind+"."+of, strings.Trim(value, `"`))
	}
	s.value.start(field, kind)
	s.head, s.inValue = s.head[:0], true
}

// beginText: a line without a colon has no name, all of it is a value.
func (s *lineScanner) beginText() {
	s.value.start("body", "body")
	s.value.text = append(s.value.text, s.head...)
	s.head, s.inValue = s.head[:0], true
}

func (s *lineScanner) finish(b *fieldBatch) {
	if !s.inValue && len(s.head) > 0 {
		s.beginText()
	}
	if s.inValue {
		s.value.finish(b, plainText)
	}
	s.head, s.quoted, s.inValue = s.head[:0], false, false
}

func splitOutsideQuotes(b []byte) []string {
	var out []string
	from, quoted := 0, false
	for i, c := range b {
		switch {
		case c == '"':
			quoted = !quoted
		case c == ';' && !quoted:
			out = append(out, string(b[from:i]))
			from = i + 1
		}
	}
	if from < len(b) {
		out = append(out, string(b[from:]))
	}
	return out
}

package main

// sticky: a visitor stays with the origin server that answered him first. Applications that
// keep sessions in memory need that as soon as there are two servers.
//
// The cookie holds a mark for each group of servers the visitor has met (a site can have
// one group per route). A mark is an HMAC of the server's address with the control key, so
// it names no server, every engine with the same settings understands it, and nothing is
// stored. The cookie is taken out of the request before anybody else looks at it.
//
// It is a wish of the visitor, never more: a server that is down gets nobody because of a
// cookie, the visitor moves on and gets a new mark.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"slices"
	"strings"
	"sync"
)

const (
	stickyCookie = "__aerish_srv"
	markLength   = 16
	maxMarks     = 8 // groups of servers; the oldest mark goes first
)

const markLetters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

type stickyCfg struct {
	Mode string `json:"mode"` // off | cookie; missing = off
}

func (c stickyCfg) on() bool { return strings.EqualFold(strings.TrimSpace(c.Mode), "cookie") }

func (c stickyCfg) check(report func(message string)) {
	if mode := strings.ToLower(strings.TrimSpace(c.Mode)); mode != "" && mode != "off" && !c.on() {
		report("Unknown mode: " + c.Mode + ". Visitors do not stay with one server.")
	}
}

// stickyMarks is what the cookie of one request says.
type stickyMarks struct {
	came []string // as the visitor sent them
	now  []string // as they should be
}

// takeStickyCookie removes the cookie from h and returns its marks.
func takeStickyCookie(h http.Header) (marks stickyMarks) {
	lines := h["Cookie"]
	for i, line := range lines {
		if !strings.Contains(line, stickyCookie) {
			continue
		}
		var others []string
		for _, pair := range strings.Split(line, ";") {
			name, value, _ := strings.Cut(pair, "=")
			if strings.TrimSpace(name) != stickyCookie {
				others = append(others, pair)
				continue
			}
			for _, mark := range strings.Split(strings.TrimSpace(value), ".") {
				if len(mark) == markLength && len(marks.came) < maxMarks && strings.Trim(mark, markLetters) == "" {
					marks.came = append(marks.came, mark)
				}
			}
		}
		lines[i] = strings.TrimSpace(strings.Join(others, ";"))
	}
	if marks.came != nil || slices.Contains(lines, "") {
		if lines = slices.DeleteFunc(lines, func(line string) bool { return line == "" }); len(lines) == 0 {
			delete(h, "Cookie")
		} else {
			h["Cookie"] = lines
		}
	}
	marks.now = marks.came
	return marks
}

// processSecret signs while there is no control key. After a restart visitors choose anew.
var processSecret = sync.OnceValue(func() string {
	var b [32]byte
	_, _ = rand.Read(b[:]) // never fails
	return string(b[:])
})

func (q *reqInfo) markSecret() string {
	if q.page == nil || q.page.ControlKey == "" {
		return processSecret()
	}
	return q.page.ControlKey
}

// mark makes sure that the origins have their marks. Needs mu.
func (p *originPool) mark(secret string) {
	if p.markedWith == secret {
		return
	}
	p.markedWith = secret
	for _, o := range p.origins {
		m := hmac.New(sha256.New, []byte(secret))
		m.Write([]byte("aerish sticky\n" + p.domain + "\n" + o.scheme + "://" + o.addr))
		o.mark = base64.RawURLEncoding.EncodeToString(m.Sum(nil))[:markLength]
	}
}

// boundTo returns the origin the visitor has a mark of, when it is up. A backup is only
// for the time without the others, also for whoever met it then. Needs mu.
func (p *originPool) boundTo(v *visit) *originServer {
	if len(v.marks) == 0 {
		return nil
	}
	var found *originServer
	primary := false
	for _, o := range p.origins {
		primary = primary || !o.backup && !o.down
		if !o.down && slices.Contains(v.marks, o.mark) && !originListed(v.tried, o) {
			found = o
		}
	}
	if found != nil && found.backup && primary {
		return nil
	}
	return found
}

// met returns the place of the latest mark the visitor has of this pool, or -1. It keeps him
// on one side of a split between several backends, even when his server is gone.
func (p *originPool) met(q *reqInfo) int {
	latest := -1
	if !p.sticky || len(q.sticky.now) == 0 {
		return latest
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mark(q.markSecret())
	for _, o := range p.origins {
		latest = max(latest, slices.Index(q.sticky.now, o.mark))
	}
	return latest
}

// boundName names the origin the visitor stays with; empty = any will do.
func (p *originPool) boundName(q *reqInfo) string {
	if !p.sticky || len(q.sticky.now) == 0 {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.mark(q.markSecret())
	if o := p.boundTo(&visit{marks: q.sticky.now}); o != nil {
		return o.scheme + "://" + o.addr
	}
	return ""
}

// bind notes that o answered the visitor.
func (p *originPool) bind(q *reqInfo, o *originServer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if slices.Contains(q.sticky.now, o.mark) {
		return
	}
	marks := slices.DeleteFunc(slices.Clone(q.sticky.now), func(mark string) bool {
		return slices.ContainsFunc(p.origins, func(x *originServer) bool { return x.mark == mark })
	})
	marks = append(marks, o.mark)
	q.sticky.now = marks[max(0, len(marks)-maxMarks):]
}

// setStickyCookie adds the cookie to an answer of an origin, only when it says something
// new. Not to an answer that a shared cache may keep, because everybody would get this
// cookie with it, and not to an error: the next server may do better.
func setStickyCookie(res *http.Response, q *reqInfo) {
	if slices.Equal(q.sticky.came, q.sticky.now) || brokenStatus(res.StatusCode) || forEverybody(res.Header) {
		return
	}
	res.Header.Add("Set-Cookie", (&http.Cookie{
		Name: stickyCookie, Value: strings.Join(q.sticky.now, "."), Path: "/",
		HttpOnly: true, Secure: q.secure, SameSite: http.SameSiteLaxMode,
	}).String())
}

// forEverybody reports whether a shared cache may keep an answer with these headers.
func forEverybody(h http.Header) bool {
	if len(h["Set-Cookie"]) > 0 {
		return false // meant for one visitor
	}
	shared := h.Get("Expires") != "" && h.Get("Cache-Control") == ""
	for _, item := range strings.Split(strings.ToLower(strings.Join(h["Cache-Control"], ",")), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(item), "=")
		switch name {
		case "private", "no-store", "no-cache":
			return false
		case "public", "s-maxage", "immutable":
			shared = true
		case "max-age":
			shared = shared || strings.Trim(value, `"0 `) != ""
		}
	}
	return shared
}

package main

// Which page does a request really ask for? Origins decode, merge and resolve paths in
// different ways: Tomcat drops ";x", IIS ignores case and reads "\" as "/", many
// frameworks decode twice. A rule that restricts a page has to hold for every reading;
// a rule that opens something up may use only a path that has exactly one reading.

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// rewriteHeaders replace the request path in IIS URL Rewrite, Symfony and Zend.
var rewriteHeaders = []string{"X-Original-Url", "X-Rewrite-Url"}

// overrideHeaders replace the method of a POST in Laravel, Rails, Spring and others, and that of
// every request in WordPress. PHP reads X_HTTP_Method_Override as the same header.
var overrideHeaders = []string{"X-Http-Method-Override", "X-Http-Method", "X-Method-Override"}

// maxPathDecodes bounds the work for "%2525...". No known origin decodes more often.
const maxPathDecodes = 4

// pathReadings lists the paths an origin may understand, the plain one first.
func pathReadings(r *http.Request) []string {
	plain := r.URL.Path
	if plain == "" {
		plain = "/"
	}
	out := []string{plain}
	add := func(p string) {
		for _, have := range out {
			if have == p {
				return
			}
		}
		out = append(out, p)
	}
	add(resolvePath(plain))
	for _, h := range rewriteHeaders {
		values := r.Header[h]
		if len(values) > 8 { // an origin takes the first or the last one
			values = append(append([]string{}, values[:4]...), values[len(values)-4:]...)
		}
		for _, v := range values {
			p, _, _ := strings.Cut(v, "?")
			if u, err := url.Parse(v); err == nil && u.Path != "" {
				p = u.Path
			}
			add(resolvePath(p))
		}
	}
	return out
}

// resolvePath applies everything any known origin does to a path.
func resolvePath(p string) string {
	for i := 0; i < maxPathDecodes && strings.IndexByte(p, '%') >= 0; i++ {
		next := decodePercent(p, false)
		if next == p {
			break
		}
		p = next
	}
	p = strings.ReplaceAll(p, `\`, "/")
	var out []string
	folder := false // the path ends in "/", "/." or "/.."
	for _, seg := range strings.Split(p, "/") {
		seg, _, _ = strings.Cut(seg, ";")
		seg, _, _ = strings.Cut(seg, "\x00")
		seg = strings.TrimRight(seg, " \t\r\n")
		folder = true
		switch seg {
		case "", ".":
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		default:
			folder = false
			if short := strings.TrimRight(seg, ". "); short != "" {
				seg = short // Windows ignores dots and spaces at the end of a name
			}
			out = append(out, seg)
		}
	}
	p = "/" + strings.Join(out, "/")
	if folder && len(out) > 0 {
		p += "/"
	}
	return p
}

// withoutScript adds what a PHP application makes of a path that names its start file:
// "/index.php/admin" is "/admin", and "/admin/index.php" is "/admin/". Only for rules that
// close something, because other rules may name the file on purpose.
func withoutScript(paths []string) []string {
	const script = "/index.php"
	for _, p := range paths {
		at := strings.Index(strings.ToLower(p), script)
		if at < 0 || len(strings.ToLower(p)) != len(p) { // the second: letters of another length
			continue
		}
		rest := p[at+len(script):]
		if rest == "" {
			rest = "/"
		}
		if p = resolvePath(p[:at] + rest); rest[0] == '/' && !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	return paths
}

// unambiguousPath returns the decoded path when no known origin can read it as another
// page. Doubled slashes are allowed: merging them does not leave the folder.
func unambiguousPath(r *http.Request) (string, bool) {
	for _, h := range rewriteHeaders {
		if len(r.Header[h]) > 0 {
			return "", false
		}
	}
	p := r.URL.Path
	if strings.ContainsAny(p, "\\;\x00") || decodePercent(p, false) != p {
		return "", false
	}
	if raw := strings.ToLower(r.URL.RawPath); strings.Contains(raw, "%2f") {
		return "", false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg != "" && strings.Trim(seg, " \t\r\n.") == "" {
			return "", false // "..", ".", ".. "
		}
	}
	return p, true
}

// methodReadings lists the methods an origin may act on, in upper case.
func methodReadings(r *http.Request) []string {
	out := []string{strings.ToUpper(r.Method)}
	for name, values := range r.Header {
		if name[0] != 'X' && name[0] != 'x' || len(name) > len("X-Http-Method-Override") || !slices.Contains(overrideHeaders, http.CanonicalHeaderKey(strings.ReplaceAll(name, "_", "-"))) {
			continue
		}
		for _, v := range values {
			if m := strings.ToUpper(strings.TrimSpace(v)); m != "" {
				out = append(out, m)
			}
		}
	}
	return out
}

// decodePercent decodes %XX and keeps what is not a valid escape. form also turns "+"
// into a space and understands the %uXXXX of classic ASP.
func decodePercent(s string, form bool) string {
	if strings.IndexByte(s, '%') < 0 && !(form && strings.IndexByte(s, '+') >= 0) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case form && s[i] == '+':
			b.WriteByte(' ')
		case s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
		case form && s[i] == '%' && i+5 < len(s) && (s[i+1]|0x20) == 'u' && isHex(s[i+2]) && isHex(s[i+3]) && isHex(s[i+4]) && isHex(s[i+5]):
			b.WriteRune(rune(unhex(s[i+2]))<<12 | rune(unhex(s[i+3]))<<8 | rune(unhex(s[i+4]))<<4 | rune(unhex(s[i+5])))
			i += 5
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	if c <= '9' {
		return c - '0'
	}
	return c&0x0f + 9
}

// pathMatcher is the "match" and "path" of a path, bypass or rate rule.
type pathMatcher struct {
	kind    string // exact | prefix | regex
	literal string
	re      *regexp.Regexp
	wide    bool // rule that restricts: ignore case and cover "/admin.php" for "/admin"
}

// newPathMatcher: a prefix means whole path segments ("/admin" covers "/admin" and
// "/admin/x", not "/administrator"). For rules that restrict (wide), a prefix that ends in
// a character such as "-" cannot be a whole segment and keeps meaning "starts with".
// An expression is matched as written, case included, from the start of the path.
func newPathMatcher(kind, path string, wide bool) (pathMatcher, string) {
	m := pathMatcher{kind: strings.ToLower(strings.TrimSpace(kind)), wide: wide}
	path = strings.TrimSpace(path)
	if m.kind == "" {
		m.kind = "prefix"
	}
	if path == "" {
		return m, "The path is empty."
	}
	switch m.kind {
	case "exact", "prefix":
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		if wide {
			path = strings.ToLower(path)
		}
		m.literal = path
	case "regex":
		pattern := path
		if !wide {
			pattern = "^(?:" + path + ")" // anchors every alternative of a|b
		} else if !strings.HasPrefix(path, "^") {
			pattern = "^" + path
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return m, "The expression does not work: " + err.Error()
		}
		m.literal, m.re = path, re
	default:
		return m, "Unknown kind of match: " + m.kind
	}
	return m, ""
}

// inSmallLetters returns the matcher for paths in small letters.
func (m *pathMatcher) inSmallLetters() pathMatcher {
	out := *m
	if m.kind == "regex" {
		if re, err := regexp.Compile("(?i)" + m.re.String()); err == nil { // it could be too large with it
			out.re = re
		}
	} else {
		out.literal = strings.ToLower(m.literal)
	}
	return out
}

func (m *pathMatcher) matches(path string) bool {
	if m.kind == "regex" {
		return m.re.MatchString(path)
	}
	if m.wide {
		path = strings.ToLower(path)
	}
	if path == m.literal {
		return true
	}
	if m.kind != "prefix" || !strings.HasPrefix(path, m.literal) {
		return false
	}
	last, next := m.literal[len(m.literal)-1], path[len(m.literal)]
	if last == '/' || next == '/' {
		return true
	}
	return m.wide && (next == '.' || !isWordByte(last))
}

func (m *pathMatcher) matchesAny(paths []string) bool {
	for _, p := range paths {
		if m.matches(p) {
			return true
		}
	}
	return false
}

func (m *pathMatcher) String() string { return m.kind + " " + m.literal }

// isWordByte: letters, digits and the bytes of non-ASCII letters.
func isWordByte(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c >= 0x80
}

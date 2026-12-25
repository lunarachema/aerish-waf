package main

// What the engine does not take in a route. One such route makes it refuse the whole host:
// the settings from before stay in use, for every team that shares the host, and a sign-in
// that somebody adds later never starts to count. So it has to be found here, where only the
// rule that has the mistake is closed.

import (
	"fmt"
	"maps"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// The lists are those of route_change.go in the engine. Names come in lower case and with
// dashes, because applications often read "_" as "-".
var (
	connectionNames = regexp.MustCompile(`^(connection|proxy-connection|keep-alive|te|trailer|transfer-encoding|content-length|upgrade|proxy-authenticate|proxy-authorization)$`)
	gatewayNames    = regexp.MustCompile(`^(forwarded|proxy|x-real-ip|x-request-id|x-forwarded-.*|x-client-cert-.*|x-aerish-.*)$`)
	answerNames     = regexp.MustCompile(`^(content-encoding|x-aerish-.*)$`)
	hostLabel       = regexp.MustCompile(`^[a-z0-9_-]+$`)
)

// engineProblem says why the engine would refuse a route, "" = it takes it.
func engineProblem(r *engineRoute) string {
	problems := []string{
		headersProblem(r.RequestHeaders, false), headersProblem(r.ResponseHeaders, true),
		newPathProblem(r.RewritePath, false), newPathProblem(r.ReplacePrefix, false), hostProblem(r.RewriteHost, true),
	}
	for _, b := range r.Backends {
		problems = append(problems, headersProblem(b.RequestHeaders, false), headersProblem(b.ResponseHeaders, true))
	}
	if d := r.Redirect; d != nil {
		problems = append(problems, newPathProblem(d.Path, true), newPathProblem(d.ReplacePrefix, false), hostProblem(d.Host, false))
	}
	for _, p := range problems {
		if p != "" {
			return p
		}
	}
	return ""
}

// sitesForEngine gives a host without a usable path one that never matches, so it answers 404.
// The engine would refuse the host and go on with the routes from before, whose addresses can
// belong to other pods by now.
func sitesForEngine(sites []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(sites))
	for _, s := range sites {
		if routes, _ := s["routes"].([]engineRoute); len(routes) == 0 {
			s = maps.Clone(s)
			s["routes"] = []engineRoute{{Match: "regex", Path: noPath, Origins: []engineOrigin{}}}
		}
		out = append(out, s)
	}
	return out
}

// conditionProblem: no request can have a header or a parameter with such a name.
func conditionProblem(w *engineCondition) string {
	if w == nil {
		return ""
	}
	for _, m := range w.Headers {
		if !headerName.MatchString(m.Name) {
			return fmt.Sprintf("%q is not the name of a header.", m.Name)
		}
	}
	if slices.ContainsFunc(w.Query, func(m engineMatch) bool { return m.Name == "" }) {
		return "A query parameter needs a name."
	}
	return ""
}

func headersProblem(h *engineHeaders, answer bool) string {
	if h == nil {
		return ""
	}
	names := slices.Clone(h.Remove)
	for _, v := range slices.Concat(h.Set, h.Add) {
		if strings.ContainsFunc(strings.TrimSpace(v.Value), func(c rune) bool { return c < ' ' && c != '\t' || c == 0x7f }) {
			return fmt.Sprintf("The value of the header %s has a line break or another control character.", v.Name)
		}
		if strings.EqualFold(v.Name, "Accept-Encoding") && !strings.EqualFold(strings.TrimSpace(v.Value), "identity") {
			return "The header Accept-Encoding can only be removed or set to identity, because the WAF has to read the answer."
		}
		names = append(names, v.Name)
	}
	for _, name := range names {
		plain := strings.ToLower(strings.ReplaceAll(name, "_", "-"))
		switch {
		case !headerName.MatchString(name):
			return fmt.Sprintf("%q is not the name of a header.", name)
		case connectionNames.MatchString(plain), answer && answerNames.MatchString(plain), !answer && gatewayNames.MatchString(plain) && plain != "x-aerish-poll":
			return fmt.Sprintf("The header %s cannot be changed, the gateway sets it itself.", name)
		}
	}
	return ""
}

// newPathProblem: query is for a redirect, whose new address may have one.
func newPathProblem(path *string, query bool) string {
	if path == nil {
		return ""
	}
	u, err := url.Parse("http://host" + *path) // the host keeps "//name" a path
	switch {
	case err != nil || !strings.HasPrefix(*path, "/"):
		return fmt.Sprintf("The new path %q cannot be read.", *path)
	case !query && strings.ContainsAny(*path, "?#"):
		return fmt.Sprintf("The new path %q has a ? or #, which is not a part of a path.", *path)
	}
	for _, folder := range strings.FieldsFunc(u.Path, func(c rune) bool { return c == '/' || c == '\\' }) {
		if folder == "." || folder == ".." {
			return fmt.Sprintf("The new path %q has . or .. as a folder.", *path)
		}
	}
	return ""
}

func hostProblem(host string, withPort bool) string {
	if host == "" {
		return ""
	}
	name := host
	if h, port, err := net.SplitHostPort(host); err == nil && withPort {
		if n, err := strconv.Atoi(port); err == nil && n > 0 && n < 65536 {
			name = h
		}
	}
	if bare := strings.TrimSuffix(strings.TrimPrefix(name, "["), "]"); net.ParseIP(bare) != nil && (name == bare || name == "["+bare+"]") {
		return ""
	}
	for _, label := range strings.Split(strings.TrimSuffix(strings.ToLower(name), "."), ".") {
		if !hostLabel.MatchString(label) {
			return fmt.Sprintf("%q is not the name of a host.", host)
		}
	}
	return ""
}

// literalStart is what every path begins with that an expression was meant for, as far as
// that can be told when the expression does not work. Most of them come from nginx and use a
// look-ahead: "/admin/(?!public)" begins with "/admin/".
func literalStart(expression string) string {
	text := []rune(strings.TrimPrefix(expression, "^"))
	depth, class := 0, false
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\\':
			i++
		case class:
			class = c != ']'
		case c == '[':
			class = true
		case c == '(':
			depth++
		case c == ')':
			depth--
		case c == '|' && depth <= 0:
			return "" // two expressions with nothing in common
		}
	}
	var out []rune
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\\' && i+1 < len(text) && strings.ContainsRune(`\.+*?()|[]{}^$/-_`, text[i+1]):
			i++
			out = append(out, text[i])
		case strings.ContainsRune("?*{", c): // the character before may be missing
			return string(out[:max(len(out)-1, 0)])
		case strings.ContainsRune(`\.+()|[]^$`, c):
			return string(out)
		default:
			out = append(out, c)
		}
	}
	return string(out)
}

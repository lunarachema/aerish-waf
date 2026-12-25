package main

// routes[].when: what a request must have besides the path. All parts must fit.
//
// A condition chooses an application, it is no protection: the visitor writes the headers,
// cookies and parameters. Who may open a route is decided by its address lists and its auth.

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

type routeCondition struct {
	Secure  *bool        `json:"secure"`  // true: only what comes in with TLS, false: only without; missing = both
	Methods []string     `json:"methods"` // GET, POST ...; empty = all
	Headers []valueMatch `json:"headers"`
	Query   []valueMatch `json:"query"`
	Cookies []valueMatch `json:"cookies"`
}

type valueMatch struct {
	Name  string `json:"name"`
	Match string `json:"match"` // exact | regex (the whole value); missing = exact
	Value string `json:"value"`
}

type compiledCondition struct {
	secure  *bool
	methods map[string]bool // nil = all
	headers []compiledMatch
	query   []compiledMatch
	cookies []compiledMatch
}

type compiledMatch struct {
	name  string
	value string
	re    *regexp.Regexp // nil = exactly value
}

// compile returns nil when there is no condition at all.
func (c routeCondition) compile() (*compiledCondition, error) {
	if c.Secure == nil && len(c.Methods)+len(c.Headers)+len(c.Query)+len(c.Cookies) == 0 {
		return nil, nil
	}
	out := &compiledCondition{secure: c.Secure, methods: methodSet(c.Methods)}
	for i, m := range c.Methods {
		if !isHeaderToken(strings.TrimSpace(m)) {
			return nil, fmt.Errorf("methods[%d]: %q is not a method", i, m)
		}
	}
	for _, part := range []struct {
		field string
		list  []valueMatch
		to    *[]compiledMatch
	}{{"headers", c.Headers, &out.headers}, {"query", c.Query, &out.query}, {"cookies", c.Cookies, &out.cookies}} {
		for i, m := range part.list {
			cm, err := m.compile()
			// Any text can be the name of a parameter; the other two have rules.
			if err == nil && part.field != "query" && !isHeaderToken(m.Name) {
				err = fmt.Errorf("%q is not a valid name", m.Name)
			}
			if err != nil {
				return nil, fmt.Errorf("%s[%d]: %w", part.field, i, err)
			}
			*part.to = append(*part.to, cm)
		}
	}
	for i := range out.headers {
		h := &out.headers[i]
		if h.name = http.CanonicalHeaderKey(h.name); h.name == "Host" && h.re == nil {
			h.value = visitorHost(h.value)
		}
	}
	return out, nil
}

func (m valueMatch) compile() (compiledMatch, error) {
	out := compiledMatch{name: m.Name, value: m.Value}
	if m.Name == "" {
		return out, errors.New("the name is empty")
	}
	switch strings.ToLower(strings.TrimSpace(m.Match)) {
	case "", "exact":
	case "regex":
		// First alone: "a)|(?:b" would otherwise break out of the group below.
		if _, err := regexp.Compile(m.Value); err != nil {
			return out, fmt.Errorf("the expression does not work: %w", err)
		}
		re, err := regexp.Compile(`\A(?:` + m.Value + `)\z`)
		if err != nil {
			return out, fmt.Errorf("the expression does not work: %w", err)
		}
		out.re = re
	default:
		return out, fmt.Errorf("unknown kind of match: %q (exact or regex)", m.Match)
	}
	return out, nil
}

// matches takes "secure" from the connection alone, because it stands for the port the
// request came in at. Behind a load balancer that ends TLS, that is the one for plain HTTP,
// whatever the visitor used.
func (c *compiledCondition) matches(r *http.Request) bool { return c.matchesMethod(r, r.Method) }

// matchesMethod is matches for a request that is judged by another method (a preflight).
func (c *compiledCondition) matchesMethod(r *http.Request, method string) bool {
	if c.secure != nil && *c.secure != (r.TLS != nil) || c.methods != nil && !c.methods[method] {
		return false
	}
	for i := range c.headers {
		if m := &c.headers[i]; !m.fits(headerForMatch(r, m.name)) {
			return false
		}
	}
	for i := range c.query {
		if m := &c.query[i]; !m.fits(firstParameter(r.URL.RawQuery, m.name)) {
			return false
		}
	}
	for i := range c.cookies {
		if m := &c.cookies[i]; !m.fits(firstCookie(r.Header["Cookie"], m.name)) {
			return false
		}
	}
	return true
}

func (m *compiledMatch) fits(value string, found bool) bool {
	if !found {
		return false
	}
	if m.re != nil {
		return m.re.MatchString(value)
	}
	return value == m.value
}

func visitorSecure(r *http.Request) bool {
	q := reqFrom(r.Context())
	return r.TLS != nil || q != nil && q.secure
}

// headerForMatch joins repeated headers as RFC 9110 allows, so that one line that fits
// cannot hide another one.
func headerForMatch(r *http.Request, name string) (string, bool) {
	if name == "Host" { // net/http keeps it apart
		return visitorHost(r.Host), r.Host != ""
	}
	switch lines := r.Header[name]; {
	case len(lines) == 0:
		return "", false
	case name == "Cookie":
		return strings.Join(lines, "; "), true
	default:
		return strings.Join(lines, ","), true
	}
}

// firstParameter reads the query as most applications do. net/url drops pairs it does not
// like (";" or a broken escape) although applications see them.
func firstParameter(query, name string) (string, bool) {
	decode := func(s string) string { return decodePercent(strings.ReplaceAll(s, "+", " "), false) }
	for query != "" {
		var pair string
		pair, query, _ = strings.Cut(query, "&")
		if key, value, _ := strings.Cut(pair, "="); decode(key) == name {
			return decode(value), true
		}
	}
	return "", false
}

func firstCookie(lines []string, name string) (string, bool) {
	for _, line := range lines {
		for line != "" {
			var pair string
			pair, line, _ = strings.Cut(line, ";")
			if key, value, ok := strings.Cut(strings.TrimSpace(pair), "="); ok && strings.TrimSpace(key) == name {
				return strings.TrimSpace(value), true
			}
		}
	}
	return "", false
}

// ---- Choosing the route ---------------------------------------------------------

// routeChoice is what was decided for one request. The address lists of a route, gRPC and
// the proxy all ask, and layers in between change headers: without a memory a request could
// pass the lists of one route and then be served by another.
type routeChoice struct {
	by      *routedProxy // nil = nothing was decided yet
	route   *compiledRoute
	backend *compiledBackend
}

func (rp *routedProxy) find(r *http.Request) *compiledRoute {
	q := reqFrom(r.Context())
	if q == nil {
		return rp.search(r)
	}
	if q.routed.by != rp {
		q.routed = routeChoice{by: rp, route: rp.search(r)}
	}
	return q.routed.route
}

func (rp *routedProxy) search(r *http.Request) *compiledRoute { return rp.searchPath(r, r.URL.Path) }

// searchPath takes "//admin" for "/admin", as nginx and most applications do.
func (rp *routedProxy) searchPath(r *http.Request, path string) *compiledRoute {
	if path == "" {
		path = "/"
	}
	merged := mergeSlashes(path)
	for i := range rp.routes {
		if cr := &rp.routes[i]; (cr.path.matches(path) || merged != path && cr.path.matches(merged)) && cr.fits(r) {
			return cr
		}
	}
	return nil
}

func mergeSlashes(path string) string {
	for strings.Contains(path, "//") {
		path = strings.ReplaceAll(path, "//", "/")
	}
	return path
}

// fits judges a preflight request by the method it asks for: a route for POST with CORS
// could otherwise never be called from another site. The remaining conditions count as they
// are, so that no route answers in the place of another one.
func (cr *compiledRoute) fits(r *http.Request) bool {
	if cr.when == nil || cr.when.matches(r) {
		return true
	}
	if cr.cors == nil || r.Method != http.MethodOptions || r.Header.Get("Origin") == "" {
		return false
	}
	asked := r.Header.Get("Access-Control-Request-Method")
	return asked != "" && cr.when.matchesMethod(r, asked)
}

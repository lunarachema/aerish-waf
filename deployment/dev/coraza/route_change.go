package main

// What a route changes on the way: the path and the headers of the request, the headers of
// the answer, or a redirect in place of an answer.

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type headerValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type headerChanges struct {
	Set    []headerValue `json:"set"`
	Add    []headerValue `json:"add"`
	Remove []string      `json:"remove"`
}

type routeRedirect struct {
	Scheme string `json:"scheme"` // http | https; empty = as asked
	Host   string `json:"host"`   // empty = as asked
	Port   int    `json:"port"`   // 0 = the usual one of scheme; without a scheme as asked
	Status int    `json:"status"` // 301, 302, 303, 307 or 308; 0 = 302
	// At most one of these; both missing = the path stays. The query stays too, unless path
	// has a "?": then what follows takes its place, and "/x?" removes it.
	Path          *string `json:"path"`           // the whole new path
	ReplacePrefix *string `json:"replace_prefix"` // as in routes[]
}

// ---- Headers --------------------------------------------------------------------

type compiledChanges struct {
	set, add []headerValue
	remove   []string
}

func (c *headerChanges) compileRequest() (*compiledChanges, error) {
	return c.compile(requestHeaderProblem)
}

func (c *headerChanges) compileResponse() (*compiledChanges, error) {
	return c.compile(responseHeaderProblem)
}

// compile returns nil when there is nothing to change. problem says why a route may not
// touch a header.
func (c *headerChanges) compile(problem func(name string) string) (*compiledChanges, error) {
	if c == nil || len(c.Set)+len(c.Add)+len(c.Remove) == 0 {
		return nil, nil
	}
	check := func(name string) error {
		if !isHeaderToken(name) {
			return fmt.Errorf("%q is not a valid header name", name)
		}
		if why := problem(strings.ToLower(strings.ReplaceAll(name, "_", "-"))); why != "" {
			return fmt.Errorf("the header %s cannot be changed: %s", name, why)
		}
		return nil
	}
	out := &compiledChanges{}
	for _, part := range []struct {
		from []headerValue
		to   *[]headerValue
	}{{c.Set, &out.set}, {c.Add, &out.add}} {
		for _, v := range part.from {
			name, value := strings.TrimSpace(v.Name), strings.TrimSpace(v.Value)
			if err := check(name); err != nil {
				return nil, err
			}
			if !isHeaderValue(value) {
				return nil, fmt.Errorf("the value of the header %s has a line break or another control character", name)
			}
			// An answer the WAF cannot read is not checked for personal data.
			if strings.EqualFold(name, "Accept-Encoding") && !strings.EqualFold(value, "identity") {
				return nil, errors.New("the header Accept-Encoding can only be removed or set to identity: the WAF has to read the answer")
			}
			*part.to = append(*part.to, headerValue{http.CanonicalHeaderKey(name), value})
		}
	}
	for _, name := range c.Remove {
		if name = strings.TrimSpace(name); check(name) != nil {
			return nil, check(name)
		}
		out.remove = append(out.remove, name)
	}
	return out, nil
}

// connectionHeaders belong to one connection, not to a request or its answer. A wrong one
// makes two servers disagree on where a request ends (request smuggling).
var connectionHeaders = map[string]bool{
	"connection": true, "proxy-connection": true, "keep-alive": true, "te": true, "trailer": true,
	"transfer-encoding": true, "content-length": true, "upgrade": true, "proxy-authenticate": true, "proxy-authorization": true,
}

const connectionHeaderReason = "it belongs to the connection, and the WAF sets it itself"

// requestHeaderProblem gets the name in lower case with dashes, the way servers that treat
// "_" as "-" understand it.
func requestHeaderProblem(name string) string {
	if name == "host" {
		return "use rewrite_host"
	}
	if connectionHeaders[name] {
		return connectionHeaderReason
	}
	forged := http.Header{name: nil}
	if removeForgedHeaders(forged); len(forged) == 0 {
		return "applications trust it because only the WAF sets it"
	}
	return ""
}

func responseHeaderProblem(name string) string {
	switch {
	case connectionHeaders[name]:
		return connectionHeaderReason
	case name == "content-encoding":
		return "it says how the body is packed, and the body stays as it is"
	case strings.HasPrefix(name, "x-aerish-"):
		return "it belongs to the WAF"
	}
	return ""
}

// apply changes h. On a page of the WAF the headers that make this page work stay.
func (c *compiledChanges) apply(h http.Header, ownPage bool) {
	if c == nil {
		return
	}
	for _, name := range c.remove {
		if !ownPage || !pageNeeds(name) {
			dropHeader(h, name)
		}
	}
	for _, v := range c.set {
		if !ownPage || !pageNeeds(v.Name) {
			dropHeader(h, v.Name)
			h[v.Name] = []string{v.Value}
		}
	}
	for _, v := range c.add {
		if !ownPage || !pageNeeds(v.Name) {
			h[v.Name] = append(h[v.Name], v.Value)
		}
	}
}

// pageNeeds: a page of ours is not the answer of the application, so it must not be cached
// or typed like one, and its Content-Security-Policy allows exactly its own style.
func pageNeeds(name string) bool {
	switch n := strings.ToLower(name); n {
	case "cache-control", "expires", "etag", "last-modified", "vary", "retry-after", "location", "set-cookie", "www-authenticate":
		return true
	default:
		return strings.HasPrefix(n, "content-")
	}
}

// dropHeader deletes a header under every spelling that applications read as the same one:
// "X_Tenant" of a visitor would otherwise stand next to the "X-Tenant" of the route.
func dropHeader(h http.Header, name string) {
	for have := range h {
		if sameHeader(have, name) {
			delete(h, have)
		}
	}
}

func sameHeader(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	fold := func(c byte) byte {
		if c == '_' {
			return '-'
		}
		if 'A' <= c && c <= 'Z' {
			return c + 'a' - 'A'
		}
		return c
	}
	for i := range len(a) {
		if fold(a[i]) != fold(b[i]) {
			return false
		}
	}
	return true
}

// request returns r with the changed headers; r itself stays as it is.
func (c *compiledChanges) request(r *http.Request) *http.Request {
	out := *r
	out.Header = r.Header.Clone()
	if out.Header == nil {
		out.Header = http.Header{}
	}
	c.apply(out.Header, false)
	// Many applications read only the first line of a header, so what was added joins it.
	for _, v := range c.add {
		if lines := out.Header[v.Name]; len(lines) > 1 {
			between := ","
			if v.Name == "Cookie" {
				between = "; "
			}
			out.Header[v.Name] = []string{strings.Join(lines, between)}
		}
	}
	return &out
}

// withoutNamedHeaders carries out the visitor's "Connection: a, b" before the route sets
// anything. The proxy does that later, and "Connection: X-User" would then remove the
// X-User that the sign-in or the route has set.
func withoutNamedHeaders(r *http.Request) *http.Request {
	named, upgrade := []string(nil), false
	for _, line := range r.Header["Connection"] {
		for _, name := range strings.Split(line, ",") {
			switch name = strings.TrimSpace(name); {
			case strings.EqualFold(name, "upgrade"):
				upgrade = true
			case name != "" && !strings.EqualFold(name, "close") && !connectionHeaders[strings.ToLower(name)]:
				named = append(named, name)
			}
		}
	}
	if len(named) == 0 {
		return r
	}
	out := *r
	out.Header = r.Header.Clone()
	for _, name := range named {
		out.Header.Del(name)
	}
	out.Header.Del("Connection")
	if upgrade {
		out.Header.Set("Connection", "Upgrade")
	}
	return &out
}

// answer returns a writer that changes the headers of what follows: the answer of the
// application, or our page when it fails. The security headers of the site are set by a
// writer further out, so they still win.
func (c *compiledChanges) answer(w http.ResponseWriter, r *http.Request) http.ResponseWriter {
	return &changedAnswer{ResponseWriter: w, changes: c, q: reqFrom(r.Context())}
}

// changedAnswer leaves Hijack, deadlines and full duplex to the writer below (Unwrap).
type changedAnswer struct {
	http.ResponseWriter
	changes *compiledChanges
	q       *reqInfo
	done    bool
}

func (a *changedAnswer) change() {
	if !a.done {
		a.done = true
		a.changes.apply(a.Header(), a.q != nil && a.q.ownPage)
	}
}

func (a *changedAnswer) WriteHeader(code int) {
	if code >= 200 || code == http.StatusSwitchingProtocols {
		a.change()
	} else { // only announces the answer; what is to be hidden must not show up here either
		for _, name := range a.changes.remove {
			dropHeader(a.Header(), name)
		}
	}
	a.ResponseWriter.WriteHeader(code)
}

func (a *changedAnswer) Write(b []byte) (int, error) {
	a.change()
	return a.ResponseWriter.Write(b)
}

func (a *changedAnswer) Flush() { _ = a.FlushError() }

func (a *changedAnswer) FlushError() error {
	a.change()
	return http.NewResponseController(a.ResponseWriter).Flush()
}

func (a *changedAnswer) Unwrap() http.ResponseWriter { return a.ResponseWriter }

// isHeaderToken: what RFC 9110 allows as the name of a header, cookie or method.
func isHeaderToken(s string) bool {
	for i := range len(s) {
		if c := s[i]; !(isWordByte(c) && c < 0x80) && strings.IndexByte("!#$%&'*+-.^_`|~", c) < 0 {
			return false
		}
	}
	return s != ""
}

func isHeaderValue(s string) bool {
	for i := range len(s) {
		if s[i] < ' ' && s[i] != '\t' || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// ---- Path -----------------------------------------------------------------------

// pathChange makes the new path of a request. The zero value changes nothing.
type pathChange struct {
	match   *pathMatcher
	full    *url.URL // only its path counts
	prefix  *string  // escaped, as in a URL
	rewrite string
}

func (c *pathChange) none() bool { return c.full == nil && c.prefix == nil && c.rewrite == "" }

// newPathChange checks what the settings of a route or a redirect say about the path.
func newPathChange(m pathMatcher, full, prefix *string, rewrite string) (c pathChange, err error) {
	c = pathChange{match: &m, rewrite: rewrite}
	switch {
	case full != nil && prefix != nil:
		return c, errors.New("only one of the whole new path and replace_prefix is possible")
	case rewrite != "" && (full != nil || prefix != nil):
		return c, errors.New("rewrite is already the whole new path")
	case rewrite != "" && m.kind != "regex":
		return c, errors.New("rewrite needs a regex route")
	case full != nil:
		c.full, err = parseNewPath(*full)
		return c, err
	case prefix == nil:
		return c, nil
	case m.kind != "prefix":
		return c, errors.New("replace_prefix needs a prefix route")
	case *prefix == "":
		c.prefix = prefix
		return c, nil
	case !strings.HasPrefix(*prefix, "/"):
		return c, errors.New("replace_prefix must start with /")
	}
	u, err := parseNewPath(*prefix)
	if err != nil {
		return c, fmt.Errorf("replace_prefix: %w", err)
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return c, errors.New("replace_prefix is only a path, without ? and #")
	}
	escaped := u.EscapedPath()
	c.prefix = &escaped
	return c, nil
}

// parseNewPath reads a path as it stands in a URL. Empty means "/".
func parseNewPath(path string) (*url.URL, error) {
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("the new path %q must start with /", path)
	}
	u, err := url.Parse("http://host" + path) // the host keeps "//name" a path
	if err != nil {
		return nil, fmt.Errorf("the new path %q cannot be read", path)
	}
	if hasDotSegment(u.Path) {
		return nil, fmt.Errorf("the new path %q contains . or .. as a folder", path)
	}
	return u, nil
}

// apply returns the new path, decoded and as it is sent. False: it is not a path that can
// be sent.
func (c *pathChange) apply(u *url.URL) (path, escaped string, ok bool) {
	if c.full != nil {
		return c.full.Path, c.full.EscapedPath(), true
	}
	// The escaped form keeps "%2F" what it is. Only when the visitor wrote the prefix itself
	// with escapes, the decoded form has to do.
	escaped = u.EscapedPath()
	if escaped == "" {
		escaped = "/"
	}
	plain := u.Path
	if !c.match.matches(escaped) && !c.match.matches(plain) {
		escaped, plain = mergeSlashes(escaped), mergeSlashes(plain) // see searchPath
	}
	if c.match.matches(escaped) {
		escaped = c.changed(escaped, false)
	} else if c.match.matches(plain) && !strings.Contains(strings.ToLower(u.RawPath), "%2f") {
		escaped = c.changed(plain, true)
	} else {
		return "", "", false
	}
	if !strings.HasPrefix(escaped, "/") {
		escaped = "/" + escaped
	}
	path, err := url.PathUnescape(escaped)
	return path, escaped, err == nil && !hasDotSegment(path)
}

// changed returns the new path in its escaped form. plain says that path is not.
func (c *pathChange) changed(path string, plain bool) string {
	escape := func(s string) string {
		if plain {
			return (&url.URL{Path: s}).EscapedPath()
		}
		return s
	}
	if c.prefix == nil {
		m := c.match.re.FindStringSubmatchIndex(path)
		return escape(string(c.match.re.ExpandString(nil, c.rewrite, path, m)))
	}
	rest := path
	if c.match.literal != "/" {
		rest = path[len(c.match.literal):]
	}
	if rest == "" {
		return *c.prefix // "/foo" becomes "/bar", not "/bar/"
	}
	return strings.TrimRight(*c.prefix, "/") + escape("/"+strings.TrimPrefix(rest, "/"))
}

// ---- Redirect -------------------------------------------------------------------

type compiledRedirect struct {
	scheme string
	host   string
	port   int
	status int
	path   pathChange
}

func (d *routeRedirect) compile(cr *compiledRoute) (*compiledRedirect, error) {
	out := &compiledRedirect{scheme: strings.ToLower(strings.TrimSpace(d.Scheme)), port: d.Port, status: d.Status}
	if out.scheme != "" && out.scheme != "http" && out.scheme != "https" {
		return nil, fmt.Errorf("the scheme %q is not http or https", d.Scheme)
	}
	if host := strings.TrimSpace(d.Host); host != "" {
		out.host = hostOnly(host)
		if !plainHost(out.host) || hasPort(host) {
			return nil, fmt.Errorf("the host %q is not a name or address (a port goes into port)", d.Host)
		}
	}
	if d.Port < 0 || d.Port > 65535 {
		return nil, fmt.Errorf("the port %d does not exist", d.Port)
	}
	switch d.Status {
	case 0:
		out.status = http.StatusFound
	case 301, 302, 303, 307, 308:
	default:
		return nil, fmt.Errorf("the status %d is no redirect (301, 302, 303, 307 or 308)", d.Status)
	}
	var err error
	out.path, err = newPathChange(cr.path, d.Path, d.ReplacePrefix, "")
	return out, err
}

func (d *compiledRedirect) serve(w http.ResponseWriter, r *http.Request) {
	target, ok := d.target(r)
	if !ok {
		writeGatewayError(w, r, http.StatusBadRequest)
		return
	}
	body := "<a href=\"" + htmlEscapeAttr(target) + "\">" + http.StatusText(d.status) + "</a>.\n"
	h := w.Header()
	h.Set("Location", target)
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(d.status)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, body)
	}
}

// target is always a complete address with a host that was checked. So a path such as
// "//evil.test" stays a path.
func (d *compiledRedirect) target(r *http.Request) (string, bool) {
	to := url.URL{Scheme: d.scheme, RawQuery: r.URL.RawQuery}
	port := d.port
	if to.Scheme == "" {
		if to.Scheme = "http"; visitorSecure(r) {
			to.Scheme = "https"
		}
		if port == 0 {
			port = askedPort(r.Host)
		}
	}
	host := d.host
	if host == "" {
		if host = hostOnly(r.Host); !plainHost(host) {
			return "", false
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if to.Host = host; port != 0 && !(to.Scheme == "http" && port == 80) && !(to.Scheme == "https" && port == 443) {
		to.Host += ":" + strconv.Itoa(port)
	}
	if to.Path, to.RawPath = r.URL.Path, r.URL.EscapedPath(); !d.path.none() {
		var ok bool
		if to.Path, to.RawPath, ok = d.path.apply(r.URL); !ok {
			return "", false
		}
	}
	if full := d.path.full; full != nil {
		to.Fragment, to.RawFragment = full.Fragment, full.RawFragment
		if full.RawQuery != "" || full.ForceQuery {
			to.RawQuery = full.RawQuery
		}
	}
	if to.RawQuery = strings.ReplaceAll(to.RawQuery, " ", "%20"); !isHeaderValue(to.RawQuery) {
		return "", false
	}
	return to.String(), true
}

// askedPort is the port the visitor used, which can be another one than that of our
// listener. 0 = the usual one.
func askedPort(host string) int {
	if !hasPort(host) {
		return 0
	}
	port, err := strconv.Atoi(host[strings.LastIndexByte(host, ':')+1:])
	if err != nil || port < 1 || port > 65535 {
		return 0
	}
	return port
}

func hasPort(host string) bool {
	_, port, err := net.SplitHostPort(host)
	return err == nil && port != ""
}

// plainHost: a name or an address, no wildcard, in the form of hostOnly.
func plainHost(host string) bool {
	return host != "" && !strings.Contains(host, "*") && aliasError(host) == nil
}

// rewrittenHost checks rewrite_host, a name with or without a port.
func rewrittenHost(host string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", nil
	}
	u, err := url.Parse("http://" + host)
	if err != nil || u.Host != host || !plainHost(hostOnly(host)) {
		return "", fmt.Errorf("rewrite_host %q is not a name with or without a port", host)
	}
	return visitorHost(host), nil
}

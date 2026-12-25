package main

// routes[].cors: which other sites may call a route from a browser. The route is the only
// authority: what the application says about it is replaced.

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

type routeCORS struct {
	// Origins: https://a.test, https://*.a.test (one name below), https://**.a.test (any
	// depth), https://* (every https site), null, *. Upper and lower case are the same.
	Origins     []string `json:"origins"`
	Methods     []string `json:"methods"`
	Headers     []string `json:"headers"` // the visitor may send
	Expose      []string `json:"expose"`
	Credentials bool     `json:"credentials"`
	MaxAge      *int     `json:"max_age"` // seconds
}

// The defaults of ingress-nginx.
const (
	corsDefaultMethods = "GET, PUT, POST, DELETE, PATCH, OPTIONS"
	corsDefaultHeaders = "DNT,Keep-Alive,User-Agent,X-Requested-With,If-Modified-Since,Cache-Control,Content-Type,Range,Authorization"
	corsDefaultMaxAge  = 1728000
)

type compiledCORS struct {
	origins     []corsOrigin
	everybody   bool // "*" is in the list
	null        bool
	credentials bool

	methods, headers, expose          string
	anyMethod, anyHeader, exposeEvery bool
	maxAge                            string
}

type corsOrigin struct {
	scheme string
	host   string // without the wildcard
	port   string // "" = the usual one
	names  int    // names before host: 0 none, 1 exactly one, corsAnyDepth one or more
}

const corsAnyDepth = -1

func (c *routeCORS) compile() (*compiledCORS, error) {
	if c == nil {
		return nil, nil
	}
	out, notes := c.build()
	for _, note := range notes {
		logSeldom("cors: " + note)
	}
	return out, nil
}

// warnings lists what does not work as written, for the validation.
func (c *routeCORS) warnings() []string {
	if c == nil {
		return nil
	}
	_, notes := c.build()
	return notes
}

func (c *routeCORS) build() (out *compiledCORS, notes []string) {
	out = &compiledCORS{credentials: c.Credentials, maxAge: strconv.Itoa(corsDefaultMaxAge)}
	if c.MaxAge != nil {
		out.maxAge = strconv.Itoa(*c.MaxAge)
	}
	for _, raw := range c.Origins {
		switch raw = strings.ToLower(strings.TrimSpace(raw)); raw {
		case "":
		case "*":
			out.everybody = true
		case "null":
			out.null = true
		default:
			o, ok := parseCORSOrigin(raw, true)
			if !ok {
				notes = append(notes, fmt.Sprintf("%q is not an origin such as https://www.example.com and is ignored", raw))
				continue
			}
			out.origins = append(out.origins, o)
		}
	}
	if out.credentials && (out.everybody || out.null) {
		notes = append(notes, `credentials do not count for the origins "*" and "null", because every site can send them; name the origins that may use them`)
	}
	list := func(names []string, sep, missing string) (string, bool) {
		text, every, wrong := corsList(names, sep, missing)
		for _, name := range wrong {
			notes = append(notes, fmt.Sprintf("%q is not the name of a method or header and is ignored", name))
		}
		return text, every
	}
	out.methods, out.anyMethod = list(c.Methods, ", ", corsDefaultMethods)
	out.headers, out.anyHeader = list(c.Headers, ",", corsDefaultHeaders)
	out.expose, out.exposeEvery = list(c.Expose, ",", "")
	return out, notes
}

// corsList joins names; every says that "*" is one of them.
func corsList(names []string, sep, missing string) (list string, every bool, wrong []string) {
	var valid []string
	given := false
	for _, name := range names {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		given = true
		switch {
		case name == "*":
			every = true
		case isHeaderToken(name):
			valid = append(valid, name)
		default:
			wrong = append(wrong, name)
		}
	}
	if !given {
		return missing, false, nil
	}
	return strings.Join(valid, sep), every, wrong
}

// parseCORSOrigin reads "scheme://host:port" in lower case. pattern allows a wildcard.
func parseCORSOrigin(s string, pattern bool) (o corsOrigin, ok bool) {
	scheme, rest, ok := strings.Cut(s, "://")
	if !ok || scheme == "" || strings.Trim(scheme, "abcdefghijklmnopqrstuvwxyz0123456789+-.") != "" {
		return o, false
	}
	o.scheme, o.host = scheme, rest
	if colon := strings.LastIndexByte(rest, ':'); colon > strings.LastIndexByte(rest, ']') {
		o.host, o.port = rest[:colon], rest[colon+1:]
		if n, err := strconv.ParseUint(o.port, 10, 16); err != nil || n == 0 {
			return o, false
		}
	}
	if scheme == "http" && o.port == "80" || scheme == "https" && o.port == "443" {
		o.port = "" // a browser leaves it out
	}
	if pattern {
		if o.host == "*" {
			o.host, o.names = "", corsAnyDepth
			return o, true
		}
		if h, found := strings.CutPrefix(o.host, "**."); found {
			o.host, o.names = h, corsAnyDepth
		} else if h, found := strings.CutPrefix(o.host, "*."); found {
			o.host, o.names = h, 1
		}
	}
	return o, harmlessHost.MatchString(o.host)
}

func (o *corsOrigin) covers(asked corsOrigin) bool {
	if o.scheme != asked.scheme || o.port != asked.port {
		return false
	}
	if o.names == 0 || o.host == "" {
		return o.host == asked.host || o.host == ""
	}
	below, ok := strings.CutSuffix(asked.host, o.host)
	if !ok || len(below) < 2 || below[len(below)-1] != '.' {
		return false
	}
	return o.names == corsAnyDepth || strings.IndexByte(below, '.') == len(below)-1
}

// allows says whether an origin may read the answers, and whether it may do so in the name
// of the visitor (with cookies).
//
// "*" and "null" never get the second one. Every site of the internet can send either, so
// each of them could read what a signed-in visitor sees. Browsers do not combine "*" with
// credentials either, so a route of ingress-nginx, where credentials are on unless
// switched off, works as before.
func (c *compiledCORS) allows(lines []string) (origin string, credentials bool) {
	if len(lines) != 1 {
		return "", false
	}
	if lines[0] == "null" {
		if c.null || c.everybody {
			return "null", false
		}
		return "", false
	}
	asked, ok := parseCORSOrigin(strings.ToLower(lines[0]), false)
	if !ok {
		return "", false
	}
	for i := range c.origins {
		if c.origins[i].covers(asked) {
			return lines[0], c.credentials
		}
	}
	if c.everybody {
		return lines[0], false
	}
	return "", false
}

// sameForAll: the answer does not depend on who asks, so caches may share it.
func (c *compiledCORS) sameForAll() bool { return c.everybody && !c.credentials }

// handle answers a preflight request itself (true). For others it returns a writer that
// puts the headers on whatever answer follows, in place of those of the application.
func (c *compiledCORS) handle(w http.ResponseWriter, r *http.Request) (http.ResponseWriter, bool) {
	asks := r.Method == http.MethodOptions && r.Header.Get("Origin") != "" && r.Header.Get("Access-Control-Request-Method") != ""
	if !asks {
		return &corsWriter{ResponseWriter: w, cors: c, r: r}, false
	}
	c.apply(w.Header(), r.Header, true)
	w.WriteHeader(http.StatusNoContent)
	return w, true
}

var corsHeaders = []string{
	"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Access-Control-Allow-Methods",
	"Access-Control-Allow-Headers", "Access-Control-Expose-Headers", "Access-Control-Max-Age",
}

// apply writes the headers into h, the answer to a request with the headers asked.
func (c *compiledCORS) apply(h, asked http.Header, preflight bool) {
	for _, name := range corsHeaders {
		h.Del(name)
	}
	if !c.sameForAll() {
		addVary(h, "Origin")
	}
	origin, credentials := c.allows(asked["Origin"])
	if c.sameForAll() {
		origin = "*"
	}
	if origin == "" {
		return
	}
	h.Set("Access-Control-Allow-Origin", origin)
	if credentials {
		h.Set("Access-Control-Allow-Credentials", "true")
	}
	set := func(name, list string, every bool, request string) {
		if every {
			// With credentials browsers read "*" as an ordinary name, so say what was asked for.
			if list = "*"; credentials {
				list = corsAsked(asked, request)
				if preflight && request != "" {
					addVary(h, request)
				}
			}
		}
		if list != "" {
			h.Set(name, list)
		}
	}
	set("Access-Control-Allow-Methods", c.methods, c.anyMethod, "Access-Control-Request-Method")
	set("Access-Control-Allow-Headers", c.headers, c.anyHeader, "Access-Control-Request-Headers")
	set("Access-Control-Expose-Headers", c.expose, c.exposeEvery && !credentials, "")
	h.Set("Access-Control-Max-Age", c.maxAge)
}

// corsAsked returns a list the browser sent, if it is nothing but names.
func corsAsked(asked http.Header, name string) string {
	value := asked.Get(name)
	if value == "" || len(value) > 4096 {
		return ""
	}
	for _, item := range strings.Split(value, ",") {
		if !isHeaderToken(strings.TrimSpace(item)) {
			return ""
		}
	}
	return value
}

func addVary(h http.Header, name string) {
	for _, line := range h["Vary"] {
		for _, item := range strings.Split(line, ",") {
			if item = strings.TrimSpace(item); item == "*" || strings.EqualFold(item, name) {
				return
			}
		}
	}
	h.Add("Vary", name)
}

// corsWriter sets the headers at the last moment, so that they win over those of the
// application and also reach our own pages: without them a script only sees "network
// error" in place of a 401. Hijack and full duplex are left to the writer below.
type corsWriter struct {
	http.ResponseWriter
	cors *compiledCORS
	r    *http.Request
	done bool
}

func (c *corsWriter) applyOnce() {
	if !c.done {
		c.done = true
		c.cors.apply(c.Header(), c.r.Header, false)
	}
}

func (c *corsWriter) WriteHeader(code int) {
	if code >= 200 || code == http.StatusSwitchingProtocols {
		c.applyOnce()
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *corsWriter) Write(b []byte) (int, error) {
	c.applyOnce()
	return c.ResponseWriter.Write(b)
}

func (c *corsWriter) Flush() { _ = c.FlushError() }

func (c *corsWriter) FlushError() error {
	c.applyOnce()
	return http.NewResponseController(c.ResponseWriter).Flush()
}

func (c *corsWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

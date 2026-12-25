package main

// The addresses in routes[].auth.external may hold variables, written as in nginx: $host,
// ${host}. What a visitor can choose never decides which server is asked, and it is
// escaped wherever it could add a parameter of its own.

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

type addressTemplate struct {
	parts []addressPart
	// asksHost: the visitor's host is the server that is asked.
	asksHost bool
}

type addressPart struct {
	text   string
	name   string // of a variable; empty = text
	escape bool
}

// wantedAddress is the whole address the visitor asked for. It has no name in the settings.
const wantedAddress = "wanted address"

type addressPlace int

const (
	inScheme addressPlace = iota
	inServer
	inPath
	inQuery
)

var variableName = regexp.MustCompile(`^\$(?:([A-Za-z0-9_]+)|\{([A-Za-z0-9_]+)\})`)

// parseAddress reads raw. signin is for the address of the sign-in page, which goes to the
// browser and is not asked by us.
func parseAddress(raw string, signin bool) (*addressTemplate, error) {
	raw = strings.TrimSpace(raw)
	shown := shownAddress(raw)
	_, server, _ := strings.Cut(raw, "://")
	if end := strings.IndexAny(server, "/?#"); end >= 0 {
		server = server[:end]
	}
	if strings.Contains(server, "@") {
		return nil, errors.New("the address must not contain a user name")
	}
	if strings.ContainsFunc(raw, func(c rune) bool { return c <= ' ' || c == 0x7f || c == '\\' }) {
		return nil, fmt.Errorf("%q contains a character that has no place in an address", shown)
	}
	t, place := &addressTemplate{}, inScheme
	if signin && strings.HasPrefix(raw, "/") {
		place = inPath
	}
	for rest := raw; rest != ""; {
		end := strings.IndexByte(rest, '$')
		if end < 0 {
			end = len(rest)
		}
		if end > 0 {
			place = placeAfter(place, rest[:end])
			t.parts = append(t.parts, addressPart{text: rest[:end]})
			rest = rest[end:]
			continue
		}
		m := variableName.FindStringSubmatch(rest)
		if m == nil {
			return nil, fmt.Errorf("%q has a $ without the name of a variable", shown)
		}
		rest = rest[len(m[0]):]
		part, err := variablePart(m[1]+m[2], place, signin, rest == "", len(t.parts) == 0)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", shown, err)
		}
		t.asksHost = t.asksHost || place == inServer && part.name == "host"
		t.parts = append(t.parts, part)
	}
	return t, t.checkExample(shown, signin)
}

// shownAddress is an address for the log: what may be a password or a key is left out.
func shownAddress(raw string) string {
	if at := strings.LastIndexByte(raw, '@'); at >= 0 {
		scheme, _, _ := strings.Cut(raw[:at], "://")
		raw = scheme + "://..." + raw[at:]
	}
	if path, _, found := strings.Cut(raw, "?"); found {
		return path + "?..."
	}
	return raw
}

func placeAfter(place addressPlace, text string) addressPlace {
	if place == inScheme {
		var found bool
		if _, text, found = strings.Cut(text, "://"); !found {
			return inScheme
		}
		place = inServer
	}
	if strings.ContainsAny(text, "?#") {
		return inQuery
	}
	if place == inServer && strings.Contains(text, "/") {
		return inPath
	}
	return place
}

func variablePart(name string, place addressPlace, signin, last, first bool) (addressPart, error) {
	if name == "pass_access_scheme" {
		name = "scheme"
	}
	p := addressPart{name: name, escape: place == inQuery}
	switch name {
	case "scheme":
		if place != inServer && (place != inScheme || first) {
			return p, nil
		}
	case "host":
		if place != inScheme {
			return p, nil
		}
	case "http_host": // with the port the visitor wrote, so it must not choose the server
		if place != inScheme && (place != inServer || signin) {
			return p, nil
		}
	case "request_uri":
		if place == inQuery {
			return p, nil
		}
		if place != inScheme && last { // it may bring its own "?"
			return p, nil
		}
		return p, fmt.Errorf("$request_uri must be the end of the address or stand after a ?")
	case "escaped_request_uri":
		if place == inPath || place == inQuery {
			return addressPart{name: "request_uri", escape: true}, nil
		}
	case "request_method", "remote_addr":
		if place == inQuery {
			return p, nil
		}
	default:
		header, ok := strings.CutPrefix(name, "http_")
		if ok && place == inQuery && !signin && mayQuoteHeader(header) {
			return p, nil
		}
		return p, fmt.Errorf("the variable $%s is not supported here", name)
	}
	return p, fmt.Errorf("the variable $%s cannot stand at this place", name)
}

// mayQuoteHeader: addresses end up in logs, so no secrets; and no headers that only a
// proxy may set, because these are the words of the visitor.
func mayQuoteHeader(name string) bool {
	if name == "authorization" || name == "cookie" {
		return false
	}
	h := http.Header{name: nil}
	removeForgedHeaders(h)
	return len(h) == 1
}

// checkExample fills in harmless values and looks at the result. shown is for the message.
func (t *addressTemplate) checkExample(shown string, signin bool) error {
	text := t.fill(func(name string) string {
		switch name {
		case "scheme":
			return "https"
		case "request_uri":
			return "/x"
		}
		return "a.test"
	})
	u, err := url.Parse(text)
	if err != nil {
		return fmt.Errorf("%q is not a valid address", shown)
	}
	if signin && u.Scheme == "" && u.Host == "" && strings.HasPrefix(text, "/") && !strings.HasPrefix(text, "//") {
		return nil
	}
	switch {
	case u.Scheme != "http" && u.Scheme != "https", u.Hostname() == "":
		return fmt.Errorf("%q must start with http:// or https:// and a server name", shown)
	case u.User != nil:
		return fmt.Errorf("the address must not contain a user name")
	case !signin && strings.Contains(text, "#"):
		return fmt.Errorf("%q must not contain #", shown)
	}
	return nil
}

func (t *addressTemplate) fill(value func(name string) string) string {
	var b strings.Builder
	for _, p := range t.parts {
		switch {
		case p.name == "":
			b.WriteString(p.text)
		case p.escape:
			b.WriteString(url.QueryEscape(value(p.name)))
		default:
			b.WriteString(value(p.name))
		}
	}
	return b.String()
}

// sendBack adds the address the visitor wanted as param, unless raw already carries it.
func (t *addressTemplate) sendBack(raw, param string) {
	for _, p := range t.parts {
		if p.name == "request_uri" {
			return
		}
	}
	_, query, found := strings.Cut(raw, "?")
	if values, _ := url.ParseQuery(query); values.Has(param) {
		return
	}
	sep := "?"
	if found {
		sep = "&"
	}
	t.parts = append(t.parts, addressPart{text: sep + url.QueryEscape(param) + "="}, addressPart{name: wantedAddress, escape: true})
}

// ---- What the visitor asked for ---------------------------------------------------------

type wanted struct {
	scheme string
	host   string // without port
	server string // with the port, as in the Host header
	uri    string // path and query as sent
	ip     string
}

// A Host header may hold many characters. In an address only these are harmless.
var harmlessHost = regexp.MustCompile(`^(?:[a-z0-9_-]+(?:\.[a-z0-9_-]+)*|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?$`)

// wantedFrom returns false when no safe address can be made of the request.
func wantedFrom(r *http.Request) (wanted, bool) {
	u := *r.URL
	u.RawQuery = queryToSend(r)
	w := wanted{scheme: "http", server: visitorHost(r.Host), uri: u.RequestURI()}
	secure := r.TLS != nil
	if q := reqFrom(r.Context()); q != nil {
		w.ip, secure = q.ipStr, secure || q.secure
	}
	if w.ip == "" {
		w.ip = peerIP(r).String() // only without a surrounding engine (tests)
	}
	if secure {
		w.scheme = "https"
	}
	w.host = w.server
	if colon := strings.LastIndexByte(w.server, ':'); colon > strings.LastIndexByte(w.server, ']') {
		w.host = w.server[:colon]
	}
	return w, harmlessHost.MatchString(w.server) && strings.HasPrefix(w.uri, "/")
}

func (w *wanted) address() string { return w.scheme + "://" + w.server + w.uri }

// localURI is uri as something that can only lead to our own site: a browser reads
// "//other.test/x" as the address of another one.
func (w *wanted) localURI() string { return "/" + strings.TrimLeft(w.uri, `/\`) }

// value returns the variables. sendTo: for an address the browser will be sent to.
func (w *wanted) value(r *http.Request, sendTo bool) func(name string) string {
	return func(name string) string {
		switch name {
		case "scheme":
			return w.scheme
		case "host":
			return w.host
		case "http_host":
			return w.server
		case "request_uri":
			if sendTo {
				return w.localURI()
			}
			return w.uri
		case wantedAddress:
			return w.address()
		case "request_method":
			return r.Method
		case "remote_addr":
			return w.ip
		}
		return r.Header.Get(strings.ReplaceAll(strings.TrimPrefix(name, "http_"), "_", "-"))
	}
}

// fullName reports whether the visitor's host is one that the site names in full. Below a
// wildcard, or on a site for every name, the visitor could name a server of their own, and
// that one would let them in.
func fullName(r *http.Request, host string) bool {
	q := reqFrom(r.Context())
	if q == nil || q.site == nil {
		return false
	}
	if q.site.domain == host {
		return true
	}
	for _, alias := range q.site.cfg.Aliases {
		if hostOnly(alias) == host {
			return true
		}
	}
	return false
}

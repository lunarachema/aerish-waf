package main

// Sign-in at another service (auth-url of ingress-nginx, "forward auth"): it is asked
// about every request and says yes (2xx) or no (401, 403). Any other answer, or none, is
// no as well.

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	authDefaultTime = 5 * time.Second
	authMaxTime     = 60 * time.Second
	authHeaderBytes = 64 << 10
	authBodyBytes   = 64 << 10 // read and thrown away, so that the connection can be used again
	// authLoopHeader marks our question. When it comes back to a route that asks as well,
	// the service sits behind that route and the two would ask each other without end.
	authLoopHeader = "X-Aerish-Auth-Check"
)

type compiledExternal struct {
	url       *addressTemplate
	signin    *addressTemplate // nil = pass the 401 on
	method    string
	only      []string        // headers of the visitor to send; nil = all
	identity  []string        // headers of the answer for the application
	reserved  map[string]bool // the same as plainName writes them
	setCookie bool            // with a refusal too
	client    *http.Client
	timeout   time.Duration
}

// identityOnly stands for a service that cannot be asked. The names of its identity headers
// still belong to it, so a visitor who got in another way must not send them.
func (x *externalAuth) identityOnly() *compiledExternal {
	c := &compiledExternal{reserved: map[string]bool{}}
	for _, name := range x.ResponseHeaders {
		if name = strings.TrimSpace(name); isHeaderToken(name) && !neverIdentity(plainName(name)) {
			c.reserved[plainName(name)] = true
		}
	}
	return c
}

func (x *externalAuth) compile() (c *compiledExternal, err error) {
	c = &compiledExternal{
		method: strings.ToUpper(strings.TrimSpace(x.Method)), setCookie: x.AlwaysSetCookie,
		reserved: map[string]bool{}, client: authClient, timeout: authDefaultTime,
	}
	if c.url, err = parseAddress(x.URL, false); err != nil {
		return nil, err
	}
	if signin := strings.TrimSpace(x.Signin); signin != "" {
		if c.signin, err = parseAddress(signin, true); err != nil {
			return nil, err
		}
		param := strings.TrimSpace(x.SigninParam)
		if param == "" {
			param = "rd"
		}
		c.signin.sendBack(signin, param)
	}
	switch c.method {
	case "":
		c.method = http.MethodGet
	case "CONNECT", "TRACE":
		return nil, errors.New("the method " + c.method + " cannot be used")
	}
	if !isHeaderToken(c.method) {
		return nil, errors.New("the method is not valid")
	}
	if x.Timeout > 0 {
		c.timeout = min(time.Duration(min(x.Timeout, 3600))*time.Second, authMaxTime)
	}
	if x.TLSVerify != nil && !*x.TLSVerify {
		c.client = authClientUnverified
	}
	for _, name := range x.RequestHeaders {
		if name = strings.TrimSpace(name); name != "" {
			c.only = append(c.only, http.CanonicalHeaderKey(name))
		}
	}
	for _, name := range x.ResponseHeaders {
		if name = strings.TrimSpace(name); name == "" {
			continue
		}
		if !isHeaderToken(name) || neverIdentity(plainName(name)) {
			return nil, errors.New("the header " + name + " cannot be taken from the answer of the sign-in service")
		}
		c.identity = append(c.identity, http.CanonicalHeaderKey(name))
		c.reserved[plainName(name)] = true
	}
	return c, nil
}

// neverIdentity: headers that hold a connection together or that only the WAF may set.
func neverIdentity(name string) bool {
	switch name {
	case "host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer", "keep-alive", "expect", "proxy":
		return true
	}
	return strings.HasPrefix(name, "proxy-") || strings.HasPrefix(name, "x-aerish-") || strings.HasPrefix(name, "x-client-cert-")
}

// plainName brings together what an application may read as the same header: many turn
// every character that is no letter or digit into "_".
func plainName(name string) string {
	return strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			return c
		}
		return '-'
	}, strings.ToLower(name))
}

// ---- The question ------------------------------------------------------------------------

// authAnswer: status is 200 (in), 401, 403, or what to tell the visitor when there was no
// useful answer.
type authAnswer struct {
	status int
	header http.Header
}

func (c *compiledExternal) ask(r *http.Request) authAnswer {
	if r.Header.Get(authLoopHeader) != "" {
		authLog(r, "the sign-in service is behind a route that asks it; give its path a route without sign-in")
		return authAnswer{status: http.StatusServiceUnavailable}
	}
	want, ok := wantedFrom(r)
	if !ok {
		return authAnswer{status: http.StatusBadRequest}
	}
	if c.url.asksHost && !fullName(r, want.host) {
		authLog(r, "$host in the address of the sign-in service needs a site with a full name, not a wildcard; write the name of the service")
		return authAnswer{status: http.StatusServiceUnavailable}
	}
	ctx, cancel := context.WithTimeout(r.Context(), c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, c.method, c.url.fill(want.value(r, false)), nil)
	if err != nil {
		authLog(r, "the address of the sign-in service does not work with this request")
		return authAnswer{status: http.StatusInternalServerError}
	}
	req.Header = c.question(r, &want)
	res, err := c.client.Do(req)
	if err != nil {
		if r.Context().Err() != nil {
			return authAnswer{status: statusClientClosed}
		}
		var withAddress *url.Error // the address may hold words of the visitor
		if errors.As(err, &withAddress) {
			err = withAddress.Err
		}
		authLog(r, "the sign-in service cannot be asked: "+err.Error())
		return authAnswer{status: http.StatusServiceUnavailable}
	}
	_, _ = io.CopyN(io.Discard, res.Body, authBodyBytes)
	_ = res.Body.Close()
	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		return authAnswer{status: http.StatusOK, header: res.Header}
	case res.StatusCode == http.StatusUnauthorized, res.StatusCode == http.StatusForbidden:
		return authAnswer{status: res.StatusCode, header: res.Header}
	}
	authLog(r, "the sign-in service answered "+http.StatusText(res.StatusCode)+", which is neither yes (2xx) nor no (401, 403)")
	return authAnswer{status: http.StatusInternalServerError}
}

// question returns the headers of the request to the service.
func (c *compiledExternal) question(r *http.Request, want *wanted) http.Header {
	h := http.Header{}
	if c.only == nil {
		h = withoutNamedHeaders(r).Header.Clone()
		for name := range h {
			if !passedOn(plainName(name)) {
				delete(h, name)
			}
		}
	}
	for _, name := range c.only {
		if v := r.Header[name]; len(v) > 0 && passedOn(plainName(name)) {
			h[name] = v
		}
	}
	removeForgedHeaders(h)
	if h["User-Agent"] == nil {
		h.Set("User-Agent", "") // or Go writes its own
	}
	h.Set("X-Original-URL", want.address())
	h.Set("X-Original-URI", want.uri)
	h.Set("X-Original-Method", r.Method)
	h.Set("X-Scheme", want.scheme)
	h.Set("X-Real-IP", want.ip)
	h.Set("X-Forwarded-For", want.ip)
	h.Set("X-Forwarded-Proto", want.scheme)
	h.Set("X-Forwarded-Host", want.server)
	h.Set("X-Forwarded-Uri", want.uri)
	h.Set("X-Forwarded-Method", r.Method)
	h.Set("X-Auth-Request-Redirect", want.localURI())
	if q := reqFrom(r.Context()); q != nil && q.id != "" {
		h.Set("X-Request-Id", q.id)
	}
	setClientCertHeaders(h, r.TLS)
	h.Set(authLoopHeader, "1")
	return h
}

// passedOn says no to what belongs to the connection or the body, to what we write
// ourselves, and to conditions: a "304 Not Modified" would be no answer to our question.
func passedOn(name string) bool {
	switch name {
	case "host", "connection", "keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization",
		"te", "trailer", "transfer-encoding", "upgrade", "content-length", "expect", "range",
		"x-original-url", "x-original-uri", "x-original-method", "x-scheme", "x-sent-from", "x-auth-request-redirect":
		return false
	}
	return !strings.HasPrefix(name, "if-")
}

// ---- The answer ---------------------------------------------------------------------------

type identityKey struct{}

// admit returns the request for the application. Whatever the visitor sent under the names
// of the identity headers is gone, also when the service said nothing about them. A
// visitor could also have such a header removed on the way with "Connection: X-User", so
// that line is worked off first.
func (c *compiledExternal) admit(r *http.Request, answer http.Header) *http.Request {
	h := withoutNamedHeaders(r).Header.Clone()
	if h == nil {
		h = http.Header{}
	}
	identity := http.Header{}
	if len(c.reserved) > 0 {
		for name := range h {
			if c.reserved[plainName(name)] {
				delete(h, name)
			}
		}
	}
	for _, name := range c.identity {
		if v := answer[name]; len(v) > 0 {
			h[name] = v
			if onlyFromWAF(name) {
				identity[name] = v
			}
		}
	}
	out := r.WithContext(context.WithValue(r.Context(), identityKey{}, identity))
	out.Header = h
	return out
}

// onlyFromWAF: removeForgedHeaders takes a header with this name away.
func onlyFromWAF(name string) bool {
	h := http.Header{name: nil}
	removeForgedHeaders(h)
	return len(h) == 0
}

// addIdentity puts the headers of the sign-in service back after removeForgedHeaders took
// away everything called X-Forwarded-..., such as X-Forwarded-User.
func addIdentity(h http.Header, r *http.Request) {
	identity, _ := r.Context().Value(identityKey{}).(http.Header)
	for name, v := range identity {
		if h[name] == nil {
			h[name] = v
		}
	}
}

// refuse answers a visitor who is not let in. challenge is the one of the basic sign-in
// when that would do as well.
func (c *compiledExternal) refuse(w http.ResponseWriter, r *http.Request, a authAnswer, challenge string) {
	cookies := a.header["Set-Cookie"]
	switch {
	case a.status == statusClientClosed:
		w.WriteHeader(statusClientClosed) // nobody reads this; it is for the log
	case a.status == http.StatusUnauthorized && c.signin != nil:
		c.sendToSignin(w, r, cookies)
	case a.status == http.StatusUnauthorized, a.status == http.StatusForbidden && challenge != "":
		for _, v := range a.header["Www-Authenticate"] {
			w.Header().Add("WWW-Authenticate", v)
		}
		if challenge != "" {
			w.Header().Add("WWW-Authenticate", challenge)
		}
		writePageKind(c.withCookies(w, cookies), r, http.StatusUnauthorized, signInNeeded)
	case a.status == http.StatusForbidden:
		writePageKind(c.withCookies(w, cookies), r, http.StatusForbidden, noAccess)
	default:
		writeGatewayError(w, r, a.status)
	}
}

func (c *compiledExternal) sendToSignin(w http.ResponseWriter, r *http.Request, cookies []string) {
	want, ok := wantedFrom(r)
	if !ok {
		writeGatewayError(w, r, http.StatusBadRequest)
		return
	}
	h := w.Header()
	for _, v := range cookies {
		h.Add("Set-Cookie", v)
	}
	h.Set("Location", c.signin.fill(want.value(r, true)))
	h.Set("Cache-Control", "no-store") // the next visitor may be signed in
	h.Set("Content-Length", "0")
	w.WriteHeader(http.StatusFound)
}

// withCookies: as with ingress-nginx a refusal carries the cookies only when asked to.
func (c *compiledExternal) withCookies(w http.ResponseWriter, cookies []string) http.ResponseWriter {
	if !c.setCookie || len(cookies) == 0 {
		return w
	}
	return &cookieWriter{ResponseWriter: w, cookies: cookies}
}

// cookieWriter adds cookies at the last moment, because our pages remove those of an origin.
type cookieWriter struct {
	http.ResponseWriter
	cookies []string
}

func (c *cookieWriter) WriteHeader(code int) {
	for _, v := range c.cookies {
		c.Header().Add("Set-Cookie", v)
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *cookieWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }

// ---- The connection ------------------------------------------------------------------------

// Two clients for all routes: connections stay in use when a reload builds the routes anew.
var (
	authClient           = newAuthClient(true)
	authClientUnverified = newAuthClient(false)
)

func newAuthClient(verify bool) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: authDefaultTime, KeepAlive: 30 * time.Second, Control: refuseOwnMachine}).DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: !verify},
			TLSHandshakeTimeout:    authDefaultTime,
			ForceAttemptHTTP2:      true,
			MaxIdleConns:           512,
			MaxIdleConnsPerHost:    originIdlePerHost,
			IdleConnTimeout:        originIdleTime,
			MaxResponseHeaderBytes: authHeaderBytes,
			DisableCompression:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// authMayDial decides which addresses may be asked. Whoever may create an Ingress writes
// the address, and the control port and other helpers trust their own machine; link-local
// and a few others are where clouds hand out credentials. Tests change it.
var authMayDial = func(ip netip.Addr) bool {
	return ip.Unmap().IsGlobalUnicast() && !inPrefixes(ip, cloudServices) && !inPrefixes(ip, noServer)
}

var errOwnMachine = errors.New("it must not be on the machine of the WAF itself or at an address of the cloud around it")

// refuseOwnMachine sees the address after the name was looked up, so no DNS answer gets
// around it.
func refuseOwnMachine(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err != nil || !authMayDial(to.Addr()) {
		return errOwnMachine
	}
	return nil
}

// ---- Log -----------------------------------------------------------------------------------

const (
	authLogPause = time.Minute
	authLogKeep  = 1000
)

var authLogged = struct {
	sync.Mutex
	at map[string]time.Time
}{at: map[string]time.Time{}}

// authLog tells the operator why nobody gets in.
func authLog(r *http.Request, reason string) {
	site := "?"
	if q := reqFrom(r.Context()); q != nil && q.site != nil {
		site = q.site.domain
	}
	logSeldom("sign-in for " + site + ": " + reason)
}

// logSeldom writes the same text at most once a minute: it may be true for every request.
func logSeldom(text string) {
	now := time.Now()
	authLogged.Lock()
	recent := now.Sub(authLogged.at[text]) < authLogPause
	if !recent {
		if len(authLogged.at) >= authLogKeep {
			clear(authLogged.at)
		}
		authLogged.at[text] = now
	}
	authLogged.Unlock()
	if !recent {
		log.Printf("[aerish-coraza] %s", text)
	}
}

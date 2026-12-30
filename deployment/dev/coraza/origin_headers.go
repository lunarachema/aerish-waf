package main

// What an origin is told about the visitor. Everything here is set by the WAF; whatever
// the visitor sent under these names is removed, so an application may rely on them.

import (
	"net/http"
	"net/http/httputil"
	"strings"
)

// rewrite prepares the request for the origin. It runs after the proxy removed the
// hop-by-hop headers, so a visitor cannot use "Connection:" to strip what is set here.
func (p *originPool) rewrite(pr *httputil.ProxyRequest) {
	in, h := pr.In, pr.Out.Header
	pr.Out.URL.RawQuery = queryToSend(in) // as sent; the proxy drops what it cannot parse
	removeForgedHeaders(h)
	addIdentity(h, in)
	if switchesToHTTP2(h) {
		removeUpgrade(h)
	}
	h.Del("Http2-Settings")
	h.Del("Expect") // our server says "100 Continue" itself, the origin would do it a second time or never
	if q := reqFrom(in.Context()); q == nil || !q.grpc {
		pr.Out.Trailer = nil // headers after the body, which no rule has seen; HTTP allows to drop them
	}
	if in.ProtoMajor >= 2 && pr.Out.Body != nil {
		pr.Out.Body = in.Body // without the wrapper that ignores Close, see attemptBody.Close
	}

	ip, id, secure := "", "", in.TLS != nil
	if q := reqFrom(in.Context()); q != nil {
		ip, id, secure = q.ipStr, q.id, secure || q.secure
	}
	if ip == "" {
		ip = peerIP(in).String() // only without a surrounding engine (tests)
	}
	if id == "" {
		id = newRequestID()
	}
	scheme := "http"
	if secure {
		scheme = "https"
	}
	h.Set("X-Forwarded-For", ip)
	h.Set("X-Real-IP", ip)
	h.Set("X-Forwarded-Proto", scheme)
	h.Set("X-Forwarded-Host", visitorHost(in.Host))
	h.Set("X-Request-Id", id)
	setClientCertHeaders(h, in.TLS)
}

// queryToSend: over HTTP/2 an address may hold a space. In HTTP/1.1 that would end the
// address, and "/?x HTTP/1.0" could pass for the whole first line of the request.
func queryToSend(r *http.Request) string { return strings.ReplaceAll(r.URL.RawQuery, " ", "%20") }

// switchesToHTTP2 finds "Upgrade: h2c". An origin that agreed would get every further
// request on this connection past the WAF.
func switchesToHTTP2(h http.Header) bool {
	for _, item := range strings.Split(strings.ToLower(strings.Join(h["Upgrade"], ",")), ",") {
		if item = strings.TrimSpace(item); strings.HasPrefix(item, "h2") || strings.HasPrefix(item, "http/") {
			return true
		}
	}
	return false
}

func removeUpgrade(h http.Header) {
	h.Del("Connection") // the proxy left only "Upgrade" in it
	h.Del("Upgrade")
}

// removeForgedHeaders deletes headers only the WAF may set. Many application servers
// read "X_Real_IP" and "X-Real-IP" as the same header, so underscores count as dashes.
func removeForgedHeaders(h http.Header) {
	for name := range h {
		n := strings.ToLower(strings.ReplaceAll(name, "_", "-"))
		switch {
		case n == "forwarded", n == "proxy", n == "x-real-ip", n == "x-request-id",
			strings.HasPrefix(n, "x-forwarded-"), strings.HasPrefix(n, "x-client-cert-"),
			// X-Aerish-Poll only says "do not count me as activity"; the Console needs it
			// when it is itself behind this WAF.
			strings.HasPrefix(n, "x-aerish-") && n != "x-aerish-poll":
			delete(h, name)
		}
	}
}

// hostHeader is the Host an origin receives. asked is the host the visitor used. Sites
// saved before origin_options existed keep the old rule: http origins get their own
// address, https origins the domain of the site.
func (p *originPool) hostHeader(o *originServer, asked string) string {
	switch strings.ToLower(strings.TrimSpace(p.options.HostHeader)) {
	case "site":
		return visitorHost(asked)
	case "origin":
		return o.addr
	}
	if o.usesTLS() && p.domain != "" {
		return p.domain
	}
	return o.addr
}

// visitorHost is the host the visitor used, port included: applications compare it with
// the Origin header, which carries the port too.
func visitorHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	end := strings.LastIndexByte(host, ']') + 1 // of an IPv6 address
	name, port, found := strings.Cut(host[end:], ":")
	name = host[:end] + strings.TrimSuffix(name, ".")
	if found && port != "" {
		return name + ":" + port
	}
	return name
}

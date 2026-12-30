package main

// Who is the visitor, and did they come over HTTPS? Headers can say anything, so they
// count only when the connection comes from a proxy that the operator listed.

import (
	"context"
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
)

// trustedProxies says whose word about the visitor is taken.
type trustedProxies struct {
	// peers may send a PROXY protocol header and, without one, forwarding headers.
	// From TRUSTED_PROXIES; unset means only this machine.
	peers []*net.IPNet
	// web are HTTP proxies (CDN, L7 load balancer) that are believed even when they come
	// through a load balancer that speaks PROXY protocol. From HTTP_TRUSTED_PROXIES;
	// the word "cloudflare" stands for the addresses of Cloudflare.
	web []*net.IPNet
}

func trustedProxiesFromEnv() trustedProxies {
	t := trustedProxies{
		peers: trustedNets("TRUSTED_PROXIES", os.Getenv("TRUSTED_PROXIES")),
		web:   trustedNets("HTTP_TRUSTED_PROXIES", os.Getenv("HTTP_TRUSTED_PROXIES")),
	}
	if len(t.peers) == 0 {
		t.peers = parseNets([]string{"127.0.0.0/8", "::1"})
	}
	return t
}

// trustedNets parses a comma-separated list and warns about what is dangerous in it.
func trustedNets(name, list string) []*net.IPNet {
	var out []*net.IPNet
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.EqualFold(item, "cloudflare") {
			out = append(out, parseNets(cloudflareRanges)...)
			continue
		}
		nets := parseNets([]string{item})
		if len(nets) == 0 {
			log.Printf("[aerish-coraza] %s: %q is not an address or network and is ignored", name, item)
			continue
		}
		ones, bits := nets[0].Mask.Size()
		if bits-ones > 16 && !nets[0].IP.IsLoopback() {
			log.Printf("[aerish-coraza] %s: every machine in %s can choose its own client address; list only your load balancers", name, item)
		}
		out = append(out, nets...)
	}
	return out
}

// visitor returns the visitor's address and whether they used HTTPS.
func (t trustedProxies) visitor(r *http.Request) (ip net.IP, secure bool) {
	peer := peerIP(r)
	if !t.sent(r) {
		return peer, r.TLS != nil
	}
	return t.forwardedFor(r.Header, peer), r.TLS != nil || saysHTTPS(r.Header)
}

// sent: does r come from a listed proxy, which is believed when it names the visitor?
func (t trustedProxies) sent(r *http.Request) bool {
	peer := peerIP(r)
	return matchNet(t.web, peer) || !cameByProxyHeader(r) && matchNet(t.peers, peer)
}

// saysHTTPS reads what the sender claims about the visitor. Ask only for listed proxies.
func saysHTTPS(h http.Header) bool {
	return strings.EqualFold(lastListItem(h.Values("X-Forwarded-Proto")), "https")
}

// forwardedFor walks X-Forwarded-For from the nearest hop outwards and stops at the first
// address that is not a listed proxy: everything left of it was written by the visitor.
// An entry that is no address ends the walk at the last proxy that is known.
func (t trustedProxies) forwardedFor(h http.Header, peer net.IP) net.IP {
	lines := h.Values("X-Forwarded-For")
	if len(lines) == 0 {
		if ip := addrIP(h.Get("X-Real-IP")); ip != nil {
			return ip
		}
		return peer
	}
	nearest := peer
	hops := strings.Split(strings.Join(lines, ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		ip := addrIP(hops[i])
		if ip == nil {
			return nearest
		}
		nearest = ip
		if !matchNet(t.peers, ip) && !matchNet(t.web, ip) {
			return ip
		}
	}
	return nearest
}

func lastListItem(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	line := lines[len(lines)-1]
	return strings.TrimSpace(line[strings.LastIndexByte(line, ',')+1:])
}

// addrIP reads "1.2.3.4", "1.2.3.4:80", "2001:db8::1" and "[2001:db8::1]:443".
func addrIP(s string) net.IP {
	s = strings.TrimSpace(s)
	if ip := net.ParseIP(s); ip != nil {
		return ip
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return net.ParseIP(host)
	}
	return net.ParseIP(strings.Trim(s, "[]"))
}

func peerIP(r *http.Request) net.IP { return addrIP(r.RemoteAddr) }

// ---- The connection behind a request -------------------------------------------

type connKey struct{}

// withConn is the ConnContext of the public servers.
func withConn(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, connKey{}, c)
}

// cameByProxyHeader reports whether r.RemoteAddr was announced with PROXY protocol. It
// is then the visitor (or the visitor's own HTTP proxy), not our load balancer.
func cameByProxyHeader(r *http.Request) bool {
	c, _ := r.Context().Value(connKey{}).(net.Conn)
	if t, ok := c.(*tls.Conn); ok {
		c = t.NetConn()
	}
	p, ok := c.(*proxyConn)
	return ok && p.announced()
}

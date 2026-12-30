package main

// Addresses at which a cloud answers its own servers, with access keys and passwords. Nobody
// outside may be led there: not a visitor by the origin of a site, and not our own questions to
// a sign-in service or a provider of keys, whose addresses may come from an Ingress.

import (
	"context"
	"errors"

	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"
)

// cloudServices: the Console has the same list (lib/cloud-addresses.js).
var cloudServices = []netip.Prefix{
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"), // link-local, almost every cloud
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("100.100.100.200/32"), netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("fd00:ec2::/112"), netip.MustParsePrefix("fd20:ce::254/128"), netip.MustParsePrefix("64:ff9b::a9fe:0/112"),
}

// noServer are addresses that belong to nobody.
var noServer = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("240.0.0.0/4")}

func inPrefixes(ip netip.Addr, list []netip.Prefix) bool {
	ip = ip.Unmap().WithZone("")
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(ip) })
}

var errCloudService = errors.New("this address belongs to the cloud around the server, which hands out access keys there; if it really is your application, add it to ALLOWED_PRIVATE_ORIGINS")

// allowedOrigins are the exceptions of the owner, as the Console reads them: names, *.names,
// addresses and ranges.
type allowedOrigins struct {
	names []string
	nets  []netip.Prefix
}

func allowedOriginsFromEnv() (a allowedOrigins) {
	for _, word := range strings.FieldsFunc(strings.ToLower(os.Getenv("ALLOWED_PRIVATE_ORIGINS")), func(r rune) bool { return r == ',' || r <= ' ' }) {
		if ip, err := netip.ParseAddr(word); err == nil {
			a.nets = append(a.nets, netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()))
		} else if p, err := netip.ParsePrefix(word); err == nil {
			a.nets = append(a.nets, p.Masked())
		} else if strings.Contains(word, "/") {
			logSeldom("ALLOWED_PRIVATE_ORIGINS: " + word + " is not an address, range or name and allows nothing")
		} else {
			a.names = append(a.names, strings.TrimSuffix(word, "."))
		}
	}
	return a
}

func (a allowedOrigins) name(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return slices.ContainsFunc(a.names, func(n string) bool {
		return n == host || strings.HasPrefix(n, "*.") && strings.HasSuffix(host, n[1:])
	})
}

// refuse sees the address after the name was looked up: a name can lead there later, long
// after somebody checked it.
func (a allowedOrigins) refuse(_, address string, _ syscall.RawConn) error {
	to, err := netip.ParseAddrPort(address)
	if err == nil && inPrefixes(to.Addr(), cloudServices) && !inPrefixes(to.Addr(), a.nets) {
		return errCloudService
	}
	return nil
}

// originDial connects to origins, but never to the services of a cloud.
func originDial(timeout time.Duration) func(ctx context.Context, network, address string) (net.Conn, error) {
	allowed := allowedOriginsFromEnv()
	free := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	guarded := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: allowed.refuse}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if host, _, err := net.SplitHostPort(address); err == nil && allowed.name(host) {
			return lastOriginNames.dial(ctx, free, network, address)
		}
		return lastOriginNames.dial(ctx, guarded, network, address)
	}
}

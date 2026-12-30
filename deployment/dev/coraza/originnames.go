package main

// Origins with a name. When the name server does not answer, the address that worked last goes
// on being used for some minutes: otherwise a site would be gone although its application runs.
// An answer counts, also the one that there is no such name: the old address may already
// belong to another application.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	nameHeld     = 10 * time.Minute // from the first question without an answer
	nameAskAgain = 5 * time.Second  // until then nobody waits for the name server again
	namePatience = 2 * time.Second  // for the answer, when there is an old address
	mostNames    = 10000            // they come from the settings, so there are only a few
)

type originNames struct {
	mu    sync.Mutex
	known map[string]*originName
}

type originName struct {
	ip      string    // of the last connection
	failing time.Time // since when there is no answer; zero = there is one
	asked   time.Time // the last question without an answer
}

var lastOriginNames = &originNames{known: map[string]*originName{}}

// last returns the address that worked last. pause: a question just now had no answer.
func (n *originNames) last(host string) (ip string, pause bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	k := n.known[host]
	if k == nil {
		return "", false
	}
	now := time.Now()
	if !k.failing.IsZero() && now.Sub(k.failing) > nameHeld {
		return "", false
	}
	return k.ip, !k.failing.IsZero() && now.Sub(k.asked) < nameAskAgain
}

func (n *originNames) answered(host string, conn net.Conn) {
	to, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.known) >= mostNames {
		clear(n.known)
	}
	n.known[host] = &originName{ip: to.Addr().String()}
}

func (n *originNames) silent(host string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if k := n.known[host]; k != nil {
		if k.asked = time.Now(); k.failing.IsZero() {
			k.failing = k.asked
		}
	}
}

func (n *originNames) forget(host string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.known, host)
}

// nobodyKnows asks for the longer names once more. A short name such as shop or shop.ns.svc is
// looked up with each domain of the search list and then as it is, and only the last answer is
// told: "no such name" from the DNS outside, while the one of the cluster cannot answer.
func nobodyKnows(ctx context.Context, host string) bool {
	if strings.HasSuffix(host, ".") {
		return true
	}
	for _, domain := range searchDomains() {
		_, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host+"."+domain+".")
		var problem *net.DNSError
		if err == nil || !errors.As(err, &problem) || !problem.IsNotFound {
			return false
		}
	}
	return true
}

var resolvConf = "/etc/resolv.conf"

// searchDomains: the last line counts, and a resolver takes no more than some domains.
func searchDomains() (domains []string) {
	text, err := os.ReadFile(resolvConf)
	if err != nil {
		return nil
	}
	for line := range strings.Lines(string(text)) {
		if words := strings.Fields(line); len(words) > 1 && (words[0] == "search" || words[0] == "domain") {
			domains = words[1:min(len(words), 33)]
		}
	}
	for i, d := range domains {
		domains[i] = strings.Trim(d, ".")
	}
	return slices.DeleteFunc(domains, func(d string) bool { return d == "" })
}

// dial connects like d. An old address goes through d as well, with all its checks.
func (n *originNames) dial(ctx context.Context, d *net.Dialer, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if _, noName := netip.ParseAddr(host); err != nil || noName == nil {
		return d.DialContext(ctx, network, address)
	}
	ip, pause := n.last(host)
	if pause {
		return d.DialContext(ctx, network, net.JoinHostPort(ip, port))
	}
	var found atomic.Bool // the name has an address, whether that answers or not
	ask := *d
	ask.Control = func(network, address string, c syscall.RawConn) error {
		found.Store(true)
		if d.Control == nil {
			return nil
		}
		return d.Control(network, address, c)
	}
	asking, stop := context.WithCancel(ctx)
	defer stop()
	if ip != "" {
		defer time.AfterFunc(namePatience, func() {
			if !found.Load() {
				stop()
			}
		}).Stop()
	}
	conn, err := ask.DialContext(asking, network, address)
	if err == nil {
		n.answered(host, conn)
		return conn, nil
	}
	var problem *net.DNSError
	if errors.As(err, &problem) && problem.IsNotFound && (ip == "" || nobodyKnows(asking, host)) {
		n.forget(host)
		return nil, err
	}
	if ip == "" || found.Load() || ctx.Err() != nil {
		return nil, err
	}
	n.silent(host)
	logSeldom("The name server does not say where " + host + " is, so its last address " + ip + " is used for up to 10 minutes: " + err.Error())
	return d.DialContext(ctx, network, net.JoinHostPort(ip, port))
}

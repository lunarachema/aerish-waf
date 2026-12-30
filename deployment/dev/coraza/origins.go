package main

// The origin servers of one site and who gets the next request. When an origin counts as
// down and how it comes back is in origin_health.go.
//
// "Down" is a preference, never a refusal: when no better origin is left, a request is
// still tried on one that is down. So a site with a single origin never answers 502 from
// memory. There is one limit: while no origin even answers the attempt to connect, only
// originTries visitors at a time wait for that. The others hear at once to come back later.

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// originTries is how many requests at a time may wait for origins that do not answer the
// attempt to connect.
const originTries = 8

// originHealthCheck is a site's health_check. With a path the origin is asked with a GET
// that must answer 2xx or 3xx. Without one, only origins that are down are checked, by
// opening a TCP connection.
type originHealthCheck struct {
	Path     string `json:"path"`
	Interval int    `json:"interval"` // seconds
	// EjectErrors takes an origin out for a while when it mostly answers 5xx and the others do
	// not. Missing = true, for a route = as the site.
	EjectErrors *bool `json:"eject_errors"`
}

type originServer struct {
	scheme string // http | https | h2c (HTTP/2 without TLS) | h2 (HTTP/2 over TLS)
	addr   string // host or host:port
	weight int
	backup bool   // used only while every primary is down
	mark   string // stands for it in the cookie of a visitor (sticky.go); guarded by originPool.mu

	originState // guarded by originPool.mu
}

func (o *originServer) usesTLS() bool   { return o.scheme == "https" || o.scheme == "h2" }
func (o *originServer) onlyHTTP2() bool { return o.scheme == "h2c" || o.scheme == "h2" }

// urlScheme is what net/http calls it.
func (o *originServer) urlScheme() string {
	if o.usesTLS() {
		return "https"
	}
	return "http"
}

// dialAddr is the address with an explicit port.
func (o *originServer) dialAddr() string {
	if _, _, err := net.SplitHostPort(o.addr); err == nil {
		return o.addr
	}
	port := "80"
	if o.usesTLS() {
		port = "443"
	}
	return net.JoinHostPort(strings.Trim(o.addr, "[]"), port)
}

type originPool struct {
	domain    string
	origins   []*originServer
	options   originOptions
	transport *http.Transport // for http and https
	patient   *http.Transport // for plain questions to https origins (upstream.go)
	http2     *http.Transport // for h2c and h2

	patientUsed atomic.Int32

	responseTimeout time.Duration // 0 = wait for ever
	checkPath       string
	ejectErrors     bool
	sticky          bool
	markedWith      string // the secret behind the marks of the origins; guarded by mu
	originTimes

	mu        sync.Mutex
	startOnce sync.Once
	stopOnce  sync.Once
	stop      chan struct{}
	wake      chan struct{} // the next check is due earlier than planned
}

// newOriginPool builds the pool of a site. It starts nothing: checks begin with the first
// request or status question, so a configuration can be compiled just to validate it.
func newOriginPool(s site) (*originPool, error) {
	domain := strings.ToLower(strings.TrimSpace(s.Domain))
	transport, err := originTransport(domain, s.OriginOptions)
	if err != nil {
		return nil, err
	}
	p := &originPool{
		domain: domain, options: s.OriginOptions, transport: transport, patient: patientOnly(transport), http2: http2Only(transport),
		responseTimeout: s.OriginOptions.responseTimeout(),
		checkPath:       strings.TrimSpace(s.HealthCheck.Path),
		ejectErrors:     s.HealthCheck.EjectErrors == nil || *s.HealthCheck.EjectErrors,
		sticky:          s.Sticky.on(),
		originTimes:     defaultOriginTimes,
		stop:            make(chan struct{}),
		wake:            make(chan struct{}, 1),
	}
	if p.checkPath != "" && !strings.HasPrefix(p.checkPath, "/") {
		p.checkPath = "/" + p.checkPath
	}
	if s.HealthCheck.Interval > 0 {
		p.interval = time.Duration(s.HealthCheck.Interval) * time.Second
	}
	primaries := 0
	for _, entry := range s.Origins {
		o, err := newOriginServer(entry)
		if err != nil {
			return nil, err
		}
		if o == nil {
			continue
		}
		if !o.backup {
			primaries++
		}
		p.origins = append(p.origins, o)
	}
	if len(p.origins) == 0 {
		return nil, fmt.Errorf("site %s has no usable origins", s.Domain)
	}
	if primaries == 0 {
		for _, o := range p.origins {
			o.backup = false // a backup for nothing is an ordinary origin
		}
	}
	return p, nil
}

const maxOriginWeight = 1 << 30 // so that sums of shares never overflow

// newOriginServer reads one entry of origins[]; nil when it has no address.
func newOriginServer(entry origin) (*originServer, error) {
	scheme := strings.ToLower(strings.TrimSpace(entry.Scheme))
	if scheme == "" {
		scheme = "http"
	}
	switch scheme {
	case "http", "https", "h2c", "h2":
	default:
		return nil, fmt.Errorf("origin scheme %q is not http or https, nor h2c or h2 (HTTP/2 without and with TLS)", entry.Scheme)
	}
	addr := strings.TrimSpace(entry.Addr)
	if addr == "" {
		addr = strings.TrimSpace(entry.Host)
		if addr != "" && entry.Port != "" {
			addr = net.JoinHostPort(strings.Trim(addr, "[]"), entry.Port)
		}
	}
	if addr == "" {
		return nil, nil
	}
	u, err := url.Parse(scheme + "://" + addr)
	if err != nil {
		return nil, err
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("origin address %q has no host", addr)
	}
	return &originServer{scheme: scheme, addr: u.Host, weight: min(max(entry.Weight, 1), maxOriginWeight), backup: entry.IsBackup, originState: originState{since: time.Now()}}, nil
}

func (p *originPool) transportFor(o *originServer) *http.Transport {
	if o.onlyHTTP2() {
		return p.http2
	}
	return p.transport
}

// ---- Choosing ----------------------------------------------------------------

// visit is one request on its way through a pool.
type visit struct {
	visitor  net.IP
	marks    []string        // from his cookie, when the pool is sticky
	secret   string          // behind the marks
	tried    []*originServer // in this order
	received int             // origins that may have got the request
	bound    bool            // the visitor's cookie chose the origin
	waiting  bool            // the origin was down when it was chosen, and v counts in its trying
	trial    bool            // this attempt decides whether the origin comes back
}

// pick returns the origin for the next attempt, leaving out those already tried for this
// request; nil when there is none worth trying. Order: the one the visitor is bound to when
// it is up, primaries that are up, backups that are up, then the least bad of those that are
// down.
func (p *originPool) pick(v *visit) *originServer {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.sticky {
		p.mark(v.secret)
	}
	o := p.boundTo(v)
	v.bound = o != nil
	if o == nil {
		o = p.nextUp(false, v.tried, now)
	}
	if o == nil {
		o = p.nextUp(true, v.tried, now)
	}
	if o == nil {
		o = p.leastBad(v.tried)
	}
	v.waiting, v.trial = false, false
	if o != nil && o.down {
		v.waiting, v.trial = true, o.trialDue(now)
		if v.trial {
			o.trialAt = now.Add(p.trialTime()) // the next one, if this one tells nothing
		}
		o.trying++
	}
	return o
}

// nextUp is one step of smooth weighted round robin (as in nginx) over the origins of one
// tier that are up: shares follow the weights and are spread evenly over time. An origin
// whose trial is due counts as up for one request at a time.
func (p *originPool) nextUp(backup bool, tried []*originServer, now time.Time) *originServer {
	var best *originServer
	total := 0
	for _, o := range p.origins {
		if o.backup != backup || o.down && !o.trialDue(now) || originListed(tried, o) {
			continue
		}
		share := o.weight * p.warmth(o, now)
		total += share
		o.turn += share
		if best == nil || o.turn > best.turn {
			best = o
		}
	}
	if best != nil {
		best.turn -= total
	}
	return best
}

// leastBad chooses among origins that are down: first who answers at least something, last
// who does not even answer the attempt to connect, and among equals the one that has been
// failing for the longest time without a new attempt.
func (p *originPool) leastBad(tried []*originServer) *originServer {
	var last *originServer
	trying := 0
	for _, o := range p.origins {
		if o.away {
			trying += o.trying
		}
		if !originListed(tried, o) && (last == nil || o.badness() < last.badness() || o.badness() == last.badness() && o.failedAt.Before(last.failedAt)) {
			last = o
		}
	}
	// Such an attempt takes the whole connect_timeout. One is enough for a request.
	if last != nil && last.away && (len(tried) > 0 || trying >= originTries) {
		return nil
	}
	return last
}

func originListed(list []*originServer, o *originServer) bool {
	for _, x := range list {
		if x == o {
			return true
		}
	}
	return false
}

func (p *originPool) start() { p.startOnce.Do(func() { go p.watch() }) }

// close ends the checks and drops idle connections. Requests still running finish.
func (p *originPool) close() {
	p.stopOnce.Do(func() { close(p.stop) })
	p.transport.CloseIdleConnections()
	p.patient.CloseIdleConnections()
	p.http2.CloseIdleConnections()
}

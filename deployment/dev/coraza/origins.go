package main

// The origin servers of one site: who gets the next request, and who is known to be down.
//
// An origin goes down only for faults that are its own: it cannot be connected to (at
// once), or it fails several times in a row to answer. "Down" is a preference, never a
// refusal: when no better origin is left, a request is still tried on one that is down.
// So a site with a single origin never answers 502 from memory.

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	originCheckInterval = 15 * time.Second // default of health_check.interval
	originCheckTimeout  = 10 * time.Second
	// originMaxFaults unanswered requests in a row take an origin out. More than one,
	// because a visitor may have found a single URL that makes the application crash.
	originMaxFaults = 3
	// originMaxCheckFaults failed health checks in a row take an origin out.
	originMaxCheckFaults = 2
)

// originHealthCheck is a site's health_check. With a path the origin is asked with a GET
// that must answer 2xx or 3xx. Without one, only origins that are down are checked, by
// opening a TCP connection.
type originHealthCheck struct {
	Path     string `json:"path"`
	Interval int    `json:"interval"` // seconds
}

type originServer struct {
	scheme string // http | https | h2c (HTTP/2 without TLS) | h2 (HTTP/2 over TLS)
	addr   string // host or host:port
	weight int
	backup bool // used only while every primary is down

	// Guarded by originPool.mu.
	turn        int // smooth weighted round robin: the highest turn goes next
	faults      int // unanswered requests in a row
	checkFaults int // failed health checks in a row
	down        bool
	since       time.Time // when down last changed
	failedAt    time.Time
	lastError   string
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
	http2     *http.Transport // for h2c and h2

	responseTimeout time.Duration // 0 = wait for ever
	checkPath       string
	checkInterval   time.Duration

	mu        sync.Mutex
	startOnce sync.Once
	stopOnce  sync.Once
	stop      chan struct{}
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
		domain: domain, options: s.OriginOptions, transport: transport, http2: http2Only(transport),
		responseTimeout: s.OriginOptions.responseTimeout(),
		checkPath:       strings.TrimSpace(s.HealthCheck.Path),
		checkInterval:   originCheckInterval,
		stop:            make(chan struct{}),
	}
	if p.checkPath != "" && !strings.HasPrefix(p.checkPath, "/") {
		p.checkPath = "/" + p.checkPath
	}
	if s.HealthCheck.Interval > 0 {
		p.checkInterval = time.Duration(s.HealthCheck.Interval) * time.Second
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
	return &originServer{scheme: scheme, addr: u.Host, weight: max(entry.Weight, 1), backup: entry.IsBackup, since: time.Now()}, nil
}

func (p *originPool) transportFor(o *originServer) *http.Transport {
	if o.onlyHTTP2() {
		return p.http2
	}
	return p.transport
}

// ---- Choosing ----------------------------------------------------------------

// pick returns the origin for the next attempt, leaving out those already tried for this
// request; nil when all were tried. Order: primaries that are up, backups that are up,
// then the one that has been failing for the longest time without a new attempt.
func (p *originPool) pick(tried []*originServer) *originServer {
	p.mu.Lock()
	defer p.mu.Unlock()
	if o := p.nextUp(false, tried); o != nil {
		return o
	}
	if o := p.nextUp(true, tried); o != nil {
		return o
	}
	var last *originServer
	for _, o := range p.origins {
		if !originListed(tried, o) && (last == nil || o.failedAt.Before(last.failedAt)) {
			last = o
		}
	}
	return last
}

// nextUp is one step of smooth weighted round robin (as in nginx) over the origins of one
// tier that are up: shares follow the weights and are spread evenly over time.
func (p *originPool) nextUp(backup bool, tried []*originServer) *originServer {
	var best *originServer
	total := 0
	for _, o := range p.origins {
		if o.backup != backup || o.down || originListed(tried, o) {
			continue
		}
		total += o.weight
		o.turn += o.weight
		if best == nil || o.turn > best.turn {
			best = o
		}
	}
	if best != nil {
		best.turn -= total
	}
	return best
}

func originListed(list []*originServer, o *originServer) bool {
	for _, x := range list {
		if x == o {
			return true
		}
	}
	return false
}

// ---- Health ------------------------------------------------------------------

// answered notes that o answered a visitor, with whatever status. When the owner set a
// health check path, only that check may bring an origin back.
func (p *originPool) answered(o *originServer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	o.faults = 0
	if o.down && p.checkPath == "" {
		p.setDown(o, false)
	}
}

// failed notes a fault of o. unreachable means that no connection was possible.
func (p *originPool) failed(o *originServer, unreachable bool, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	o.faults++
	o.failedAt = time.Now()
	o.lastError = originErrorText(err)
	switch {
	case o.down:
	case unreachable || o.faults >= originMaxFaults:
		p.setDown(o, true)
	case o.faults == 1:
		log.Printf("[aerish-coraza] origin %s of %s did not answer a request: %s", o.addr, p.domain, o.lastError)
	}
}

// checked notes the result of a background check.
func (p *originPool) checked(o *originServer, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err == nil {
		o.faults, o.checkFaults = 0, 0
		if o.down {
			p.setDown(o, false)
		}
		return
	}
	o.checkFaults++
	o.lastError = originErrorText(err)
	if !o.down && o.checkFaults >= originMaxCheckFaults {
		o.failedAt = time.Now()
		p.setDown(o, true)
	}
}

// setDown changes the state of o and logs it. Needs mu.
func (p *originPool) setDown(o *originServer, down bool) {
	before := time.Since(o.since)
	o.down, o.since, o.turn = down, time.Now(), 0
	if down {
		log.Printf("[aerish-coraza] origin %s of %s is down: %s", o.addr, p.domain, o.lastError)
		return
	}
	o.lastError = ""
	log.Printf("[aerish-coraza] origin %s of %s is up again after %s", o.addr, p.domain, before.Round(time.Second))
}

// originErrorText keeps an error short: some of them quote what the origin sent.
func originErrorText(err error) string {
	s := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, err.Error())
	if len(s) > 200 {
		s = strings.ToValidUTF8(s[:200], "")
	}
	return s
}

func (p *originPool) start() { p.startOnce.Do(func() { go p.watch() }) }

// watch checks origins in the background until the pool is closed.
func (p *originPool) watch() {
	tick := time.NewTicker(p.checkInterval)
	defer tick.Stop()
	for {
		p.checkAll()
		select {
		case <-p.stop:
			return
		case <-tick.C:
		}
	}
}

func (p *originPool) checkAll() {
	var wg sync.WaitGroup
	for _, o := range p.origins {
		if p.checkPath == "" && !p.isDown(o) {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			p.checked(o, p.check(o))
		}()
	}
	wg.Wait()
}

func (p *originPool) isDown(o *originServer) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return o.down
}

func (p *originPool) check(o *originServer) error {
	ctx, cancel := context.WithTimeout(context.Background(), min(originCheckTimeout, p.checkInterval))
	defer cancel()
	if p.checkPath == "" {
		c, err := (&net.Dialer{}).DialContext(ctx, "tcp", o.dialAddr())
		if err != nil {
			return err
		}
		return c.Close()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.urlScheme()+"://"+o.addr+p.checkPath, nil)
	if err != nil {
		return err
	}
	req.Host = p.hostHeader(o, p.domain)
	req.Header.Set("User-Agent", "Aerish-WAF-Health-Check")
	res, err := p.transportFor(o).RoundTrip(req)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 399 {
		return fmt.Errorf("health check %s answered %d", p.checkPath, res.StatusCode)
	}
	return nil
}

func (p *originPool) health() []originHealth {
	p.start()
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]originHealth, 0, len(p.origins))
	for _, o := range p.origins {
		h := originHealth{
			Domain: p.domain, Origin: o.scheme + "://" + o.addr, Healthy: !o.down, Backup: o.backup,
			Since: o.since.UTC().Format(time.RFC3339),
		}
		if o.down {
			h.LastError = o.lastError
		}
		out = append(out, h)
	}
	return out
}

// close ends the checks and drops idle connections. Requests still running finish.
func (p *originPool) close() {
	p.stopOnce.Do(func() { close(p.stop) })
	p.transport.CloseIdleConnections()
	p.http2.CloseIdleConnections()
}

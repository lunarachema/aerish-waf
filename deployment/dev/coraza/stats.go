package main

// Counters of finished requests: per site and minute for stats-*.jsonl, and since start
// for /metrics. Counting one request takes two short locks and allocates nothing.

import (
	"log"
	"sync"
	"time"
)

// maxStatSites bounds memory. Requests of further sites are counted under "".
const maxStatSites = 5000

// Upper bounds in milliseconds; one more bucket holds everything slower.
var (
	latencyBounds = [9]int64{5, 10, 25, 50, 100, 250, 500, 1000, 2500}
	wafBounds     = [9]int64{1, 2, 5, 10, 25, 50, 100, 250, 500}
)

// outcome is what the counters need to know about a finished request.
type outcome struct {
	action   string
	threat   string
	status   int
	bytesIn  int64
	bytesOut int64
	latency  time.Duration // without waiting for the visitor (telemetry.go)
	origin   time.Duration // time at the origin; 0 = never got there
	first    time.Duration // until the origin's answer started
	waf      time.Duration // the rest: our own work
}

type histogram struct {
	buckets [10]int64 // each request is in exactly one bucket
	sum     time.Duration
}

func (h *histogram) add(d time.Duration, bounds *[9]int64) {
	h.sum += d
	for i, ms := range bounds {
		if d <= time.Duration(ms)*time.Millisecond {
			h.buckets[i]++
			return
		}
	}
	h.buckets[len(bounds)]++
}

type trafficCount struct {
	requests, blocked, detected, challenged, allowed, redirect int64

	maintenance       int64    // answered with the maintenance page; in no class, since it is no error
	class             [6]int64 // by first digit of the status; 1 = WebSocket, 0 = none
	bytesIn, bytesOut int64
	latency           histogram
	latencyMax        time.Duration
	origin            time.Duration
}

func (c *trafficCount) add(o *outcome) {
	c.requests++
	switch o.action {
	case "blocked":
		c.blocked++
	case "detected":
		c.detected++
	case "challenged":
		c.challenged++
	case "redirect":
		c.redirect++
	case "maintenance":
		c.maintenance++
	default:
		c.allowed++
	}
	if o.action == "maintenance" {
		// Alarms about errors have to stay quiet while the owner works.
	} else if class := o.status / 100; class >= 1 && class <= 5 {
		c.class[class]++
	} else {
		c.class[0]++
	}
	c.bytesIn += o.bytesIn
	c.bytesOut += o.bytesOut
	c.latency.add(o.latency, &latencyBounds)
	c.latencyMax = max(c.latencyMax, o.latency)
	c.origin += o.origin
}

// siteTraffic holds the counters of one site.
type siteTraffic struct {
	mu       sync.Mutex
	minute   int64 // unix minute that current belongs to
	current  trafficCount
	finished []minuteCount // earlier minutes that are not written yet
	total    trafficCount  // since start
}

type minuteCount struct {
	minute int64
	count  trafficCount
}

type threatAction struct{ threat, action string }

type trafficStats struct {
	now   func() time.Time
	mu    sync.RWMutex
	sites map[string]*siteTraffic

	sharedMu    sync.Mutex // the fields below, for all sites together
	waf         histogram
	originFirst histogram
	threats     map[threatAction]int64
}

func newTrafficStats() *trafficStats {
	return &trafficStats{now: time.Now, sites: map[string]*siteTraffic{}, threats: map[threatAction]int64{}}
}

func (t *trafficStats) site(domain string) *siteTraffic {
	t.mu.RLock()
	s := t.sites[domain]
	t.mu.RUnlock()
	if s != nil {
		return s
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if domain != "" && t.sites[domain] == nil && len(t.sites) >= maxStatSites {
		if t.sites[""] == nil {
			log.Printf("[aerish-coraza] statistics: more than %d sites, the others are counted together", maxStatSites)
		}
		domain = ""
	}
	if t.sites[domain] == nil {
		t.sites[domain] = &siteTraffic{}
	}
	return t.sites[domain]
}

// add counts one request. domain is the site's own name; "" = the asked name is no site.
func (t *trafficStats) add(domain string, o *outcome) {
	minute := t.now().Unix() / 60
	s := t.site(domain)
	s.mu.Lock()
	if s.minute != minute {
		s.finishMinute()
		s.minute = minute
	}
	s.current.add(o)
	s.total.add(o)
	s.mu.Unlock()

	t.sharedMu.Lock()
	defer t.sharedMu.Unlock()
	t.waf.add(o.waf, &wafBounds)
	if o.origin > 0 {
		t.originFirst.add(o.first, &latencyBounds)
	}
	if isAttackAction(o.action) {
		t.countThreat(threatAction{o.threat, o.action})
	}
}

// message counts what was found in a message of a WebSocket. Only the connection is a request.
func (t *trafficStats) message(threat string) {
	t.sharedMu.Lock()
	defer t.sharedMu.Unlock()
	t.countThreat(threatAction{threat, "detected"})
}

// countThreat keeps the number of metric labels bounded: threat names come from the
// engine and from rule tags, and nobody guarantees how many a rule file invents.
func (t *trafficStats) countThreat(key threatAction) {
	const maxThreats = 200
	if _, known := t.threats[key]; !known && len(t.threats) >= maxThreats {
		key.threat = "other"
	}
	t.threats[key]++
}

func (s *siteTraffic) finishMinute() {
	if s.current.requests > 0 {
		s.finished = append(s.finished, minuteCount{s.minute, s.current})
		s.current = trafficCount{}
	}
}

// minuteStats is one line of stats-*.jsonl. After a restart, or with several engines in
// one folder, a site has more than one line for the same minute: readers add them up.
type minuteStats struct {
	Time       string    `json:"t"` // RFC 3339, start of the minute, UTC
	Node       string    `json:"node"`
	Host       string    `json:"host"`
	Requests   int64     `json:"requests"`
	Blocked    int64     `json:"blocked"`
	Detected   int64     `json:"detected"`
	Challenged int64     `json:"challenged"`
	Maintained int64     `json:"maintenance"` // in none of the four below
	S2xx       int64     `json:"s2xx"`
	S3xx       int64     `json:"s3xx"`
	S4xx       int64     `json:"s4xx"`
	S5xx       int64     `json:"s5xx"`
	BytesIn    int64     `json:"bytes_in"`
	BytesOut   int64     `json:"bytes_out"`
	LatMsSum   int64     `json:"lat_ms_sum"`
	LatMsMax   int64     `json:"lat_ms_max"`
	UpMsSum    int64     `json:"up_ms_sum"`
	LatHist    [10]int64 `json:"lat_hist"`
}

// takeMinutes returns the lines of all finished minutes and forgets them; with all, also
// the running minute (shutdown).
func (t *trafficStats) takeMinutes(node string, all bool) []minuteStats {
	nowMinute := t.now().Unix() / 60
	t.mu.RLock()
	defer t.mu.RUnlock()
	var out []minuteStats
	for domain, s := range t.sites {
		s.mu.Lock()
		if all || s.minute < nowMinute {
			s.finishMinute()
		}
		finished := s.finished
		s.finished = nil
		s.mu.Unlock()
		for _, m := range finished {
			out = append(out, m.line(node, domain))
		}
	}
	return out
}

func (m *minuteCount) line(node, domain string) minuteStats {
	c := &m.count
	return minuteStats{
		Time: time.Unix(m.minute*60, 0).UTC().Format(time.RFC3339), Node: node, Host: domain,
		Requests: c.requests, Blocked: c.blocked, Detected: c.detected, Challenged: c.challenged, Maintained: c.maintenance,
		S2xx: c.class[2], S3xx: c.class[3], S4xx: c.class[4], S5xx: c.class[5],
		BytesIn: c.bytesIn, BytesOut: c.bytesOut,
		LatMsSum: roundMs(c.latency.sum), LatMsMax: roundMs(c.latencyMax), UpMsSum: roundMs(c.origin),
		LatHist: c.latency.buckets,
	}
}

func roundMs(d time.Duration) int64 { return d.Round(time.Millisecond).Milliseconds() }

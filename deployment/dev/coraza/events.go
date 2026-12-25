package main

// The record of a finished request and where it goes: the local security log
// (securitylog.go), the counters (stats.go) and ClickHouse (clickhouse.go). Reporting is
// best effort and never delays or fails a request.

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"os"
	"sync"
	"time"
)

// wafEvent is one request. The JSON names are the columns of aerish.waf_events. Its
// columns query and matched_data stay empty: addresses carry passwords and session
// tokens, and those must reach no log and no database.
type wafEvent struct {
	EventTime     string `json:"event_time"` // UTC, set when the request is finished
	RequestID     string `json:"request_id"`
	TenantID      string `json:"tenant_id"`
	ApplicationID string `json:"application_id"`
	Host          string `json:"host"`
	Method        string `json:"method"`
	Path          string `json:"path"`
	ClientIP      string `json:"client_ip"`
	Country       string `json:"client_country"`
	UserAgent     string `json:"user_agent"`
	// Action tells attacks (blocked, detected) from challenged, redirect and allowed.
	Action        string `json:"action"`
	Threat        string `json:"threat"`
	RuleID        string `json:"rule_id"`
	Severity      string `json:"severity"`
	StatusCode    uint16 `json:"status_code"`
	WafNode       string `json:"waf_node"`
	Origin        string `json:"origin"`
	RequestTimeMs uint32 `json:"request_time_ms"`
	WafTimeMs     uint32 `json:"waf_time_ms"`
	// MatchedVars ("942100 ARGS:q") goes to the security log only; there is no such column.
	MatchedVars string `json:"-"`
	Detail      string `json:"-"` // what a gate refused, in our own words; security log only
}

// chTimeLayout is DateTime64(3) as text. ClickHouse reads it in its own time zone, which
// is UTC in every setup we ship.
const chTimeLayout = "2006-01-02 15:04:05.000"

type emitter struct {
	security *securityAudit
	stats    *trafficStats
	rows     *chSink // aerish.waf_events; nil = no ClickHouse
	chError  string  // why ClickHouse is off although CLICKHOUSE_URL is set
	node     string
	tenant   string
	app      string

	starting sync.Once
	stopping sync.Once
	stop     chan struct{}
	done     chan struct{}
}

// chBufferBytes is the memory for rows waiting while ClickHouse is away, about 60,000
// events by default.
func chBufferBytes() int { return envAtLeastOne("CLICKHOUSE_BUFFER_MB", 32) << 20 }

func newEmitter() *emitter {
	e := &emitter{
		node:     env("WAF_NODE", "coraza-"+shortHost()),
		tenant:   env("TENANT_ID", "demo"),
		app:      env("APPLICATION_ID", "demo-app"),
		security: newSecurityAudit(),
		stats:    newTrafficStats(),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	target, err := chTargetFromEnv()
	if err != nil {
		e.chError = err.Error()
		log.Printf("[aerish-coraza] events are not shipped: %v", err)
	}
	e.rows = newCHSink(target, "waf_events", chBufferBytes())
	return e
}

// emit reports one request to the security log and to ClickHouse.
func (e *emitter) emit(ev wafEvent) {
	ev.TenantID, ev.ApplicationID, ev.WafNode = e.tenant, e.app, e.node
	if ev.RequestID == "" {
		ev.RequestID = newRequestID()
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}
	if ev.Threat == "" {
		ev.Threat = "none"
	}
	e.security.write(ev)
	if e.rows != nil {
		e.rows.add(jsonLine(chEvent(ev)), isAttackAction(ev.Action))
	}
}

// chEvent prepares the row. Dashboards count every row with a threat as an attack, so
// browser checks, redirects and bypassed paths carry "none". Paths are cleaned as in the
// security log. Long fields are cut: rows wait in memory while the database is away.
func chEvent(ev wafEvent) wafEvent {
	if ev.EventTime == "" {
		ev.EventTime = time.Now().UTC().Format(chTimeLayout)
	}
	if !isAttackAction(ev.Action) {
		ev.Threat = "none"
	}
	ev.Host = logText(ev.Host, maxAuditHost)
	ev.Method = logText(ev.Method, maxAuditWord)
	ev.Path = auditPath(ev.Path)
	ev.UserAgent = cutText(ev.UserAgent, 512)
	return ev
}

// run starts the background work. close ends it.
func (e *emitter) run() {
	e.rows.start()
	e.starting.Do(func() {
		e.security.start()
		go e.everySecond()
	})
}

func (e *emitter) everySecond() {
	defer close(e.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-e.stop:
			return
		case <-ticker.C:
			e.security.tick()
			e.security.writeStats(e.stats.takeMinutes(e.node, false))
		}
	}
}

// close writes everything that is still in memory, waiting at most limit for ClickHouse.
// Call it when the listeners are down and all requests are finished.
func (e *emitter) close(limit time.Duration) {
	e.run()
	e.stopping.Do(func() {
		close(e.stop)
		<-e.done
		e.security.writeStats(e.stats.takeMinutes(e.node, true))
		e.security.close()
	})
	e.rows.close(limit)
}

func newRequestID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "coraza"
	}
	return hex.EncodeToString(b)
}

func shortHost() string {
	h, _ := os.Hostname()
	if h == "" {
		return "node"
	}
	return h
}

package main

// GET /metrics on the control port: Prometheus text format, prefix aerish_. Counters run
// since the start of this process. Labels are bounded: site names come from sites.json
// (at most maxStatSites, everything else is site=""), never from requests.

import (
	"bufio"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// metricWriter writes one metric after the other. The name of a metric and its label
// names are ours; label values are escaped.
type metricWriter struct {
	w    *bufio.Writer
	name string
}

func (m *metricWriter) metric(name, kind, help string) {
	m.name = "aerish_" + name
	_, _ = m.w.WriteString("# HELP " + m.name + " " + help + "\n# TYPE " + m.name + " " + kind + "\n")
}

var labelEscapes = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// add writes one line. labels are names and values in turn.
func (m *metricWriter) add(value float64, labels ...string) { m.addTo("", value, labels...) }

func (m *metricWriter) addTo(suffix string, value float64, labels ...string) {
	_, _ = m.w.WriteString(m.name + suffix)
	for i := 0; i+1 < len(labels); i += 2 {
		start := ","
		if i == 0 {
			start = "{"
		}
		_, _ = m.w.WriteString(start + labels[i] + `="` + labelEscapes.Replace(labels[i+1]) + `"`)
	}
	if len(labels) > 0 {
		_ = m.w.WriteByte('}')
	}
	_, _ = m.w.WriteString(" " + strconv.FormatFloat(value, 'g', -1, 64) + "\n")
}

// histogram writes buckets as Prometheus wants them: each one includes the faster ones.
func (m *metricWriter) histogram(h *histogram, bounds *[9]int64, labels ...string) {
	sum := int64(0)
	for i, n := range h.buckets {
		limit := "+Inf"
		if i < len(bounds) {
			limit = strconv.FormatFloat(float64(bounds[i])/1000, 'g', -1, 64)
		}
		sum += n
		m.addTo("_bucket", float64(sum), append(slices.Clone(labels), "le", limit)...)
	}
	m.addTo("_sum", h.sum.Seconds(), labels...)
	m.addTo("_count", float64(sum), labels...)
}

func boolMetric(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func (e *engine) writeMetrics(w io.Writer) {
	m := &metricWriter{w: bufio.NewWriter(w)}
	defer m.w.Flush()
	e.writeEngineMetrics(m)
	writeCPUMetrics(m)
	e.events.stats.writeMetrics(m)
	e.capacity.writeMetrics(m)
	e.conns.writeMetrics(m)
	e.sockets.writeMetrics(m)
	writeMemoryMetrics(m)
	e.writeOriginMetrics(m)
	packedBytes.writeMetrics(m)
	e.builder.answers.writeMetrics(m)
	e.writeJWTMetrics(m)
	e.sharedLimits().writeMetrics(m)
	e.writeSinkMetrics(m)
}

func (e *engine) writeEngineMetrics(m *metricWriter) {
	m.metric("build_info", "gauge", "Version of the engine and its rules; always 1.")
	m.add(1, "version", engineVersion(), "crs_version", crsVersion())
	m.metric("start_time_seconds", "gauge", "When this process started, unix time.")
	m.add(float64(e.startedAt.Unix()))
	m.metric("draining", "gauge", "1 while the engine shuts down.")
	m.add(boolMetric(e.draining.Load()))

	rt := e.current.Load()
	m.metric("sites", "gauge", "Sites being served.")
	m.add(float64(rt.count))
	m.metric("waf_engines", "gauge", "Sets of compiled rules. Sites with the same policy and switches share one; each needs several megabytes.")
	m.add(float64(rt.wafCount))
	m.metric("site_errors", "gauge", "Sites or aliases that are not served as configured.")
	m.add(float64(len(rt.problems)))
	m.metric("sites_unserved", "gauge", "Configured sites that visitors cannot open, because their settings do not work.")
	m.add(float64(rt.unserved))
	m.metric("requests_running", "gauge", "Requests that are open at the moment, WebSockets included.")
	running := int64(0)
	for _, sh := range rt.handlers {
		running += max(0, sh.refs.Load()-1) // one of them is the routing table itself
	}
	m.add(float64(running))
	m.metric("engine_override", "gauge", "1 for the mode that ENGINE_OVERRIDE forces on every site. DetectionOnly and Off: no attack is blocked.")
	for _, mode := range overrides {
		m.add(boolMetric(e.engineOverride == mode), "mode", mode)
	}
	patches := virtualPatches.status()
	m.metric("virtual_patches", "gauge", "Rules from aerish-vpatch.conf in use.")
	m.add(float64(len(patches.Rules)))
	m.metric("virtual_patches_ok", "gauge", "0 when aerish-vpatch.conf is missing or its last version does not work.")
	m.add(boolMetric(patches.LastError == ""))
	m.metric("config_ok", "gauge", "0 when the last sites.json could not be read.")
	m.add(boolMetric(*e.loadError.Load() == ""))
	if rt.loaded {
		m.metric("config_loaded_time_seconds", "gauge", "When the settings in use were loaded, unix time.")
		m.add(float64(rt.loadedAt.Unix()))
	}
	m.metric("certificate_expiry_time_seconds", "gauge", "When the certificate of a site ends, unix time.")
	for _, sh := range rt.handlers {
		if end, ok := e.certs.expiry(sh.domain); ok {
			m.add(float64(end.Unix()), "site", sh.domain)
		}
	}
}

// writeCPUMetrics says what the engine costs, also where nothing else measures its container.
func writeCPUMetrics(m *metricWriter) {
	var used syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &used) != nil {
		return
	}
	m.metric("cpu_seconds_total", "counter", "Time of processors that this engine has used.")
	m.add(time.Duration(used.Utime.Nano() + used.Stime.Nano()).Seconds())
}

func (e *engine) writeOriginMetrics(m *metricWriter) {
	m.metric("origin_up", "gauge", "1 when an origin server is used, 0 while it is considered down.")
	type key struct{ site, origin string }
	var order []key
	up, outs := map[key]bool{}, map[key][downCauses]int64{}
	for _, o := range e.originHealth() {
		// Several routes of a site may lead to the same server, and a series must be unique.
		k := key{o.Domain, o.Origin}
		healthy, known := up[k]
		if !known {
			order = append(order, k)
		}
		up[k] = o.Healthy && (healthy || !known)
		sum := outs[k]
		for i, n := range o.outs {
			sum[i] += n
		}
		outs[k] = sum
	}
	for _, k := range order {
		m.add(boolMetric(up[k]), "site", k.site, "origin", k.origin)
	}
	m.metric("origin_ejections_total", "counter", "How often an origin server was taken out: unreachable, silent, errors (mostly 5xx) or check (health check page).")
	for _, k := range order {
		for i, n := range outs[k] {
			if n > 0 {
				m.add(float64(n), "site", k.site, "origin", k.origin, "reason", causeNames[i])
			}
		}
	}
}

func (e *engine) writeSinkMetrics(m *metricWriter) {
	sinks := []struct {
		name    string
		state   sinkStatus
		written int64
	}{
		{"security_log", e.events.security.status(), e.events.security.writtenEvents()},
		{"clickhouse_events", e.events.rows.status(), e.events.rows.writtenRows()},
	}
	m.metric("sink_enabled", "gauge", "1 when events are written to this place.")
	for _, s := range sinks {
		m.add(boolMetric(s.state.Enabled), "sink", s.name)
	}
	m.metric("sink_ok", "gauge", "0 after an error, until writing works again.")
	for _, s := range sinks {
		m.add(boolMetric(s.state.LastError == ""), "sink", s.name)
	}
	m.metric("sink_queued", "gauge", "Events that wait to be written.")
	for _, s := range sinks {
		m.add(float64(s.state.Queued), "sink", s.name)
	}
	m.metric("sink_written_total", "counter", "Events written.")
	for _, s := range sinks {
		m.add(float64(s.written), "sink", s.name)
	}
	m.metric("sink_dropped_total", "counter", "Events lost.")
	for _, s := range sinks {
		m.add(float64(s.state.Dropped), "sink", s.name)
	}
}

// writeMetrics works on a copy, so a slow reader never holds up a request.
func (t *trafficStats) writeMetrics(m *metricWriter) {
	totals := t.totals()
	sites := slices.Sorted(maps.Keys(totals))

	m.metric("requests_total", "counter", "Finished requests; site is empty for names that belong to no site.")
	for _, site := range sites {
		c := totals[site]
		for _, a := range []struct {
			action string
			n      int64
		}{{"allowed", c.allowed}, {"blocked", c.blocked}, {"detected", c.detected}, {"challenged", c.challenged}, {"redirect", c.redirect}, {"maintenance", c.maintenance}} {
			if a.n > 0 {
				m.add(float64(a.n), "site", site, "action", a.action)
			}
		}
	}
	m.metric("responses_total", "counter", "Finished requests by class of the status code, without maintenance pages.")
	for _, site := range sites {
		for class, n := range totals[site].class {
			if n > 0 {
				m.add(float64(n), "site", site, "class", [6]string{"none", "1xx", "2xx", "3xx", "4xx", "5xx"}[class])
			}
		}
	}
	m.metric("received_bytes_total", "counter", "Bodies received from visitors.")
	for _, site := range sites {
		m.add(float64(totals[site].bytesIn), "site", site)
	}
	m.metric("sent_bytes_total", "counter", "Bodies sent to visitors.")
	for _, site := range sites {
		m.add(float64(totals[site].bytesOut), "site", site)
	}
	m.metric("request_duration_seconds", "histogram", "Time per request without waiting for the visitor.")
	for _, site := range sites {
		m.histogram(&totals[site].latency, &latencyBounds, "site", site)
	}

	waf, originFirst, threats := t.shared()
	m.metric("waf_duration_seconds", "histogram", "Time per request that the engine itself needed.")
	m.histogram(&waf, &wafBounds)
	m.metric("origin_first_byte_seconds", "histogram", "Time until the answer of the origin started.")
	m.histogram(&originFirst, &latencyBounds)
	m.metric("attacks_total", "counter", "Blocked and detected requests by kind.")
	keys := slices.SortedFunc(maps.Keys(threats), func(a, b threatAction) int {
		return strings.Compare(a.threat+" "+a.action, b.threat+" "+b.action)
	})
	for _, k := range keys {
		m.add(float64(threats[k]), "threat", k.threat, "action", k.action)
	}
}

func (t *trafficStats) totals() map[string]*trafficCount {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string]*trafficCount, len(t.sites))
	for domain, s := range t.sites {
		s.mu.Lock()
		total := s.total
		s.mu.Unlock()
		out[domain] = &total
	}
	return out
}

func (t *trafficStats) shared() (waf, originFirst histogram, threats map[threatAction]int64) {
	t.sharedMu.Lock()
	defer t.sharedMu.Unlock()
	return t.waf, t.originFirst, maps.Clone(t.threats)
}

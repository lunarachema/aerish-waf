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
	e.events.stats.writeMetrics(m)
	e.writeOriginMetrics(m)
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
	m.metric("site_errors", "gauge", "Sites or aliases that are not served as configured.")
	m.add(float64(len(rt.problems)))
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

func (e *engine) writeOriginMetrics(m *metricWriter) {
	m.metric("origin_up", "gauge", "1 when an origin server is used, 0 while it is considered down.")
	for _, o := range e.originHealth() {
		m.add(boolMetric(o.Healthy), "site", o.Domain, "origin", o.Origin)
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
		{"clickhouse_latency", e.latency.rows.status(), e.latency.rows.writtenRows()},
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
		}{{"allowed", c.allowed}, {"blocked", c.blocked}, {"detected", c.detected}, {"challenged", c.challenged}, {"redirect", c.redirect}} {
			if a.n > 0 {
				m.add(float64(a.n), "site", site, "action", a.action)
			}
		}
	}
	m.metric("responses_total", "counter", "Finished requests by class of the status code.")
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

package main

// maintenance: the owner works on an application and visitors get a page that says so,
// with 503 and the time to come back, so that search engines and monitoring wait. It costs
// nothing: it is decided before the limits and the inspection.
//
// Addresses in allow_ips and access_rules.trusted_ips open the site as usual, to try it out
// before the others; they stay inspected. Certificates are still renewed (the ACME path is
// answered before a site is looked at) and /healthz still says how the application is.

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

type maintenanceCfg struct {
	Enabled bool `json:"enabled"`
	// Until ends it by itself (RFC 3339); empty = until somebody switches it off.
	Until    string   `json:"until"`
	Message  string   `json:"message"` // plain text in place of ours
	AllowIPs []string `json:"allow_ips"`
}

const (
	maxMaintenanceMessage = 300 // characters
	maintenanceRetry      = 600 // seconds, when nobody knows how long it takes
)

type maintenance struct {
	until   time.Time // zero = open end
	message string
	allow   *cidrSet
}

// compileMaintenance returns nil when it is off.
func compileMaintenance(c maintenanceCfg, report reportFunc) *maintenance {
	m := &maintenance{message: strings.TrimSpace(c.Message), allow: newCIDRSet(parseNetsWith(c.AllowIPs, "maintenance.allow_ips", report))}
	if text := []rune(m.message); len(text) > maxMaintenanceMessage {
		m.message = string(text[:maxMaintenanceMessage])
		report("maintenance.message", "Longer than "+strconv.Itoa(maxMaintenanceMessage)+" characters, the rest is cut off.")
	}
	if until := strings.TrimSpace(c.Until); until != "" {
		var err error
		if m.until, err = time.Parse(time.RFC3339, until); err != nil {
			report("maintenance.until", "Not a time like 2026-12-30T02:00:00Z: "+until+". The maintenance lasts until it is switched off.")
		} else if c.Enabled && !time.Now().Before(m.until) {
			report("maintenance.until", "This time is over, so the site is open.")
		}
	}
	if !c.Enabled {
		return nil
	}
	return m
}

// closes reports whether the visitor gets the page. The clock is asked every time, so the
// end needs no reload.
func (m *maintenance) closes(r *http.Request, q *reqInfo) bool {
	if m == nil || !m.until.IsZero() && !time.Now().Before(m.until) || r.URL.Path == "/healthz" {
		return false
	}
	return !m.allow.contains(q.ip) && !q.site.policy.trusts(q.ip)
}

var maintenancePage = pageKind{"maintenance",
	pageText{"Sedang dalam pemeliharaan", "Situs ini sedang diperbarui dan akan segera kembali.", "Silakan coba lagi nanti."},
	pageText{"Under maintenance", "This site is being worked on and will be back soon.", "Please try again later."}}

func (m *maintenance) serve(w http.ResponseWriter, r *http.Request) {
	wait := maintenanceRetry
	if !m.until.IsZero() {
		wait = max(1, int(time.Until(m.until).Seconds())+1)
	}
	w.Header().Set("Retry-After", strconv.Itoa(wait))
	page := maintenancePage
	if m.message != "" {
		page.id.message, page.en.message = m.message, m.message
	}
	writePageUntil(w, r, http.StatusServiceUnavailable, page, m.until)
}

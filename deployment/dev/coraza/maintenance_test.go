package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// maintenanceLab serves sites to visitors whose address a trusted proxy reports.
func maintenanceLab(t *testing.T, sites ...site) *originLab {
	t.Setenv("HTTP_TRUSTED_PROXIES", "127.0.0.1")
	return startOriginLab(t, sites...)
}

func (l *originLab) from(ip, method, host, path string, headers ...string) (int, string, http.Header) {
	l.t.Helper()
	return l.do(method, host, path, nil, append(headers, "X-Forwarded-For", ip, "User-Agent", "Mozilla/5.0")...)
}

const htmlAccept = "text/html,*/*"

func TestMaintenancePage(t *testing.T) {
	var asked atomic.Int32
	o := []origin{testOrigin(t, func(w http.ResponseWriter, r *http.Request) { asked.Add(1); answer("ok")(w, r) })}
	end := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	lab := maintenanceLab(t,
		site{Domain: "open.test", Origins: o, Maintenance: maintenanceCfg{Until: end.Format(time.RFC3339), Message: "x"}},
		site{Domain: "a.test", Origins: o, Maintenance: maintenanceCfg{Enabled: true}},
		site{Domain: "b.test", Origins: o, Maintenance: maintenanceCfg{Enabled: true, Until: end.Format(time.RFC3339), Message: `Pindah ke <server> baru & lebih cepat`}},
		site{Domain: "over.test", Origins: o, Maintenance: maintenanceCfg{Enabled: true, Until: "2020-01-01T00:00:00Z"}})
	for _, host := range []string{"open.test", "over.test"} {
		if s, _, _ := lab.from("203.0.113.5", "GET", host, "/"); s != 200 {
			t.Errorf("%s: %d", host, s)
		}
	}
	asked.Store(0)
	for lang, words := range map[string]string{"id": "Sedang dalam pemeliharaan", "en-US": "Under maintenance"} {
		s, body, h := lab.from("203.0.113.5", "GET", "a.test", "/", "Accept", htmlAccept, "Accept-Language", lang)
		if s != 503 || h.Get("Retry-After") != "600" || h.Get("Cache-Control") != "no-store" || !strings.Contains(body, words) || strings.Contains(body, `id="until"`) {
			t.Errorf("%s: %d %v\n%s", lang, s, h, body)
		}
	}
	s, body, h := lab.from("203.0.113.5", "GET", "b.test", "/", "Accept", htmlAccept, "Accept-Language", "en")
	if wait, _ := strconv.Atoi(h.Get("Retry-After")); s != 503 || wait < 7100 || wait > 7201 {
		t.Errorf("%d, Retry-After %q", s, h.Get("Retry-After"))
	}
	for _, want := range []string{"Pindah ke &lt;server&gt; baru &amp; lebih cepat", `datetime="` + end.Format(time.RFC3339) + `"`, end.Format("2006-01-02 15:04") + " UTC"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q in\n%s", want, body)
		}
	}
	var program struct{ Error, Message, Until, Reference string }
	if s, body, _ = lab.from("203.0.113.5", "POST", "b.test", "/api", "Accept", "application/json"); s != 503 || json.Unmarshal([]byte(body), &program) != nil ||
		program.Error != "maintenance" || program.Until != end.Format(time.RFC3339) || program.Reference == "" || !strings.Contains(program.Message, "<server>") {
		t.Errorf("program: %d %s", s, body)
	}
	if asked.Load() != 0 {
		t.Errorf("the application got %d requests", asked.Load())
	}
}

// The owner tries the site before he opens it, and is protected like everybody else.
func TestMaintenanceLetsTestersThrough(t *testing.T) {
	lab := maintenanceLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Origins: []origin{testOrigin(t, answer("ok"))},
		AccessRules: accessRules{TrustedIPs: []string{"198.51.100.7"}, BlockIPs: []string{"192.0.2.9"}},
		RateLimit:   rateLimitCfg{Enabled: true, Rate: 1000},
		Maintenance: maintenanceCfg{Enabled: true, AllowIPs: []string{"192.0.2.0/24"}}})
	const attack = "/?id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--%20-"
	for _, c := range []struct {
		ip, path string
		want     int
	}{
		{"203.0.113.5", "/", 503}, {"203.0.113.5", attack, 503}, {"192.0.2.5", "/", 200}, {"198.51.100.7", "/", 200},
		{"192.0.2.5", attack, 403}, {"198.51.100.7", attack, 403}, {"192.0.2.9", "/", 403},
		{"203.0.113.5", "/healthz", 200}, {"203.0.113.5", "/healthz/x", 503}, {"203.0.113.5", "//healthz", 503},
	} {
		if s, _, _ := lab.from(c.ip, "GET", "a.test", c.path); s != c.want {
			t.Errorf("%s %s: %d, want %d", c.ip, c.path, s, c.want)
		}
	}
}

// A certificate that ends during the work would be the next failure.
func TestMaintenanceKeepsCertificateValidation(t *testing.T) {
	webroot := t.TempDir()
	t.Setenv("ACME_WEBROOT", webroot)
	dir := filepath.Join(webroot, acmeChallengePrefix)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeFileNow(t, filepath.Join(dir, "token"), "token.key")
	lab := maintenanceLab(t, site{Domain: "a.test", Origins: []origin{closedOrigin(t)}, Maintenance: maintenanceCfg{Enabled: true}})
	if s, body, _ := lab.from("203.0.113.5", "GET", "a.test", acmeChallengePrefix+"token"); s != 200 || body != "token.key" {
		t.Errorf("%d %q", s, body)
	}
	if s, body, _ := lab.from("203.0.113.5", "GET", "unknown.test", "/healthz"); s != 200 || !strings.HasPrefix(body, "ok") {
		t.Errorf("health of the engine: %d %q", s, body)
	}
}

// The end comes by the clock, not with the next reload.
func TestMaintenanceEndsByItself(t *testing.T) {
	lab := maintenanceLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok"))}, Maintenance: maintenanceCfg{Enabled: true, Until: time.Now().Add(time.Hour).Format(time.RFC3339)}})
	if s := lab.get("a.test", "/"); s != 503 {
		t.Fatalf("before: %d", s)
	}
	lab.e.siteFor("a.test").maintenance.until = time.Now()
	if s := lab.get("a.test", "/"); s != 200 {
		t.Errorf("after: %d", s)
	}
}

// Alarms about errors stay quiet, and the page is no attack.
func TestMaintenanceIsCountedApart(t *testing.T) {
	lab := maintenanceLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok"))}, Maintenance: maintenanceCfg{Enabled: true}})
	for range 3 {
		lab.get("a.test", "/")
	}
	var b strings.Builder
	lab.e.writeMetrics(&b)
	if text := b.String(); !strings.Contains(text, `aerish_requests_total{site="a.test",action="maintenance"} 3`) || strings.Contains(text, `class="5xx"`) || strings.Contains(text, `threat="maintenance"`) {
		t.Errorf("metrics:\n%s", text)
	}
	lines := lab.e.events.stats.takeMinutes("n", true)
	if len(lines) != 1 || lines[0].Requests != 3 || lines[0].Maintained != 3 || lines[0].S5xx != 0 {
		t.Errorf("%+v", lines)
	}
}

func TestMaintenanceSettingsAreChecked(t *testing.T) {
	c := maintenanceCfg{Enabled: true, Until: "tomorrow", Message: strings.Repeat("ä", 400), AllowIPs: []string{"office"}}
	var fields []string
	for _, w := range gateWarnings(site{Domain: "a.test", Maintenance: c}) {
		fields = append(fields, w.Field)
	}
	if got := strings.Join(fields, " "); got != "maintenance.allow_ips maintenance.message maintenance.until" {
		t.Errorf("reported: %s", got)
	}
	m := compileMaintenance(c, ignoreReport)
	if m == nil || !m.until.IsZero() || len([]rune(m.message)) != 300 {
		t.Errorf("%+v", m) // a time nobody understands must not open the site
	}
}

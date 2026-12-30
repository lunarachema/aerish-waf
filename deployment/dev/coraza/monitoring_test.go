package main

// The alert rules and the dashboard in deployment/monitoring against the numbers this engine
// really gives: a metric that gets another name would otherwise leave an alert that never fires
// and a panel that stays empty, and nobody would notice.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"text/template"
	"time"

	"github.com/goccy/go-yaml"
)

const monitoringFolder = "../../monitoring"

type alertRule struct {
	Alert       string
	Expr        string
	For         string
	Labels      map[string]string
	Annotations map[string]string
}

func readMonitoring(t *testing.T, name string, into any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(monitoringFolder, name))
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasSuffix(name, ".json") {
		err = json.Unmarshal(b, into)
	} else {
		err = yaml.UnmarshalWithOptions(b, into, yaml.Strict())
	}
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

func alertRules(t *testing.T) (rules []alertRule) {
	var file struct {
		Groups []struct {
			Name  string
			Rules []alertRule
		}
	}
	readMonitoring(t, "alerts.yaml", &file)
	for _, g := range file.Groups {
		rules = append(rules, g.Rules...)
	}
	return rules
}

type dashboard struct {
	Templating struct {
		List []struct{ Name, Type, Definition, AllValue string }
	}
	Panels []panel
}

type panel struct {
	Title, Type string
	GridPos     struct{ X, Y, W, H int }
	Targets     []struct{ Expr, LegendFormat string }
	FieldConfig struct{ Defaults struct{ Unit string } }
}

// realMetrics is /metrics of an engine at two moments, with visitors in between. Everything
// that is only written when it is in use is in use.
func realMetrics(t *testing.T) (before, after string) {
	system := cgroupFolder // a computer without a container has no limit
	cgroupFolder = t.TempDir()
	t.Cleanup(func() { cgroupFolder = system })
	if err := os.WriteFile(filepath.Join(cgroupFolder, "memory.max"), []byte("8589934592\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	jwksLocal(t, 50*time.Millisecond, 10*time.Millisecond)
	keys := newKeyServer(t, keysOf("p256"))
	good := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/broken":
			w.WriteHeader(500)
		case strings.HasPrefix(r.URL.Path, "/a/"):
			w.Header().Set("Content-Type", "text/css")
			w.Header().Set("Cache-Control", "public, max-age=600")
			_, _ = io.WriteString(w, longText)
		default:
			_, _ = io.WriteString(w, "halo")
		}
	})
	sites := []site{
		{Domain: "a.test", Mode: "block", Policy: "basic", Origins: []origin{good}, Cache: caching("/a/"), Compression: compressionCfg{Enabled: true}},
		{Domain: "b.test", Mode: "monitor", Policy: "basic", Origins: []origin{good, closedOrigin(t)}},
		{Domain: "c.test", Origins: []origin{closedOrigin(t)}},
		{Domain: "d.test", Origins: []origin{good}, ApiSecurity: apiSecurityCfg{JWT: jwtCfg{Mode: "block", JWKSURL: keys.URL}}},
	}
	certs := t.TempDir()
	t.Setenv("CERTS_DIR", certs)
	cert, key := newTestCA(t).issue(t, false, "a.test", "a.test")
	storeCert(t, certs, "a.test", cert, key)
	lab := startOriginLab(t, sites...)
	t.Cleanup(func() { lab.e.close(); lab.e.jwks.work.Wait() })
	health := newRedisHealth(100 * time.Millisecond)

	visit := func() {
		for _, path := range []string{"/", "/broken", "/a/x.css", "/a/x.css", "/?q=1%27+OR+1%3D1--+-"} {
			for range 3 {
				lab.do("GET", "a.test", path, nil, "Accept-Encoding", "gzip")
				lab.get("b.test", path)
			}
		}
		for range 3 {
			lab.get("c.test", "/")
			lab.get("d.test", "/")
			lab.get("nobody.test", "/")
		}
		health.done(time.Now(), 3*time.Millisecond, nil)
	}
	read := func() string {
		var b strings.Builder
		_, text := lab.control("GET", "/metrics", "", "")
		b.WriteString(text)
		m := &metricWriter{w: bufio.NewWriter(&b)}
		health.writeMetrics(m)
		_ = m.w.Flush()
		return b.String()
	}
	visit()
	waitFor(t, "the server that is away", func() bool {
		lab.get("b.test", "/")
		return strings.Contains(read(), "aerish_origin_ejections_total{site=\"b.test\"")
	})
	before = read()
	visit()
	return before, read()
}

// realSeries gives the names in /metrics with the labels Prometheus adds, of two engines.
func realSeries(t *testing.T, texts ...string) (db promDB) {
	known := map[string]*promSeries{}
	for i, text := range texts {
		for line := range strings.Lines(text) {
			if strings.HasPrefix(line, "#") {
				continue
			}
			l, number, ok := promLabels(line)
			v, err := strconv.ParseFloat(number, 64)
			if !ok || err != nil {
				t.Fatalf("cannot read %q", line)
			}
			for _, instance := range []string{"10.42.0.5:18081", "10.42.0.6:18081"} {
				l := l.without()
				l["job"], l["instance"] = "aerish-waf", instance
				s := known[l.String()]
				if s == nil {
					s = &promSeries{labels: l}
					known[l.String()] = s
					db = append(db, s)
				}
				s.points = append(s.points, promPoint{float64(i) * 60, v})
			}
		}
	}
	for _, instance := range []string{"10.42.0.5:18081", "10.42.0.6:18081"} {
		db = append(db, &promSeries{labelSet{"__name__": "up", "job": "aerish-waf", "instance": instance}, []promPoint{{0, 1}, {60, 1}}})
	}
	return db
}

// strangers names what an expression asks for and /metrics does not have: metrics, labels, and
// values of labels that are ours (class="5xx").
func (db promDB) strangers(e *promExpr) (list []string) {
	labels := func(e *promExpr) map[string]bool {
		out := map[string]bool{}
		e.walk(func(e *promExpr) {
			for _, s := range db.selected(&promExpr{kind: "select", name: e.name}) {
				for l := range s.labels {
					out[l] = true
				}
			}
		})
		return out
	}
	e.walk(func(part *promExpr) {
		known := labels(part)
		if part.kind == "select" && len(known) == 0 {
			list = append(list, "metric "+part.name)
			return
		}
		for _, name := range slices.Concat(part.by, part.on) {
			if !known[name] {
				list = append(list, fmt.Sprintf("label %s in by() or on() of %s", name, part.name))
			}
		}
		for _, m := range part.matchers {
			values := []string{m.value}
			if m.re != nil {
				values = strings.Split(m.value, "|")
			}
			for _, v := range values {
				one := promMatcher{label: m.label, op: "=~", re: regexp.MustCompile("^(?:" + v + ")$")}
				if !known[m.label] || len(db.selected(&promExpr{name: part.name, matchers: []promMatcher{one}})) == 0 {
					list = append(list, fmt.Sprintf("%s{%s=%q}", part.name, m.label, v))
				}
			}
		}
	})
	return list
}

// Functions of Prometheus for texts; how they round is not what is tested here.
var alertText = template.FuncMap{
	"humanize":           func(v float64) string { return fmt.Sprintf("%.4g", v) },
	"humanizePercentage": func(v float64) string { return fmt.Sprintf("%.4g%%", v*100) },
	"humanizeDuration":   func(v float64) string { return (time.Duration(v*1000) * time.Millisecond).String() },
}

func (r alertRule) texts(s promSample) (map[string]string, error) {
	out := map[string]string{}
	for name, text := range r.Annotations {
		t, err := template.New(name).Funcs(alertText).Option("missingkey=error").Parse(`{{ $labels := .Labels }}{{ $value := .Value }}` + text)
		if err != nil {
			return nil, err
		}
		var b strings.Builder
		if err := t.Execute(&b, map[string]any{"Labels": map[string]string(s.labels), "Value": s.value}); err != nil {
			return nil, err
		}
		out[name] = b.String()
	}
	return out, nil
}

func TestMonitoringAsksForWhatIsThere(t *testing.T) {
	before, after := realMetrics(t)
	db := realSeries(t, before, after)
	names := map[string]bool{}
	for _, r := range alertRules(t) {
		if names[r.Alert] {
			t.Errorf("%s is there twice", r.Alert)
		}
		names[r.Alert] = true
		e, err := readPromQL(r.Expr)
		if err != nil {
			t.Fatal(err)
		}
		if missing := db.strangers(e); missing != nil {
			t.Errorf("%s asks for what /metrics does not have: %q", r.Alert, missing)
		}
		if _, err := db.eval(r.Expr, time.Minute); err != nil {
			t.Errorf("%s: %v", r.Alert, err)
		}
		if s := r.Labels["severity"]; s != "critical" && s != "warning" {
			t.Errorf("%s: severity %q", r.Alert, s)
		}
		if what := r.Annotations["description"]; r.Annotations["summary"] == "" || !strings.Contains(what, "What to do: ") || !strings.HasPrefix(r.Alert, "Aerish") {
			t.Errorf("%s does not say what it means and what to do", r.Alert)
		}
	}

	var d dashboard
	readMonitoring(t, "grafana-aerish.json", &d)
	variables := strings.NewReplacer("$__rate_interval", "4m", "$job", ".+", "$instance", ".+", "$site", ".*")
	for _, v := range d.Templating.List {
		if v.Type != "query" {
			continue
		}
		m := regexp.MustCompile(`^label_values\((.*), (\w+)\)$`).FindStringSubmatch(v.Definition)
		if m == nil {
			t.Fatalf("variable %s: %s", v.Name, v.Definition)
		}
		e, err := readPromQL(variables.Replace(m[1]))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(db.selected(e), func(s *promSeries) bool { return s.labels[m[2]] != "" }) {
			t.Errorf("the variable %s stays empty", v.Name)
		}
	}
	type cell struct{ x, y int }
	taken := map[cell]string{}
	for _, p := range d.Panels {
		for x := range p.GridPos.W {
			for y := range p.GridPos.H {
				c := cell{p.GridPos.X + x, p.GridPos.Y + y}
				if taken[c] != "" || c.x >= 24 {
					t.Fatalf("%q lies on %q", p.Title, taken[c])
				}
				taken[c] = p.Title
			}
		}
		if p.Type == "row" {
			continue
		}
		// With two engines every line has a name of its own, and a single number is one.
		lines := map[string]bool{}
		for _, q := range p.Targets {
			e, err := readPromQL(variables.Replace(q.Expr))
			if err != nil {
				t.Fatalf("%s: %v", p.Title, err)
			}
			if missing := db.strangers(e); missing != nil {
				t.Errorf("%q asks for what /metrics does not have: %q", p.Title, missing)
			}
			// What an error or an attack would bring is not there in good times.
			got, err := db.eval(strings.TrimSuffix(variables.Replace(q.Expr), " > 0"), time.Minute)
			if err != nil || len(got) == 0 {
				t.Errorf("%q shows nothing: %v", p.Title, err)
			}
			if p.Type == "stat" && len(got) != 1 {
				t.Errorf("%q shows %d numbers", p.Title, len(got))
			}
			for _, s := range got {
				name := regexp.MustCompile(`{{(\w+)}}`).ReplaceAllStringFunc(q.LegendFormat, func(m string) string {
					if s.labels[strings.Trim(m, "{}")] == "" {
						t.Errorf("%q: %s has no %s", p.Title, s.labels, m)
					}
					return s.labels[strings.Trim(m, "{}")]
				})
				if lines[name] {
					t.Errorf("%q shows %q twice when there are two engines", p.Title, name)
				}
				lines[name] = true
				if p.FieldConfig.Defaults.Unit == "percentunit" && !(s.value >= 0 && s.value <= 1) {
					t.Errorf("%q: a share of %g", p.Title, s.value)
				}
			}
		}
	}
	for title, want := range map[string]string{"Engines": "2", "Servers of applications away": "2", "Sites that cannot be opened": "0"} {
		i := slices.IndexFunc(d.Panels, func(p panel) bool { return p.Title == title })
		if got, _ := db.eval(variables.Replace(d.Panels[i].Targets[0].Expr), time.Minute); promText(got) != "{} "+want {
			t.Errorf("%q shows %s, want %s", title, promText(got), want)
		}
	}
}

// Every alert comes with the fault it is for, not before its time, and not without a fault.
func TestAlerts(t *testing.T) {
	var file struct {
		RuleFiles []string `yaml:"rule_files"`
		Every     string   `yaml:"evaluation_interval"`
		Tests     []struct {
			Interval string
			Input    []struct{ Series, Values string } `yaml:"input_series"`
			Exprs    []struct {
				Expr    string
				At      string `yaml:"eval_time"`
				Samples []struct {
					Labels string
					Value  float64
				} `yaml:"exp_samples"`
			} `yaml:"promql_expr_test"`
		}
	}
	readMonitoring(t, "alerts.test.yaml", &file)
	rules, fired := alertRules(t), map[string]bool{}
	step := promSpan(file.Every)
	for i, c := range file.Tests {
		db, end := promDB{}, time.Duration(0)
		for _, in := range c.Input {
			l, _, ok := promLabels(strings.ReplaceAll(in.Series, `", `, `",`))
			points, err := recorded(in.Values, promSpan(c.Interval))
			if !ok || err != nil {
				t.Fatalf("test %d: %s: %v", i, in.Series, err)
			}
			db = append(db, &promSeries{l, points})
		}
		for _, q := range c.Exprs {
			end = max(end, promSpan(q.At))
		}
		since, alerts := map[string]time.Duration{}, map[string]*promSeries{}
		for now := time.Duration(0); now <= end; now += step {
			for _, r := range rules {
				got, err := db.eval(r.Expr, now)
				if err != nil {
					t.Fatalf("test %d, %s: %v", i, r.Alert, err)
				}
				active := map[string]bool{}
				for _, s := range got {
					texts, err := r.texts(s)
					if err != nil || strings.Contains(fmt.Sprint(texts), "<no value>") {
						t.Fatalf("%s: %v %v", r.Alert, err, texts)
					}
					l := s.labels.without()
					l["__name__"], l["alertname"], l["alertstate"] = "ALERTS", r.Alert, "firing"
					for n, v := range r.Labels {
						l[n] = v
					}
					key := l.String()
					active[key] = true
					if _, ok := since[key]; !ok {
						since[key] = now
					}
					if now-since[key] < promSpan(r.For) {
						continue
					}
					if alerts[key] == nil {
						alerts[key] = &promSeries{labels: l}
						db = append(db, alerts[key])
					}
					alerts[key].points = append(alerts[key].points, promPoint{now.Seconds(), 1})
				}
				for key := range since {
					if strings.Contains(key, strconv.Quote(r.Alert)) && !active[key] {
						delete(since, key)
						if a := alerts[key]; a != nil { // Prometheus marks the end, so nothing looks back at it
							a.points = nil
						}
					}
				}
			}
			for _, q := range c.Exprs {
				if promSpan(q.At) != now {
					continue
				}
				got, err := db.eval(q.Expr, now)
				var want []promSample
				for _, s := range q.Samples {
					l, _, _ := promLabels(strings.ReplaceAll(s.Labels, `", `, `",`))
					want = append(want, promSample{l, s.Value})
					if i > 0 {
						fired[l["alertname"]] = true
					}
				}
				if err != nil || promText(got) != promText(want) {
					t.Errorf("test %d after %s: %v\n got  %s\n want %s", i, q.At, err, promText(got), promText(want))
				}
			}
		}
	}
	for _, r := range rules {
		if !fired[r.Alert] {
			t.Errorf("no recorded numbers let %s fire", r.Alert)
		}
	}
}

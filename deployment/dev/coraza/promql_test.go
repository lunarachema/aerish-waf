package main

// As much PromQL as deployment/monitoring uses, for its tests: promtool is not part of a Go
// installation. What this does not know is an error, so nothing in a rule goes by unread. The
// numbers follow Prometheus: an instant looks back five minutes, rate() and increase() reach
// to the edges of their range, "and", "or" and "unless" ignore the name of a metric.

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type labelSet map[string]string

func (l labelSet) without(names ...string) labelSet {
	out := maps.Clone(l)
	for _, n := range names {
		delete(out, n)
	}
	return out
}

func (l labelSet) only(names ...string) labelSet {
	out := labelSet{}
	for _, n := range names {
		if v := l[n]; v != "" {
			out[n] = v
		}
	}
	return out
}

func (l labelSet) String() string {
	var b strings.Builder
	b.WriteString(l["__name__"] + "{")
	for i, n := range slices.Sorted(maps.Keys(l.without("__name__"))) {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(n + "=" + strconv.Quote(l[n]))
	}
	return b.String() + "}"
}

type promPoint struct{ at, value float64 }

type promSeries struct {
	labels labelSet
	points []promPoint // in order; at counts seconds
}

type promSample struct {
	labels labelSet
	value  float64
}

// promExpr is one part of an expression; which fields are used depends on kind.
type promExpr struct {
	kind      string // number, string, select, call, aggregate, binary
	name      string // function, aggregation, operator or metric
	number    float64
	matchers  []promMatcher
	window    time.Duration
	args      []*promExpr
	by        []string // of an aggregation
	on        []string // of a binary operator
	matchesOn bool     // "on" was written, maybe with an empty list
}

type promMatcher struct {
	label, op, value string
	re               *regexp.Regexp
}

func (m promMatcher) fits(l labelSet) bool {
	switch v := l[m.label]; m.op {
	case "=":
		return v == m.value
	case "!=":
		return v != m.value
	case "=~":
		return m.re.MatchString(v)
	default:
		return !m.re.MatchString(v)
	}
}

// walk visits an expression and all of its parts.
func (e *promExpr) walk(visit func(*promExpr)) {
	visit(e)
	for _, a := range e.args {
		a.walk(visit)
	}
}

// ---- Reading -----------------------------------------------------------------------------

var (
	promToken    = regexp.MustCompile(`^(?:\s+|(\[[0-9a-z]+\])|("(?:[^"\\]|\\.)*")|((?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:e[+-]?[0-9]+)?)|([A-Za-z_:][A-Za-z0-9_:]*)|(==|!=|>=|<=|=~|!~|[-+*/><=(){},]))`)
	promDuration = regexp.MustCompile(`([0-9]+)(ms|[smhdw])`)
	promLevels   = [][]string{{"or"}, {"and", "unless"}, {"==", "!=", ">", "<", ">=", "<="}, {"+", "-"}, {"*", "/"}}
	promFolds    = []string{"sum", "min", "max", "count", "avg", "topk"}
)

func promSpan(text string) (d time.Duration) {
	for _, m := range promDuration.FindAllStringSubmatch(text, -1) {
		n, _ := strconv.Atoi(m[1])
		d += time.Duration(n) * map[string]time.Duration{"ms": time.Millisecond, "s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[2]]
	}
	return d
}

type promReader struct{ tokens []string }

func readPromQL(text string) (e *promExpr, err error) {
	defer func() {
		if p := recover(); p != nil {
			e, err = nil, fmt.Errorf("%v, in: %s", p, text)
		}
	}()
	r := &promReader{}
	for rest := text; rest != ""; {
		m := promToken.FindString(rest)
		if m == "" {
			return nil, fmt.Errorf("cannot read %q", rest)
		}
		if t := strings.TrimSpace(m); t != "" {
			r.tokens = append(r.tokens, t)
		}
		rest = rest[len(m):]
	}
	e = r.binary(0)
	if len(r.tokens) > 0 {
		return nil, fmt.Errorf("%q is left over in: %s", r.tokens, text)
	}
	return e, nil
}

func (r *promReader) peek() string {
	if len(r.tokens) == 0 {
		return ""
	}
	return r.tokens[0]
}

func (r *promReader) next() string {
	t := r.peek()
	if t == "" {
		panic(errors.New("it ends too early"))
	}
	r.tokens = r.tokens[1:]
	return t
}

func (r *promReader) take(want string) bool {
	if r.peek() != want {
		return false
	}
	r.tokens = r.tokens[1:]
	return true
}

func (r *promReader) need(want string) {
	if t := r.next(); t != want {
		panic(fmt.Errorf("%q instead of %q", t, want))
	}
}

func (r *promReader) names() (list []string) {
	r.need("(")
	for !r.take(")") {
		list = append(list, r.next())
		r.take(",")
	}
	return list
}

func (r *promReader) binary(level int) *promExpr {
	if level == len(promLevels) {
		return r.single()
	}
	left := r.binary(level + 1)
	for slices.Contains(promLevels[level], r.peek()) {
		e := &promExpr{kind: "binary", name: r.next()}
		if e.matchesOn = r.take("on"); e.matchesOn {
			e.on = r.names()
		}
		e.args = []*promExpr{left, r.binary(level + 1)}
		left = e
	}
	return left
}

func (r *promReader) single() *promExpr {
	t := r.next()
	switch {
	case t == "(":
		e := r.binary(0)
		r.need(")")
		return e
	case t[0] == '"':
		return &promExpr{kind: "string", name: strings.Trim(t, `"`)}
	case t[0] == '.' || t[0] >= '0' && t[0] <= '9':
		n, err := strconv.ParseFloat(t, 64)
		if err != nil {
			panic(err)
		}
		return &promExpr{kind: "number", number: n}
	case slices.Contains(promFolds, t):
		e := &promExpr{kind: "aggregate", name: t}
		if r.take("by") {
			e.by = r.names()
		}
		e.args = r.list()
		if r.take("by") {
			e.by = r.names()
		}
		return e
	case r.peek() == "(":
		return &promExpr{kind: "call", name: t, args: r.list()}
	}
	e := &promExpr{kind: "select", name: t}
	if r.take("{") {
		for !r.take("}") {
			m := promMatcher{label: r.next(), op: r.next()}
			m.value = strings.ReplaceAll(strings.Trim(r.next(), `"`), `\\`, `\`)
			if m.op == "=~" || m.op == "!~" {
				m.re = regexp.MustCompile("^(?:" + m.value + ")$")
			}
			e.matchers = append(e.matchers, m)
			r.take(",")
		}
	}
	if t := r.peek(); strings.HasPrefix(t, "[") {
		if e.window = promSpan(r.next()); e.window == 0 {
			panic(fmt.Errorf("range %s", t))
		}
	}
	return e
}

func (r *promReader) list() (args []*promExpr) {
	r.need("(")
	for !r.take(")") {
		args = append(args, r.binary(0))
		r.take(",")
	}
	return args
}

// ---- Computing ---------------------------------------------------------------------------

// promValue is a list of samples, or one number that belongs to no series.
type promValue struct {
	samples []promSample
	scalar  bool
	number  float64
}

type promDB []*promSeries

func (db promDB) eval(text string, at time.Duration) (out []promSample, err error) {
	e, err := readPromQL(text)
	if err != nil {
		return nil, err
	}
	defer func() {
		if p := recover(); p != nil {
			out, err = nil, fmt.Errorf("%v, in: %s", p, text)
		}
	}()
	v := db.value(e, at.Seconds())
	if v.scalar {
		return []promSample{{labelSet{}, v.number}}, nil
	}
	seen := map[string]bool{}
	for _, s := range v.samples {
		if seen[s.labels.String()] {
			return nil, fmt.Errorf("two results are called %s in: %s", s.labels, text)
		}
		seen[s.labels.String()] = true
	}
	return v.samples, nil
}

func (db promDB) selected(e *promExpr) (out promDB) {
	for _, s := range db {
		if s.labels["__name__"] == e.name && !slices.ContainsFunc(e.matchers, func(m promMatcher) bool { return !m.fits(s.labels) }) {
			out = append(out, s)
		}
	}
	return out
}

func (s *promSeries) within(from, to float64) []promPoint {
	a, _ := slices.BinarySearchFunc(s.points, from, func(p promPoint, t float64) int {
		if p.at <= t {
			return -1
		}
		return 1
	})
	b := a
	for b < len(s.points) && s.points[b].at <= to {
		b++
	}
	return s.points[a:b]
}

func (db promDB) value(e *promExpr, at float64) promValue {
	switch e.kind {
	case "number":
		return promValue{scalar: true, number: e.number}
	case "select":
		if e.window > 0 {
			panic(errors.New("a range stands alone"))
		}
		var out []promSample
		for _, s := range db.selected(e) {
			if p := s.within(at-300, at); len(p) > 0 {
				out = append(out, promSample{s.labels, p[len(p)-1].value})
			}
		}
		return promValue{samples: out}
	case "call":
		return db.call(e, at)
	case "aggregate":
		return db.fold(e, at)
	case "binary":
		return combine(e, db.value(e.args[0], at), db.value(e.args[1], at))
	}
	panic(fmt.Errorf("a %s stands alone", e.kind))
}

// overTime are the functions that make one number of the points in a range.
var overTime = map[string]func(p []promPoint, from, to float64) (float64, bool){
	"rate": func(p []promPoint, from, to float64) (float64, bool) {
		v, ok := promIncrease(p, from, to)
		return v / (to - from), ok
	},
	"increase": promIncrease,
	"changes": func(p []promPoint, _, _ float64) (n float64, ok bool) {
		for i := 1; i < len(p); i++ {
			if p[i].value != p[i-1].value {
				n++
			}
		}
		return n, true
	},
	"min_over_time": func(p []promPoint, _, _ float64) (float64, bool) {
		return slices.MinFunc(p, func(a, b promPoint) int { return cmp.Compare(a.value, b.value) }).value, true
	},
	"last_over_time": func(p []promPoint, _, _ float64) (float64, bool) { return p[len(p)-1].value, true },
}

// promIncrease is extrapolatedRate of Prometheus: a counter that starts again is no loss, and
// the edges without points count as if it went on like this.
func promIncrease(p []promPoint, from, to float64) (float64, bool) {
	if len(p) < 2 {
		return 0, false
	}
	first, last := p[0], p[len(p)-1]
	grown := last.value - first.value
	for i := 1; i < len(p); i++ {
		if p[i].value < p[i-1].value {
			grown += p[i-1].value
		}
	}
	sampled := last.at - first.at
	between := sampled / float64(len(p)-1)
	before, after := first.at-from, to-last.at
	if before >= between*1.1 {
		before = between / 2
	}
	if grown > 0 && first.value >= 0 {
		before = min(before, sampled*(first.value/grown)) // it was not below zero
	}
	if after >= between*1.1 {
		after = between / 2
	}
	return grown * (sampled + before + after) / sampled, true
}

func (db promDB) call(e *promExpr, at float64) promValue {
	if f := overTime[e.name]; f != nil {
		if len(e.args) != 1 || e.args[0].kind != "select" || e.args[0].window == 0 {
			panic(fmt.Errorf("%s needs a range", e.name))
		}
		var out []promSample
		from := at - e.args[0].window.Seconds()
		for _, s := range db.selected(e.args[0]) {
			if p := s.within(from, at); len(p) > 0 {
				if v, ok := f(p, from, at); ok {
					labels := s.labels
					if e.name != "last_over_time" {
						labels = labels.without("__name__")
					}
					out = append(out, promSample{labels, v})
				}
			}
		}
		return promValue{samples: out}
	}
	switch e.name {
	case "time":
		return promValue{scalar: true, number: at}
	case "vector":
		return promValue{samples: []promSample{{labelSet{}, db.value(e.args[0], at).number}}}
	case "absent":
		if len(db.value(e.args[0], at).samples) > 0 {
			return promValue{}
		}
		return promValue{samples: []promSample{{labelSet{}, 1}}}
	case "histogram_quantile":
		return quantiles(db.value(e.args[0], at).number, db.value(e.args[1], at).samples)
	}
	panic(fmt.Errorf("the function %s is not known here", e.name))
}

func quantiles(q float64, buckets []promSample) promValue {
	type bucket struct{ limit, count float64 }
	all, names := map[string][]bucket{}, map[string]labelSet{}
	for _, s := range buckets {
		limit, err := strconv.ParseFloat(s.labels["le"], 64)
		if err != nil {
			panic(fmt.Errorf("a bucket without le: %s", s.labels))
		}
		l := s.labels.without("le", "__name__")
		names[l.String()] = l
		all[l.String()] = append(all[l.String()], bucket{limit, s.value})
	}
	var out []promSample
	for name, b := range all {
		slices.SortFunc(b, func(x, y bucket) int { return cmp.Compare(x.limit, y.limit) })
		total := b[len(b)-1].count
		v := math.NaN()
		if len(b) > 1 && total > 0 {
			i := slices.IndexFunc(b, func(x bucket) bool { return x.count >= q*total })
			switch {
			case i == len(b)-1:
				v = b[i-1].limit
			case i == 0:
				v = b[0].limit * q * total / b[0].count
			default:
				v = b[i-1].limit + (b[i].limit-b[i-1].limit)*(q*total-b[i-1].count)/(b[i].count-b[i-1].count)
			}
		}
		out = append(out, promSample{names[name], v})
	}
	return promValue{samples: out}
}

func (db promDB) fold(e *promExpr, at float64) promValue {
	if e.name == "topk" {
		if len(e.args) != 2 || e.by != nil {
			panic(errors.New("topk needs a number and a list"))
		}
		s := slices.Clone(db.value(e.args[1], at).samples)
		slices.SortStableFunc(s, func(a, b promSample) int { return cmp.Compare(b.value, a.value) })
		return promValue{samples: s[:min(len(s), int(db.value(e.args[0], at).number))]}
	}
	groups, names := map[string][]float64{}, map[string]labelSet{}
	for _, s := range db.value(e.args[0], at).samples {
		l := s.labels.only(e.by...)
		names[l.String()] = l
		groups[l.String()] = append(groups[l.String()], s.value)
	}
	var out []promSample
	for _, name := range slices.Sorted(maps.Keys(groups)) {
		g, v := groups[name], 0.0
		for _, x := range g {
			v += x
		}
		switch e.name {
		case "min":
			v = slices.Min(g)
		case "max":
			v = slices.Max(g)
		case "count":
			v = float64(len(g))
		case "avg":
			v /= float64(len(g))
		}
		out = append(out, promSample{names[name], v})
	}
	return promValue{samples: out}
}

func combine(e *promExpr, a, b promValue) promValue {
	key := func(l labelSet) string {
		if e.matchesOn {
			return l.only(e.on...).String()
		}
		return l.without("__name__").String()
	}
	switch e.name {
	case "and", "unless", "or":
		if a.scalar || b.scalar {
			panic(fmt.Errorf("%s with a number", e.name))
		}
		first, other, out := a.samples, b.samples, []promSample{}
		if e.name == "or" {
			out, first, other = slices.Clone(a.samples), b.samples, a.samples
		}
		there := map[string]bool{}
		for _, s := range other {
			there[key(s.labels)] = true
		}
		for _, s := range first {
			if there[key(s.labels)] == (e.name == "and") {
				out = append(out, s)
			}
		}
		return promValue{samples: out}
	}
	compares := slices.Contains(promLevels[2], e.name)
	if a.scalar && b.scalar {
		if compares {
			panic(errors.New("two numbers are compared"))
		}
		v, _ := compute(e.name, a.number, b.number)
		return promValue{scalar: true, number: v}
	}
	var out []promSample
	add := func(l labelSet, x, y, kept float64) {
		if v, ok := compute(e.name, x, y); !compares {
			out = append(out, promSample{l.without("__name__"), v})
		} else if ok {
			out = append(out, promSample{l, kept})
		}
	}
	switch {
	case b.scalar:
		for _, s := range a.samples {
			add(s.labels, s.value, b.number, s.value)
		}
	case a.scalar:
		for _, s := range b.samples {
			add(s.labels, a.number, s.value, s.value)
		}
	default:
		right := map[string]promSample{}
		for _, s := range b.samples {
			if _, twice := right[key(s.labels)]; twice {
				panic(fmt.Errorf("several on the right side of %s for %s", e.name, key(s.labels)))
			}
			right[key(s.labels)] = s
		}
		seen := map[string]bool{}
		for _, s := range a.samples {
			k := key(s.labels)
			other, ok := right[k]
			if !ok {
				continue
			}
			if seen[k] {
				panic(fmt.Errorf("several on the left side of %s for %s", e.name, k))
			}
			seen[k] = true
			l := s.labels
			if e.matchesOn {
				l = l.only(e.on...)
			}
			add(l, s.value, other.value, s.value)
		}
	}
	return promValue{samples: out}
}

func compute(op string, x, y float64) (v float64, holds bool) {
	switch op {
	case "+":
		v = x + y
	case "-":
		v = x - y
	case "*":
		v = x * y
	case "/":
		v = x / y
	case "==":
		holds = x == y
	case "!=":
		holds = x != y
	case ">":
		holds = x > y
	case "<":
		holds = x < y
	case ">=":
		holds = x >= y
	case "<=":
		holds = x <= y
	}
	return v, holds
}

// ---- Numbers to compute with ---------------------------------------------------------------

var (
	promLine   = regexp.MustCompile(`^([A-Za-z_:][A-Za-z0-9_:]*)(?:\{(.*)\})?(?: (\S+))?$`)
	promLabel  = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)="((?:[^"\\]|\\.)*)"`)
	promValues = regexp.MustCompile(`^(_|-?[0-9.]+)(?:([+-][0-9.]+))?(?:x([0-9]+))?$`)
)

// promLabels reads name{label="value"} and a number behind it. An empty label is none.
func promLabels(line string) (l labelSet, number string, ok bool) {
	m := promLine.FindStringSubmatch(strings.TrimSpace(line))
	if m == nil {
		return nil, "", false
	}
	l = labelSet{"__name__": m[1]}
	for _, p := range promLabel.FindAllStringSubmatch(m[2], -1) {
		if p[2] != "" {
			l[p[1]] = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\n`, "\n").Replace(p[2])
		}
	}
	return l, m[3], true
}

// recorded reads values as promtool writes them: "1+2x3" is 1 3 5 7, "0x2" is 0 0 0, "_x2"
// are two times without a value.
func recorded(values string, step time.Duration) (out []promPoint, err error) {
	at := 0.0
	for _, part := range strings.Fields(values) {
		m := promValues.FindStringSubmatch(part)
		if m == nil {
			return nil, fmt.Errorf("values %q", part)
		}
		times, _ := strconv.Atoi(m[3])
		v, _ := strconv.ParseFloat(m[1], 64)
		grow, _ := strconv.ParseFloat(m[2], 64)
		if m[1] == "_" {
			at += step.Seconds() * float64(max(1, times))
			continue
		}
		for i := range times + 1 {
			out = append(out, promPoint{at, v + float64(i)*grow})
			at += step.Seconds()
		}
	}
	return out, nil
}

// These numbers were computed by hand after the documentation of Prometheus. The last one: from
// 20 to 45 with a fall from 50 is 75 in eight minutes, so 84.375 in nine.
func TestPromQL(t *testing.T) {
	db := promDB{}
	for series, values := range map[string]string{
		`up{job="w",instance="a"}`: "1x5 0x20", `up{job="w",instance="b"}`: "1x25", `up{job="other",instance="c"}`: "0x25",
		`info{job="w",instance="a",version="1"}`: "1x5", `info{job="w",instance="b",version="2"}`: "1x25",
		`n{class="5xx",site="x"}`: "0+6x25", `n{class="2xx",site="x"}`: "0+54x25", `n{class="2xx",site="y"}`: "0+60x25",
		`again{}`: "10+10x4 5+10x4", `d_bucket{le="0.1"}`: "0+90x25", `d_bucket{le="0.5"}`: "0+98x25", `d_bucket{le="+Inf"}`: "0+100x25",
	} {
		l, _, ok := promLabels(series)
		p, err := recorded(values, time.Minute)
		if !ok || err != nil {
			t.Fatal(series, err)
		}
		db = append(db, &promSeries{l, p})
	}
	for expr, want := range map[string]string{
		`up == 0`: `up{instance="a", job="w"} 0, up{instance="c", job="other"} 0`,
		`up == 0 and on (job, instance) last_over_time(info[7d])`:    `up{instance="a", job="w"} 0`,
		`up == 0 unless on (job, instance) last_over_time(info[7d])`: `up{instance="c", job="other"} 0`,
		`info`:                  `info{instance="b", job="w", version="2"} 1`,
		`absent(info)`:          ``,
		`absent(info{job="z"})`: `{} 1`,
		`sum by (site) (rate(n{class="5xx"}[10m])) / sum by (site) (rate(n[10m]))`: `{site="x"} 0.1`,
		`sum by (class) (rate(n[10m])) > 1`:                                        `{class="2xx"} 1.9`,
		`topk(1, sum by (site) (increase(n{class!~"5.."}[10m])))`:                  `{site="y"} 600`,
		`changes(up[30m]) > 0`:                                                     `{instance="a", job="w"} 1`,
		`histogram_quantile(0.9, d_bucket)`:                                        `{} 0.1`,
		`histogram_quantile(0.94, sum by (le) (rate(d_bucket[5m])))`:               `{} 0.3`,
		`histogram_quantile(0.99, d_bucket)`:                                       `{} 0.5`,
		`time() - 2 * 5 - 100`:                                                     `{} 1390`,
		`count(up{job=~"w|v"}) or vector(0)`:                                       `{} 2`,
		`count(up{job="v"}) or vector(0)`:                                          `{} 0`,
		`max by (job) (up) == 0`:                                                   `{job="other"} 0`,
		`min_over_time(up{job="w"}[5m]) + 1`:                                       `{instance="a", job="w"} 1, {instance="b", job="w"} 2`,
	} {
		got, err := db.eval(expr, 25*time.Minute)
		if text := promText(got); err != nil || text != want {
			t.Errorf("%s\n gives %s %v\n not   %s", expr, text, err, want)
		}
	}
	if got, err := db.eval(`increase(again[9m])`, 9*time.Minute); err != nil || promText(got) != "{} 84.375" {
		t.Errorf("a counter that starts again: %s %v", promText(got), err)
	}
	for _, wrong := range []string{`up ==`, `rate(up)`, `up[5m]`, `median(up)`, `sum by (job (up)`, `up{job="w"`, `up / up{job="w"} $`, `n / on (site) n`, `rate(up[5m]) or 3`} {
		if got, err := db.eval(wrong, 25*time.Minute); err == nil {
			t.Errorf("%s gives %s", wrong, promText(got))
		}
	}
}

func promText(samples []promSample) string {
	lines := make([]string, len(samples))
	for i, s := range samples {
		lines[i] = s.labels.String() + " " + strconv.FormatFloat(s.value, 'g', 6, 64)
	}
	slices.Sort(lines)
	return strings.Join(lines, ", ")
}

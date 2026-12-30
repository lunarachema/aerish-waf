package main

// Custom rules: the owner's own conditions about a request.
//
//	{"field": "uri", "op": "regex_i", "value": "wp-login", "action": "challenge"}
//	{"when": [{"field": "path", "op": "prefix", "value": "/admin"},
//	          {"field": "country", "op": "in", "value": ["RU", "KP"]}], "action": "log"}
//
// The rules are read in order. block and challenge end the search, log only notes the
// request and goes on. All conditions of a rule must hold (at most 8).
//
// Applications read a request in different ways (requestpath.go), and one parameter can be
// there twice. A rule counts when it holds for one way of reading: conditions about the same
// thing must be met by one and the same value, not each by another one.
//
// A rule with a part that does not work does nothing at all and is reported. Without that
// part it would match more than the owner wanted, up to every visitor.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

type customRule struct {
	Field       string `json:"field"` // uri | path | host | method | ip | country | arg | header | cookie
	Op          string `json:"op"`    // equals | prefix | contains | in | regex | regex_i
	Value       string `json:"value"` // with "in" also a list of texts
	Name        string `json:"name"`  // of the arg, header or cookie
	Description string `json:"description"`

	When    []ruleCondition `json:"when"`    // in place of field, op, value and name: all must match, at most 8
	Action  string          `json:"action"`  // block | log | challenge; missing = block
	Enabled *bool           `json:"enabled"` // missing = true

	value  ruleValue
	broken *brokenPart
}

type ruleCondition struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value"`
	Name  string `json:"name"`

	value   ruleValue
	unknown string // a key that the engine does not know
	broken  *brokenPart
}

// brokenPart is a number where a text belongs and the like. It is reported with the rule, and the
// site is served.
type brokenPart struct{ field, message string }

func readBrokenPart(err error) *brokenPart {
	var kind *json.UnmarshalTypeError
	if !errors.As(err, &kind) {
		return &brokenPart{"", "It cannot be read: " + cutText(err.Error(), 200) + "."}
	}
	return &brokenPart{strings.TrimPrefix(kind.Field, "plain."), "A value of the wrong kind: " + kind.Value + "."}
}

// ruleValue is what a text alone cannot say about "value".
type ruleValue struct {
	list    []string // it was written as a list
	missing bool     // the file has no value; empty is something else
	wrong   bool     // neither text nor a list of texts
}

const (
	customRuleThreat   = "custom_rule"
	mostRuleConditions = 8
	longestRuleText    = 500 // of a rule in an event
)

func (r *customRule) UnmarshalJSON(b []byte) error {
	type plain customRule // without this method
	obj := struct {
		*plain
		Value json.RawMessage `json:"value"`
	}{plain: (*plain)(r)}
	if err := json.Unmarshal(b, &obj); err != nil {
		*r = customRule{broken: readBrokenPart(err)}
		return nil
	}
	r.Value, r.value = readRuleValue(obj.Value)
	return nil
}

func (c *ruleCondition) UnmarshalJSON(b []byte) error {
	type plain ruleCondition
	obj := struct {
		*plain
		Value json.RawMessage `json:"value"`
	}{plain: (*plain)(c)}
	if err := json.Unmarshal(b, &obj); err != nil {
		*c = ruleCondition{broken: readBrokenPart(err)}
		return nil
	}
	c.Value, c.value = readRuleValue(obj.Value)
	var keys map[string]json.RawMessage
	_ = json.Unmarshal(b, &keys)
	for _, key := range sortedKeys(keys) {
		if !slices.ContainsFunc([]string{"field", "op", "value", "name"}, func(known string) bool { return strings.EqualFold(known, key) }) && !consoleFact("custom_rules.when", key) {
			c.unknown = key
			break
		}
	}
	return nil
}

func (r customRule) usesCountry() bool {
	is := func(field string) bool { return strings.EqualFold(strings.TrimSpace(field), "country") }
	return is(r.Field) || slices.ContainsFunc(r.When, func(c ruleCondition) bool { return is(c.Field) })
}

func readRuleValue(raw json.RawMessage) (text string, v ruleValue) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", ruleValue{missing: true}
	}
	if json.Unmarshal(raw, &text) == nil {
		return text, ruleValue{}
	}
	list := []string{}
	if json.Unmarshal(raw, &list) != nil {
		return "", ruleValue{wrong: true}
	}
	return "", ruleValue{list: list}
}

// ---- Compiling ----------------------------------------------------------------------

type customRules struct {
	rules     []compiledCustomRule
	challenge bool // one of them asks for the browser check
}

// asksBrowser: then the page and the endpoint of the browser check must work, although the
// site does not have it switched on.
func (c *customRules) asksBrowser() bool { return c != nil && c.challenge }

type compiledCustomRule struct {
	text    string // for events
	action  string
	country bool // needs country data
	groups  []conditionGroup
}

// conditionGroup holds the conditions about one thing. path and uri are one: the origin
// reads the whole address in one way.
type conditionGroup struct {
	field, name string
	tests       []conditionTest
}

type conditionTest struct {
	field   string // path or uri in the group of the address
	matches func(value string) bool
}

// compileCustomRules leaves out rules that cannot work and reports them.
func compileCustomRules(rules []customRule, report reportFunc) *customRules {
	out := &customRules{}
	for i, r := range rules {
		at := func(field, message string) {
			report(strings.TrimSuffix(fmt.Sprintf("custom_rules[%d].%s", i, field), "."), message+" This rule does nothing.")
		}
		cr, ok := compileCustomRule(r, at)
		if !ok || r.Enabled != nil && !*r.Enabled {
			continue
		}
		out.rules = append(out.rules, cr)
		out.challenge = out.challenge || cr.action == "challenge"
	}
	if len(out.rules) == 0 {
		return nil
	}
	return out
}

func compileCustomRule(r customRule, report reportFunc) (cr compiledCustomRule, ok bool) {
	if r.broken != nil {
		report(r.broken.field, r.broken.message)
		return cr, false
	}
	ok = true
	fail := func(field, message string) {
		ok = false
		report(field, message)
	}
	cr.action = strings.ToLower(strings.TrimSpace(r.Action))
	switch cr.action {
	case "":
		cr.action = "block"
	case "block", "log", "challenge":
	default:
		fail("action", "Unknown action: "+cutText(r.Action, 60)+".")
	}
	when := r.When
	single := ruleCondition{Field: r.Field, Op: r.Op, Value: r.Value, Name: r.Name, value: r.value}
	switch {
	case when == nil:
		when = []ruleCondition{single}
	case strings.TrimSpace(r.Field) != "" || r.Value != "" || r.value.list != nil:
		fail("when", "The rule has a condition of its own and a list of conditions. Move it into the list.")
	case len(when) == 0:
		fail("when", "The list of conditions is empty.")
	case len(when) > mostRuleConditions:
		fail("when", fmt.Sprintf("%d conditions are too many, %d are possible.", len(when), mostRuleConditions))
		when = nil
	}
	var texts []string
	for i, c := range when {
		at := fail
		if r.When != nil {
			at = func(field, message string) {
				fail(strings.TrimSuffix(fmt.Sprintf("when[%d].%s", i, field), "."), message)
			}
		}
		if c.broken != nil {
			at(c.broken.field, c.broken.message)
			continue
		}
		cc := conditionCompiler{ruleCondition: c, old: r.When == nil, report: at}
		test, usable := cc.compile()
		if !usable {
			continue
		}
		texts = append(texts, cc.String())
		cr.country = cr.country || cc.Field == "country"
		cr.add(cc.Field, cc.Name, test)
	}
	cr.text = strings.Join(texts, " and ")
	if r.When != nil {
		cr.text = cutText(cr.text, longestRuleText)
	}
	if r.Description != "" {
		cr.text += " (" + r.Description + ")"
	}
	return cr, ok
}

func (cr *compiledCustomRule) add(field, name string, matches func(string) bool) {
	test := conditionTest{field, matches}
	if field == "path" {
		field = "uri"
	}
	if field == "header" {
		name = http.CanonicalHeaderKey(name)
	}
	for i := range cr.groups {
		if g := &cr.groups[i]; g.field == field && g.name == name {
			g.tests = append(g.tests, test)
			return
		}
	}
	cr.groups = append(cr.groups, conditionGroup{field, name, []conditionTest{test}})
}

// conditionCompiler turns one condition into a test. old: the form with one condition, whose
// first fields and comparisons keep working exactly as they always did.
type conditionCompiler struct {
	ruleCondition
	old    bool
	report reportFunc
}

func (c *conditionCompiler) String() string {
	s := c.Field
	if c.Name != "" {
		s += " " + c.Name
	}
	value := c.Value
	if c.value.list != nil {
		value = strings.Join(c.value.list, ",")
	}
	return s + " " + c.Op + " " + value
}

func (c *conditionCompiler) compile() (test func(string) bool, ok bool) {
	field, op := c.Field, c.Op
	c.Field, c.Op, c.Name = strings.ToLower(strings.TrimSpace(field)), strings.ToLower(strings.TrimSpace(op)), strings.TrimSpace(c.Name)
	if c.unknown != "" {
		c.report(cutText(c.unknown, 60), "The engine does not know this part of the condition.")
		return nil, false
	}
	c.old = c.old && (c.Op == "equals" || c.Op == "regex" || c.Op == "regex_i")
	switch c.Field {
	case "uri", "method", "ip":
		c.Name = ""
	case "path", "host", "country":
		c.Name, c.old = "", false
	case "arg", "header", "cookie":
		if c.Name == "" {
			c.report("name", "The name is missing.")
			return nil, false
		}
		if base := argName(c.Name); c.Field == "arg" && base != c.Name && strings.Contains(c.Name, "[") {
			c.report("name", "Parameters such as id[] and id[x] count as id. Write "+cutText(base, 60)+".")
			return nil, false
		}
	default:
		c.report("field", "Unknown field: "+cutText(field, 60)+".")
		return nil, false
	}
	switch c.Op {
	case "equals", "prefix", "contains", "in", "regex", "regex_i":
	default:
		c.report("op", "Unknown comparison: "+cutText(op, 60)+".")
		return nil, false
	}
	if problem := c.checkValue(); problem != "" {
		c.report("value", problem)
		return nil, false
	}
	switch c.Op {
	case "regex", "regex_i":
		expr := c.Value
		if c.Op == "regex_i" {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			c.report("value", "The expression does not work: "+err.Error()+".")
			return nil, false
		}
		return re.MatchString, true
	case "in":
		return c.oneOf()
	}
	if c.old {
		// Compared as it is written. Some values never occur, and nobody would notice.
		want, problem := c.normal(c.Value)
		if problem == "" && want != c.Value {
			problem = "Write " + cutText(want, 60) + ", or it fits nothing."
		}
		if problem != "" {
			c.report("value", problem)
			return nil, false
		}
		return func(value string) bool { return value == want }, true
	}
	fold := func(value string) string { return value }
	if c.Field == "path" {
		fold = strings.ToLower // like the other rules for paths; some servers ignore case
	}
	want, problem := c.normal(c.Value)
	if problem == "" && want == "" && c.Op != "equals" {
		problem = emptyMatchesAll // blanks around names, addresses and countries do not count
	}
	if problem != "" {
		c.report("value", problem)
		return nil, false
	}
	switch {
	case c.Op == "contains":
		return func(value string) bool { return strings.Contains(fold(value), want) }, true
	case c.Op == "prefix" && c.Field == "path":
		m := pathMatcher{kind: "prefix", literal: want, wide: true} // whole segments, as in the other rules for paths
		return m.matches, true
	case c.Op == "prefix":
		return func(value string) bool { return strings.HasPrefix(value, want) }, true
	}
	return func(value string) bool { return fold(value) == want }, true
}

const emptyMatchesAll = "The value is empty, so it would match everything."

// checkValue refuses a value that would match everything or nothing by mistake.
func (c *conditionCompiler) checkValue() string {
	switch {
	case c.value.wrong:
		return "The value must be a text, or with in a list of texts."
	case c.value.list != nil && c.Op != "in":
		return "A list works only with in."
	case c.old:
		return ""
	case c.value.missing:
		return "The value is missing."
	case c.Value == "" && c.Op != "equals" && c.Op != "in":
		return emptyMatchesAll
	}
	return ""
}

var (
	countryCode = regexp.MustCompile(`^[A-Z]{2}$`)
	hostText    = regexp.MustCompile(`^[^\s/*@?#]+$`)
)

// normal writes a value like the readings it is compared with. Names of hosts, countries,
// methods and paths do not depend on upper and lower case, everything else does.
func (c *conditionCompiler) normal(value string) (string, string) {
	whole := c.Op == "equals" || c.Op == "in"
	switch c.Field {
	case "method":
		return strings.ToUpper(strings.TrimSpace(value)), ""
	case "country":
		value = strings.ToUpper(strings.TrimSpace(value))
		if whole && value != "" && !countryCode.MatchString(value) {
			return "", "Not a country code: " + cutText(value, 60) + ". Use two letters such as ID, or an empty text for unknown."
		}
	case "host":
		value = strings.ToLower(strings.TrimSpace(value))
		if value != "" && !hostText.MatchString(value) {
			return "", "Not a host name: " + cutText(value, 60) + ". Use only the name, or contains for a part of it."
		}
		if whole {
			value = hostOnly(value)
		}
	case "ip":
		if value = strings.TrimSpace(value); c.Op == "equals" && value != "" {
			ip := net.ParseIP(value)
			if ip == nil {
				return "", "Not an IP address: " + cutText(value, 60) + ". Use in for networks."
			}
			value = ip.String()
		}
	case "path":
		if strings.Contains(value, "?") {
			return "", "A path has no question mark. Use uri for the part behind it."
		}
		if c.Op != "contains" {
			if value = strings.TrimSpace(value); value == "" {
				return "", "A path is never empty. The home page is /."
			}
		}
		value = strings.ToLower(decodePercent(value, false))
		if c.Op != "contains" && !strings.HasPrefix(value, "/") {
			value = "/" + value
		}
	}
	return value, ""
}

// oneOf is the comparison with a list: a JSON list, or a text with commas.
func (c *conditionCompiler) oneOf() (func(string) bool, bool) {
	list := c.value.list
	if list == nil {
		text := strings.TrimSpace(c.Value)
		if strings.HasPrefix(text, "[") {
			if json.Unmarshal([]byte(text), &list) != nil {
				c.report("value", "The list cannot be read. Write it as a,b or as [\"a\",\"b\"].")
				return nil, false
			}
			text = ""
		}
		for _, part := range strings.Split(text, ",") {
			if part = strings.TrimSpace(part); part != "" {
				list = append(list, part)
			}
		}
	}
	if len(list) == 0 {
		c.report("value", "The list is empty.")
		return nil, false
	}
	if c.Field == "ip" {
		bad := ""
		nets := newCIDRSet(parseNetsWith(list, "", func(_, message string) { bad = message }))
		if bad != "" || nets.size() == 0 {
			c.report("value", "Not an IP address or network in the list. "+cutText(bad, 120)+".")
			return nil, false
		}
		return func(value string) bool { return nets.contains(net.ParseIP(value)) }, true
	}
	set := make(map[string]bool, len(list))
	for _, part := range list {
		value, problem := c.normal(part)
		if problem != "" {
			c.report("value", problem)
			return nil, false
		}
		set[value] = true
	}
	if c.Field == "path" {
		return func(value string) bool { return set[strings.ToLower(value)] }, true
	}
	return func(value string) bool { return set[value] }, true
}

// ---- One request --------------------------------------------------------------------

// check returns why the request is refused, nil when it may go on. A rule that only logs is
// noted in q.observed, one that asks for the browser check in q.challenge.
func (c *customRules) check(r *http.Request, ip net.IP) *refusal {
	if c == nil || certificateValidation(r) {
		return nil
	}
	q := reqFrom(r.Context())
	values := ruleReadings{r: r, ip: ip}
	if q != nil {
		values.countries = q.countries
	}
	noted := ""
	for i := range c.rules {
		cr := &c.rules[i]
		if cr.country && !values.countries.loaded() || !cr.matches(&values) {
			continue
		}
		no := refuse(customRuleThreat, cr.text)
		switch {
		case cr.action == "block":
			return no
		case q == nil:
		case cr.action == "challenge":
			q.challenge = true
			return nil
		case noted == "":
			noted, q.observed = cr.text, no
		case len(noted) < longestRuleText:
			noted += "; " + cr.text
			q.observed.reason = noted
		}
	}
	return nil
}

// certificateValidation must work whatever the rules say. Only the plain path counts: an
// origin may read "/.well-known/acme-challenge/../../admin" as another page.
func certificateValidation(r *http.Request) bool {
	if !strings.HasPrefix(r.URL.Path, acmeChallengePrefix) {
		return false
	}
	_, clear := unambiguousPath(r)
	return clear
}

func (cr *compiledCustomRule) matches(values *ruleReadings) bool {
	for i := range cr.groups {
		if !cr.groups[i].holds(values) {
			return false
		}
	}
	return true
}

func (g *conditionGroup) holds(values *ruleReadings) bool {
	if g.field == "uri" {
		return g.holdsForAddress(values)
	}
	list := values.of(g.field, g.name)
	if g.field == "header" && len(list) > 1 && len(g.tests) > 1 && g.all("", strings.Join(list, ", ")) {
		return true // most servers hand several lines of a header to the application as one
	}
	return slices.ContainsFunc(list, func(value string) bool { return g.all("", value) })
}

// all: field "" means every test of the group.
func (g *conditionGroup) all(field, value string) bool {
	for i := range g.tests {
		if (field == "" || g.tests[i].field == field) && !g.tests[i].matches(value) {
			return false
		}
	}
	return true
}

// holdsForAddress looks for one way to read the address that fits all tests of path and uri.
func (g *conditionGroup) holdsForAddress(values *ruleReadings) bool {
	wantsURI := slices.ContainsFunc(g.tests, func(t conditionTest) bool { return t.field == "uri" })
	for i, path := range values.pathList() {
		if g.all("path", path) && (!wantsURI || slices.ContainsFunc(values.addresses(i), func(uri string) bool { return g.all("uri", uri) })) {
			return true
		}
	}
	return false
}

// ruleReadings keeps what the rules asked for: up to a hundred of them look at the same.
type ruleReadings struct {
	r              *http.Request
	ip             net.IP
	countries      *countryData
	paths          []string
	uris           [][]string // for each of paths
	query, decoded string
	parts          []partReading
}

type partReading struct {
	field, name string
	values      []string
}

func (v *ruleReadings) pathList() []string {
	if v.paths == nil {
		v.paths = pathReadings(v.r)
		v.uris = make([][]string, len(v.paths))
		if v.r.URL.RawQuery != "" {
			v.query = "?" + v.r.URL.RawQuery
		}
		v.decoded = decodeFully(v.query)
	}
	return v.paths
}

// addresses returns path and query for one way to read the path: with the query as it was
// sent and decoded. The address as it was sent belongs to every way.
func (v *ruleReadings) addresses(i int) []string {
	if v.uris[i] == nil {
		v.uris[i] = []string{v.r.URL.RequestURI(), v.paths[i] + v.query}
		if v.decoded != v.query {
			v.uris[i] = append(v.uris[i], v.paths[i]+v.decoded)
		}
	}
	return v.uris[i]
}

// of lists every value an application may see. Something that is missing counts as one
// empty value, so "header X-Token equals (nothing)" can find requests without it.
func (v *ruleReadings) of(field, name string) []string {
	for i := range v.parts {
		if v.parts[i].field == field && v.parts[i].name == name {
			return v.parts[i].values
		}
	}
	values := v.read(field, name)
	if len(values) == 0 {
		values = []string{""}
	}
	v.parts = append(v.parts, partReading{field, name, values})
	return values
}

func (v *ruleReadings) read(field, name string) []string {
	switch field {
	case "method":
		return methodReadings(v.r)
	case "host":
		return []string{hostOnly(v.r.Host)}
	case "country":
		return []string{v.countries.country(v.ip)}
	case "ip":
		if v.ip != nil {
			return []string{v.ip.String()}
		}
	case "arg":
		return withDecoded(queryValues(v.r.URL.RawQuery, func(have string) bool { return have == name }))
	case "header":
		if name == "Host" {
			return []string{v.r.Host} // net/http takes it out of the headers
		}
		return v.r.Header.Values(name)
	case "cookie":
		return withDecoded(cookieValues(v.r, func(have string) bool { return have == name }))
	}
	return nil
}

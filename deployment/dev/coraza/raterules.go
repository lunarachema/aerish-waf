package main

// rate_rules[]: at most N requests in a period on one page, for example the login, an OTP
// or a payment.

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
)

type rateRule struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Enabled   bool     `json:"enabled"`
	Path      string   `json:"path"`
	PathMatch string   `json:"path_match"` // exact | prefix; missing = prefix
	Methods   []string `json:"methods"`    // empty = every method
	Key       string   `json:"key"`        // ip | header | cookie | arg | auth
	KeyName   string   `json:"key_name"`
	Requests  int      `json:"requests"`
	Period    int      `json:"period"` // seconds
	Action    string   `json:"action"` // block | monitor
}

type compiledRateRule struct {
	id        string
	path      pathMatcher
	methods   map[string]bool // nil = every method
	key       rateKey
	limit     int
	period    time.Duration
	monitor   bool
	namespace string
}

type compiledRateRules struct {
	rules  []compiledRateRule
	shared sharedRateStore
	local  *counterTable
}

// compileRateRules leaves out rules that cannot work and reports them. nil = no rules.
func compileRateRules(s site, shared sharedRateStore, report reportFunc) *compiledRateRules {
	c := &compiledRateRules{shared: shared, local: newCounterTable()}
	for i, r := range s.RateRules {
		if !r.Enabled {
			continue
		}
		m, problem := newPathMatcher(r.PathMatch, r.Path, true)
		if problem != "" {
			report.at("rate_rules", i, "path")(problem + " This limit does nothing.")
			continue
		}
		if r.Requests < 1 || r.Period < 1 || r.Period > 86400 {
			report.at("rate_rules", i, "requests")("The number of requests or the period is not valid. This limit does nothing.")
			continue
		}
		cr := compiledRateRule{
			id: r.ID, path: m, methods: methodSet(r.Methods), key: newRateKey(r.Key, r.KeyName), limit: r.Requests,
			period: time.Duration(r.Period) * time.Second, monitor: saysWord(r.Action, "monitor"),
		}
		if cr.id == "" {
			cr.id = itoa(i + 1)
		}
		cr.namespace = hostOnly(s.Domain) + "/rule/" + cr.id
		if p := cr.key.problem(r.Key, r.KeyName); p != "" {
			report.at("rate_rules", i, "key")(p)
		}
		c.rules = append(c.rules, cr)
	}
	if len(c.rules) == 0 {
		return nil
	}
	return c
}

// matching returns the rules that a request falls under.
func (c *compiledRateRules) matching(r *http.Request) (matching []*compiledRateRule) {
	if c == nil || strings.HasPrefix(r.URL.Path, acmeChallengePrefix) {
		return nil
	}
	paths, methods := pathReadings(r), methodReadings(r)
	for i := range c.rules {
		if cr := &c.rules[i]; cr.path.matchesAny(paths) && cr.covers(methods) {
			matching = append(matching, cr)
		}
	}
	return matching
}

// needBody reports whether a rule counts by a field that may be in the body.
func (c *compiledRateRules) needBody(matching []*compiledRateRule, r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody &&
		slices.ContainsFunc(matching, func(cr *compiledRateRule) bool { return cr.key.kind == "arg" || cr.key.kind == "ip+arg" })
}

// refusedBy turns the answers of the counters into those of the rules. ends says where the
// counters of each rule end; they start at from.
func refusedBy(matching []*compiledRateRule, ends []int, allowed []bool, from int) (refused, observed *refusal) {
	for i, cr := range matching {
		full := slices.Contains(allowed[from:ends[i]], false)
		from = ends[i]
		if !full {
			continue
		}
		no := &refusal{
			status: http.StatusTooManyRequests, threat: "rate_limit", ruleID: "rate:" + cr.id, retryAfter: int(cr.period.Seconds()),
			reason: "more than " + itoa(cr.limit) + " requests in " + cr.period.String() + " on " + cr.path.String(),
		}
		if cr.monitor && observed == nil {
			observed = no
		} else if !cr.monitor && refused == nil {
			refused = no
		}
	}
	return refused, observed
}

func (cr *compiledRateRule) covers(methods []string) bool {
	if cr.methods == nil {
		return true
	}
	for _, m := range methods {
		if cr.methods[m] {
			return true
		}
	}
	return false
}

func (c *compiledRateRules) counts(cr *compiledRateRule, r *http.Request, ip net.IP) []rateCount {
	keys, chosen := cr.key.of(r, ip)
	counts := make([]rateCount, 0, len(keys)+1)
	add := func(key string, limit int) {
		counts = append(counts, rateCount{namespace: cr.namespace, key: key, limit: limit, period: cr.period, local: c.local, localKey: cr.namespace + "|" + key})
	}
	for _, key := range keys {
		add(key, cr.limit)
	}
	if chosen {
		add("all:"+addressKey(ip), cr.limit*addressShare)
	}
	return counts
}

// ---- Fields of a form or JSON body ---------------------------------------------------

// maxFieldBody is how far a body is searched for the field that is counted. A field behind
// it is not found, and the request counts for its address.
const maxFieldBody = 64 << 10

// bodyValues returns the matching fields of a form or JSON body. Everything it reads is
// put back for the inspection and the origin.
func bodyValues(r *http.Request, match func(name string) bool) []string {
	if r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	mediaType, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case mediaType == "application/x-www-form-urlencoded":
		return queryValues(string(peekBody(r)), match)
	case mediaType == "application/json" || strings.HasSuffix(mediaType, "+json"):
		return jsonValues(peekBody(r), match)
	case mediaType == "multipart/form-data" && params["boundary"] != "":
		return multipartValues(peekBody(r), params["boundary"], match)
	}
	return nil
}

type peekedBody struct {
	io.Reader
	io.Closer
	start []byte
}

func peekBody(r *http.Request) []byte {
	if p, ok := r.Body.(*peekedBody); ok {
		return p.start
	}
	start, err := io.ReadAll(io.LimitReader(countedBody(r), maxFieldBody))
	rest := io.Reader(r.Body)
	if err != nil {
		rest = failedReader{err} // whoever reads the body next must see it
	}
	r.Body = &peekedBody{io.MultiReader(bytes.NewReader(start), rest), r.Body, start}
	return start
}

type failedReader struct{ err error }

func (f failedReader) Read([]byte) (int, error) { return 0, f.err }

// jsonValues finds text and numbers under a matching name at any depth.
func jsonValues(body []byte, match func(name string) bool) []string {
	var out []string
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))))
	dec.UseNumber()
	type level struct{ object, wantValue bool }
	var stack []level
	hit := false
	for {
		tok, err := dec.Token()
		if err != nil {
			return out // the end, or cut off
		}
		top := len(stack) - 1
		if top >= 0 && stack[top].object && !stack[top].wantValue {
			if name, ok := tok.(string); ok {
				hit, stack[top].wantValue = match(name), true
				continue
			}
		}
		switch v := tok.(type) {
		case json.Delim:
			if v == '}' || v == ']' {
				stack = stack[:top]
				continue
			}
			if top >= 0 {
				stack[top].wantValue = false
			}
			stack = append(stack, level{object: v == '{'})
			hit = hit && v == '['
			continue
		case string:
			if hit {
				out = append(out, v)
			}
		case json.Number:
			if hit {
				out = append(out, v.String())
			}
		}
		if top >= 0 && stack[top].object {
			stack[top].wantValue, hit = false, false
		}
	}
}

func multipartValues(body []byte, boundary string, match func(name string) bool) []string {
	var out []string
	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	for {
		part, err := reader.NextPart()
		if err != nil {
			return out
		}
		if part.FileName() == "" && match(argName(part.FormName())) {
			value, _ := io.ReadAll(io.LimitReader(part, 1024))
			out = append(out, string(value))
		}
	}
}

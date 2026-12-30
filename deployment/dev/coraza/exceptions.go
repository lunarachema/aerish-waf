package main

// Rule exceptions: a rule that stops honest visitors of a site is switched off, for the
// whole site or, with scoped, only for a path, method, address or one variable. That happens
// for each request and not in the text of the rules, so sites that differ only in their
// exceptions share the compiled rules, which need several megabytes.

import (
	"aerish.com/coraza-waf/crs"
	"bytes"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"
)

// ruleException is one entry of a site's rule_exceptions.
type ruleException struct {
	RuleID    int    `json:"-"`      // rule_id, or id, or only the number in old files
	Scoped    bool   `json:"scoped"` // false = old entry: the rest is only a note
	Path      string `json:"path"`
	PathMatch string `json:"path_match"` // exact | prefix
	Param     string `json:"param"`      // a variable as in matched_vars, for example ARGS:q
	Method    string `json:"method"`
	SourceIP  string `json:"source_ip"` // address or network
	Enabled   *bool  `json:"enabled"`   // missing = true
	ExpiresAt string `json:"expires_at"`
}

func (ex *ruleException) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '{' {
		return ex.readID(b)
	}
	type plain ruleException // without this method
	obj := struct {
		*plain
		RuleID json.RawMessage `json:"rule_id"`
		ID     json.RawMessage `json:"id"`
	}{plain: (*plain)(ex)}
	if err := json.Unmarshal(b, &obj); err != nil {
		return err
	}
	if len(obj.RuleID) == 0 {
		obj.RuleID = obj.ID
	}
	if len(obj.RuleID) == 0 {
		return nil // reported by compileExceptions
	}
	return ex.readID(obj.RuleID)
}

func (ex *ruleException) readID(b []byte) (err error) {
	ex.RuleID, err = strconv.Atoi(strings.TrimSpace(strings.Trim(string(b), `"`)))
	return err
}

// parseExpiry reads a date and time. A date alone means the whole day, and a time without
// a zone is UTC.
func parseExpiry(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02T15:04"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	t, err := time.Parse(time.DateOnly, s)
	return t.Add(24 * time.Hour), err == nil
}

// expiry returns when the exception ends; zero = never. A date that cannot be read counts
// as passed: a hole in the protection must not stay open by a typing error.
func (ex ruleException) expiry() time.Time {
	s := strings.TrimSpace(ex.ExpiresAt)
	if s == "" {
		return time.Time{}
	}
	at, ok := parseExpiry(s)
	if !ok {
		return time.Unix(0, 0)
	}
	return at
}

// currentRuleID: two stock rules are replaced by variants that match whole words only.
func currentRuleID(id int) int {
	_, replaced := crsRCEVariants()
	if variant, err := strconv.Atoi(replaced[id]); err == nil {
		return variant
	}
	return id
}

var ruleNumber = regexp.MustCompile(`\bid:'?([0-9]+)`)

// knownRules are the numbers of all rules, of CRS and our own, without the virtual patches: those
// can change while the engine runs.
var knownRules = sync.OnceValue(func() map[int]bool {
	known := map[int]bool{}
	learn := func(text string) {
		for _, m := range ruleNumber.FindAllStringSubmatch(text, -1) {
			id, _ := strconv.Atoi(m[1])
			known[id] = true
		}
	}
	_ = fs.WalkDir(crs.FS, "@owasp_crs", func(path string, _ fs.DirEntry, _ error) error {
		if content, err := fs.ReadFile(crs.FS, path); err == nil {
			learn(string(content))
		}
		return nil
	})
	learn(siteDirectives(site{Policy: "strict"}, "strict", "", ""))
	return known
})

// compiledExceptions are the exceptions of a site that are switched on.
type compiledExceptions []compiledException

type compiledException struct {
	ruleID  int
	end     time.Time    // zero = never
	method  string       // empty = every method
	path    *pathMatcher // nil = every path
	from    *cidrSet     // nil = every address
	targets []ruleTarget // nil = the whole rule
}

type ruleTarget struct {
	variable variables.RuleVariable
	key      string
}

// compileExceptions checks the exceptions of a site. One whose limits cannot be understood
// never applies.
func compileExceptions(s site, report reportFunc) compiledExceptions {
	var out compiledExceptions
	for _, ex := range s.RuleExceptions {
		if ex.ExpiresAt != "" {
			if _, ok := parseExpiry(ex.ExpiresAt); !ok {
				report("rule_exceptions", "The end date cannot be read: "+ex.ExpiresAt+". The exception does not apply.")
			}
		}
		if ex.RuleID <= 0 {
			report("rule_exceptions", "An exception without a rule number does nothing.")
			continue
		}
		if !knownRules()[ex.RuleID] && !slices.Contains(virtualPatches.get().ids, ex.RuleID) {
			report("rule_exceptions", "There is no rule "+strconv.Itoa(ex.RuleID)+". The exception does nothing.")
		}
		if !ex.Scoped {
			ex = ruleException{RuleID: ex.RuleID, Enabled: ex.Enabled, ExpiresAt: ex.ExpiresAt}
		}
		c, problem := compileException(ex)
		if problem != "" {
			report("rule_exceptions", problem+" The exception does not apply.")
			continue
		}
		if ex.Enabled == nil || *ex.Enabled {
			out = append(out, c)
		}
	}
	return out
}

func compileException(ex ruleException) (compiledException, string) {
	c := compiledException{ruleID: currentRuleID(ex.RuleID), end: ex.expiry()}
	c.method = strings.ToUpper(strings.TrimSpace(ex.Method))
	if c.method == "ANY" || c.method == "*" {
		c.method = ""
	}
	if ex.Path != "" {
		kind := ex.PathMatch
		if kind == "" {
			kind = "exact"
		}
		m, problem := newPathMatcher(kind, ex.Path, false)
		if problem != "" {
			return c, problem
		}
		c.path = &m
	}
	if s := strings.TrimSpace(ex.SourceIP); s != "" {
		if c.from = buildCIDRSet([]string{s}); c.from.size() == 0 {
			return c, "Not an address: " + s + "."
		}
	}
	if s := strings.TrimSpace(ex.Param); s != "" {
		if c.targets = parseTarget(s); c.targets == nil {
			return c, "Unknown variable: " + s + "."
		}
	}
	return c, ""
}

// parseTarget reads a variable like ARGS:q. For arguments all three collections count:
// rules name ARGS, matches ARGS_GET or ARGS_POST.
func parseTarget(s string) []ruleTarget {
	name, key, _ := strings.Cut(s, ":")
	name = strings.ToUpper(strings.TrimSpace(name))
	names := []string{name}
	switch name {
	case "ARGS", "ARGS_GET", "ARGS_POST":
		names = []string{"ARGS", "ARGS_GET", "ARGS_POST"}
	case "ARGS_NAMES", "ARGS_GET_NAMES", "ARGS_POST_NAMES":
		names = []string{"ARGS_NAMES", "ARGS_GET_NAMES", "ARGS_POST_NAMES"}
	}
	var out []ruleTarget
	for _, n := range names {
		v, err := variables.Parse(n)
		if err != nil {
			return nil
		}
		out = append(out, ruleTarget{v, strings.ToLower(key)})
	}
	return out
}

// forRequest returns what applies to r now.
func (list compiledExceptions) forRequest(r *http.Request) []compiledException {
	if len(list) == 0 {
		return nil
	}
	path, clear := "", false
	if slices.ContainsFunc(list, func(ex compiledException) bool { return ex.path != nil }) {
		path, clear = unambiguousPath(r)
	}
	var ip net.IP
	if q := reqFrom(r.Context()); q != nil {
		ip = q.ip
	}
	now := time.Now()
	var out []compiledException
	for _, ex := range list {
		if (ex.end.IsZero() || now.Before(ex.end)) && ex.covers(r.Method, path, clear, ip) {
			out = append(out, ex)
		}
	}
	return out
}

// covers: an address that servers may read in several ways gets no exception for a path.
func (ex *compiledException) covers(method, path string, clear bool, ip net.IP) bool {
	switch {
	case ex.method != "" && ex.method != method:
		return false
	case ex.path != nil && !(clear && ex.path.matches(path)):
		return false
	}
	return ex.from == nil || ex.from.contains(ip)
}

// ruleRemover is implemented by Coraza's transactions.
type ruleRemover interface {
	RemoveRuleByID(id int)
	RemoveRuleTargetByID(id int, variable variables.RuleVariable, key string, keyRx *regexp.Regexp)
}

func exempt(tx types.Transaction, list []compiledException) {
	remover, ok := tx.(ruleRemover)
	if !ok {
		return
	}
	for _, ex := range list {
		if ex.targets == nil {
			remover.RemoveRuleByID(ex.ruleID)
		}
		for _, t := range ex.targets {
			remover.RemoveRuleTargetByID(ex.ruleID, t.variable, t.key, nil)
		}
	}
}

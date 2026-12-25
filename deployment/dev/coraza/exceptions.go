package main

// Rule exceptions: a rule that stops honest visitors of a site is switched off, for the
// whole site or, with scoped, only for a path, method, address or one variable.

import (
	"aerish.com/coraza-waf/crs"
	"bytes"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"regexp"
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

func (ex ruleException) appliesAt(now time.Time) bool {
	if ex.RuleID <= 0 || ex.Enabled != nil && !*ex.Enabled {
		return false
	}
	end := ex.expiry()
	return end.IsZero() || now.Before(end)
}

// nextExceptionExpiry returns when the next exception for the whole site ends; zero =
// never. Those are compiled into the rules, so the engine rebuilds the site at that
// moment. Scoped ones look at the clock themselves.
func nextExceptionExpiry(s site) time.Time {
	var next time.Time
	now := time.Now()
	for _, ex := range s.RuleExceptions {
		if end := ex.expiry(); !ex.Scoped && ex.appliesAt(now) && !end.IsZero() && (next.IsZero() || end.Before(next)) {
			next = end
		}
	}
	return next
}

// currentRuleID: two stock rules are replaced by variants that match whole words only.
func currentRuleID(id int) int {
	_, replaced := crsRCEVariants()
	if variant, err := strconv.Atoi(replaced[id]); err == nil {
		return variant
	}
	return id
}

// removedRules returns the rules that are off for the whole site.
func removedRules(s site, now time.Time) []int {
	var ids []int
	for _, ex := range s.RuleExceptions {
		if !ex.Scoped && ex.appliesAt(now) {
			ids = append(ids, currentRuleID(ex.RuleID))
		}
	}
	return ids
}

var ruleNumber = regexp.MustCompile(`\bid:'?([0-9]+)`)

// knownRules are the numbers of all rules, of CRS and our own.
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
	learn(siteWAFDirectives(site{Policy: "strict"}, "strict", ""))
	return known
})

// scopedExceptions are the exceptions that depend on the request.
type scopedExceptions []scopedException

type scopedException struct {
	ruleException
	path    *pathMatcher // nil = every path
	from    *cidrSet     // nil = every address
	targets []ruleTarget // nil = the whole rule
}

type ruleTarget struct {
	variable variables.RuleVariable
	key      string
}

// compileExceptions checks the scoped exceptions of a site. One whose limits cannot be
// understood never applies.
func compileExceptions(s site, report reportFunc) scopedExceptions {
	var out scopedExceptions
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
		if !knownRules()[ex.RuleID] {
			report("rule_exceptions", "There is no rule "+strconv.Itoa(ex.RuleID)+". The exception does nothing.")
		}
		if !ex.Scoped {
			continue
		}
		c, problem := compileException(ex)
		if problem != "" {
			report("rule_exceptions", problem+" The exception does not apply.")
			continue
		}
		out = append(out, c)
	}
	return out
}

func compileException(ex ruleException) (scopedException, string) {
	c := scopedException{ruleException: ex}
	c.RuleID = currentRuleID(ex.RuleID)
	c.Method = strings.ToUpper(strings.TrimSpace(ex.Method))
	if c.Method == "ANY" || c.Method == "*" {
		c.Method = ""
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
func (list scopedExceptions) forRequest(r *http.Request) []scopedException {
	if len(list) == 0 {
		return nil
	}
	path, clear := unambiguousPath(r)
	var ip net.IP
	if q := reqFrom(r.Context()); q != nil {
		ip = q.ip
	}
	now := time.Now()
	var out []scopedException
	for _, ex := range list {
		if ex.appliesAt(now) && ex.covers(r.Method, path, clear, ip) {
			out = append(out, ex)
		}
	}
	return out
}

// covers: an address that servers may read in several ways gets no exception for a path.
func (ex *scopedException) covers(method, path string, clear bool, ip net.IP) bool {
	switch {
	case ex.Method != "" && ex.Method != method:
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

func exempt(tx types.Transaction, list []scopedException) {
	remover, ok := tx.(ruleRemover)
	if !ok {
		return
	}
	for _, ex := range list {
		if ex.targets == nil {
			remover.RemoveRuleByID(ex.RuleID)
		}
		for _, t := range ex.targets {
			remover.RemoveRuleTargetByID(ex.RuleID, t.variable, t.key, nil)
		}
	}
}

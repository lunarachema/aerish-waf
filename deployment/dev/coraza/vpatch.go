package main

// Virtual patches: rules against single known holes in the software behind the WAF, in a file of
// their own (aerish-vpatch.conf, which also says how such a rule is written).
//
// A patch is needed faster than a new version of the engine, so this file is read again when it
// changes, on POST /reload and every RELOAD_SECONDS. All sites get the new rules or none does: they
// are compiled beside the running ones first. A version with a mistake changes nothing, and neither
// does a file that disappears; /status, the metrics and the log say so. Requests that are being
// checked finish with the rules they started with.
//
// Docker: when single files are mounted, a container keeps seeing the old file after an editor or
// git replaced it by a new one of the same name. The Coraza containers mount the folder and see it.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental"
	"github.com/corazawaf/coraza/v3/types"
)

const (
	patchFileName   = "aerish-vpatch.conf"
	patchTag        = "aerish-vpatch"
	patchFirst      = 10060
	patchLast       = 10099
	largestPatches  = 1 << 20
	patchesOnlyRule = "only SecRule is possible in this file"
)

// patchSet is one version of the file.
type patchSet struct {
	text     string // empty when it has no rules
	ids      []int
	sha256   string
	loadedAt time.Time
}

type patchFile struct {
	first   sync.Once
	mu      sync.Mutex
	stamp   fileStamp
	cur     atomic.Pointer[patchSet]
	problem atomic.Pointer[string] // why the file as it is now is not in use
}

var virtualPatches = &patchFile{}

// get never returns nil.
func (p *patchFile) get() *patchSet {
	p.first.Do(func() {
		p.cur.Store(&patchSet{})
		p.problem.Store(new(string))
		p.refresh(true, nil)
	})
	return p.cur.Load()
}

// refresh reads the file when it changed since the last call, or with force in any case. use puts
// the rules into the running sites; when it cannot, the old version stays. It returns whether
// other rules are in use now.
func (p *patchFile) refresh(force bool, use func(*patchSet) error) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	path := filepath.Join(env("AERISH_RULES_DIR", "/etc/aerish/rules"), patchFileName)
	stamp, err := stampOf(path)
	if err == nil && stamp == p.stamp && !force {
		return false
	}
	cur := p.cur.Load()
	next := &patchSet{}
	if p.stamp = stamp; err == nil {
		next, err = readPatchFile(path)
	}
	if err == nil && next.sha256 == cur.sha256 {
		p.settle("")
		return false
	}
	if err == nil && use != nil && next.text != cur.text {
		err = use(next)
	}
	switch {
	case err == nil:
		p.cur.Store(next)
		p.settle("")
		log.Printf("[aerish-coraza] virtual patches: %d rule(s) in use from %s", len(next.ids), path)
	case len(cur.ids) > 0:
		p.settle(fmt.Sprintf("%v. The %d rules from before stay in use.", err, len(cur.ids)))
	default:
		p.settle(fmt.Sprintf("%v. No virtual patches are in use.", err))
	}
	return err == nil
}

// settle notes the problem and logs it when it is new.
func (p *patchFile) settle(problem string) {
	if old := p.problem.Swap(&problem); *old != problem && problem != "" {
		log.Printf("[aerish-coraza] WARNING, virtual patches: %s", problem)
	}
}

func readPatchFile(path string) (*patchSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	content, err := io.ReadAll(io.LimitReader(f, largestPatches+1))
	if err != nil {
		return nil, err
	}
	set, err := readPatches(string(content))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", patchFileName, err)
	}
	return set, nil
}

// readPatches checks the rules on their own, so that a mistake is found before all sites are
// compiled with them.
func readPatches(text string) (set *patchSet, err error) {
	if len(text) > largestPatches {
		return nil, errors.New("the file is larger than 1 MiB")
	}
	if err := onlyRules(text); err != nil {
		return nil, err
	}
	for _, rule := range patchLines(text) { // Coraza does not report the later parts of a chain
		if action := reachesFurther(rule); action != "" {
			return nil, fmt.Errorf("%.60s: %s is not possible in this file, it changes what other rules do", rule, action)
		}
	}
	set = &patchSet{sha256: fmt.Sprintf("%x", sha256.Sum256([]byte(text))), loadedAt: time.Now()}
	var problems []error
	learn := func(rule types.RuleMetadata) {
		id := rule.ID()
		if id == afterPatches {
			return
		}
		_, attack := threatOf(rule)
		switch {
		case id < patchFirst || id > patchLast:
			problems = append(problems, fmt.Errorf("rule %d: the number has to be from %d to %d", id, patchFirst, patchLast))
		case !slices.Contains(rule.Tags(), patchTag):
			problems = append(problems, fmt.Errorf("rule %d: the tag %s is missing", id, patchTag))
		case !attack || !strings.Contains(rule.Raw(), "msg:"):
			problems = append(problems, fmt.Errorf("rule %d: it needs msg and a tag attack-..., otherwise its events are not recorded", id))
		}
		set.ids = append(set.ids, id)
	}
	waf, err := compileRules(func() (coraza.WAF, error) {
		return coraza.NewWAF(experimental.WAFConfigWithRuleObserver(coraza.NewWAFConfig().WithDirectives(text+"\n"+ruleAfterPatches), learn))
	})
	closeRules(waf)
	if err == nil && len(problems) > 0 {
		err = problems[0]
	}
	if err != nil && (strings.Contains(err.Error(), "never mind") || strings.Contains(err.Error(), `"secaction"`)) {
		err = errors.New("the last rule is not complete")
	}
	if err != nil {
		return nil, err
	}
	if len(set.ids) > 0 {
		set.text = withoutComments(text) // another note is no reason to compile everything again
	}
	slices.Sort(set.ids)
	return set, nil
}

// ruleAfterPatches stands where the rules of the engine follow. A last rule that ends with a
// backslash or with chain would swallow it, and in a site one of ours.
const (
	afterPatches     = 1
	ruleAfterPatches = `SecAction "id:1,phase:1,deny,nolog,msg:'never mind'"`
)

var farAction = regexp.MustCompile(`(?i)(?:^|,)[\s\\]*(allow|skip|skipAfter|setvar|ctl)\s*(?:[:,\\]|$)`)

// reachesFurther returns the action of a rule that would let requests pass unseen or change other
// rules.
func reachesFurther(rule string) string {
	rule = strings.TrimSuffix(strings.TrimSpace(rule), `"`)
	if m := farAction.FindStringSubmatch(rule[strings.LastIndexByte(rule, '"')+1:]); m != nil {
		return m[1]
	}
	return ""
}

// onlyRules refuses everything that would change more than it adds. It reads lines like Coraza.
func onlyRules(text string) error {
	open := false // the line before ended with a backslash
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		problem := ""
		switch {
		case line == "":
			open = false
			continue
		case line[0] == '#' && !open:
			continue
		case line[0] == '#':
			problem = "a comment inside of a rule"
		case strings.HasSuffix(line, "`"):
			problem = patchesOnlyRule
		case strings.Contains(strings.ToLower(line), "ctl:"):
			problem = "ctl: is not possible in this file"
		case !open:
			if word, _, _ := strings.Cut(line, " "); !strings.EqualFold(word, "SecRule") {
				problem = patchesOnlyRule
			}
		}
		if problem != "" {
			return fmt.Errorf("line %d: %s", i+1, problem)
		}
		open = strings.HasSuffix(line, `\`)
	}
	return nil
}

// withoutComments is for a text that passed onlyRules: there a comment has a line of its own. An
// empty line stays only where it ends a rule.
func withoutComments(text string) string {
	var out []string
	open := false
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); line == "" && !open || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
		open = strings.HasSuffix(line, `\`)
	}
	return strings.Join(out, "\n")
}

// compileRules turns a panic in the compiler into an error.
func compileRules(compile func() (coraza.WAF, error)) (waf coraza.WAF, err error) {
	defer func() {
		if p := recover(); p != nil {
			waf, err = nil, fmt.Errorf("the rules could not be compiled: %v", p)
		}
	}()
	return compile()
}

func closeRules(waf coraza.WAF) {
	if c, ok := waf.(experimental.WAFCloser); ok {
		_ = c.Close()
	}
}

// ---- Rules of the running sites ----------------------------------------------------------

// liveRules are the compiled rules of a site. Only other virtual patches replace them while the
// site runs.
type liveRules struct {
	waf coraza.WAF
	key [sha256.Size]byte // hash of the directives waf was compiled from
}

// waf returns the attack inspection of a site; nil in mode "off". A request asks once and keeps it.
func (sh *siteHandler) waf() coraza.WAF {
	if r := sh.rules.Load(); r != nil {
		return r.waf
	}
	return nil
}

// refreshPatches runs with loadMu held.
func (e *engine) refreshPatches(force bool) bool {
	virtualPatches.get()
	return virtualPatches.refresh(force, func(next *patchSet) error { return e.builder.repatch(e.current.Load().handlers, next.text) })
}

// repatch compiles the rules of all sites with other virtual patches and puts them into use. After
// an error nothing has changed.
func (b *routerBuilder) repatch(handlers []*siteHandler, patches string) error {
	type set struct {
		liveRules
		directives string
		err        error
	}
	sets, of := map[[sha256.Size]byte]*set{}, map[*siteHandler]*set{}
	for _, sh := range handlers {
		if sh.waf() == nil {
			continue
		}
		directives := siteDirectives(sh.cfg, b.defaultPolicy, b.engineOverride, patches)
		key := sha256.Sum256([]byte(directives))
		if sets[key] == nil {
			sets[key] = &set{liveRules: liveRules{key: key}, directives: directives}
		}
		of[sh] = sets[key]
	}
	var all []*set
	for _, s := range sets {
		all = append(all, s)
	}
	inParallel(len(all), func(i int) {
		all[i].waf, all[i].err = compileRules(func() (coraza.WAF, error) { return compileSiteWAF(all[i].directives) })
	})
	for _, s := range all {
		if s.err != nil {
			for _, done := range all {
				closeRules(done.waf)
			}
			return s.err
		}
	}
	before := map[[sha256.Size]byte]coraza.WAF{}
	for sh, s := range of {
		old := sh.rules.Swap(&liveRules{s.waf, s.key})
		before[old.key] = old.waf
	}
	for key, waf := range before {
		b.wafs.forget(key)
		closeRules(waf)
	}
	return nil
}

// forget lets go of rules that no site uses any more, without waiting for the next build.
func (c *wafCache) forget(key [sha256.Size]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.builds, key)
}

// ---- Status ------------------------------------------------------------------------------

type patchStatus struct {
	Rules     []int  `json:"rules"`      // numbers of the rules in use
	SHA256    string `json:"sha256"`     // of the file they come from; empty before the first
	LoadedAt  string `json:"loaded_at"`  // RFC 3339
	LastError string `json:"last_error"` // why the file as it is now is not in use
}

func (p *patchFile) status() patchStatus {
	cur := p.get()
	s := patchStatus{Rules: append([]int{}, cur.ids...), SHA256: cur.sha256, LastError: *p.problem.Load()}
	if !cur.loadedAt.IsZero() {
		s.LoadedAt = cur.loadedAt.UTC().Format(time.RFC3339)
	}
	return s
}

// Sends the regression tests of OWASP CRS (cases.jsonl.gz) to the engine and compares the
// answers with what CRS expects and with the accepted differences in known.txt. Started by
// tests/crs/run.sh, which starts the engine.
//
// Every request goes out byte for byte over a connection of its own, because many are
// malformed on purpose. A line of the PROXY protocol before it gives each test its own
// visitor address: no limit for one visitor gets in the way, and the security log tells
// afterwards which rules matched. "Refused" means that the answer is not that of the
// application behind the engine, whatever its status is.
//
// With -unchanged the same requests also go to CRS without the changes of the engine
// (unchanged.go), and known.txt must tell both kinds of differences apart.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	marker  = "X-Behind-The-Waf" // only the application sets it
	patient = 10 * time.Second   // for one answer
)

// testCase is one line of the table. The same type is in convert/main.go.
type testCase struct {
	Rule   int    `json:"rule"`
	Test   string `json:"test"`
	Refuse bool   `json:"refuse"`
	Raw    string `json:"raw"`
	Base64 string `json:"b64"`
}

func (c testCase) name() string { return strconv.Itoa(c.Rule) + "-" + c.Test }
func (c testCase) family() int  { return c.Rule / 1000 }

func (c testCase) bytes() []byte {
	if c.Base64 != "" {
		b, _ := base64.StdEncoding.DecodeString(c.Base64)
		return b
	}
	return []byte(c.Raw)
}

// target is a site of the engine under one policy.
type target struct {
	name  string // strict | standard
	level int    // paranoia level of that policy
	addr  string
	logs  string // security log of the engine; empty = not the engine, but unchanged CRS
}

// result is what happened to one test at one site.
type result struct {
	refused bool
	status  int    // 0 = the engine closed the connection without an answer
	rules   string // from the security log: "942100 ARGS:q; ..."
	action  string // blocked | detected, from the security log
	err     error  // no usable answer: neither refused nor passed
}

func main() {
	table := flag.String("cases", "tests/crs/cases.jsonl.gz", "table of the tests")
	knownFile := flag.String("known", "tests/crs/known.txt", "accepted differences")
	rules := flag.String("rules", "deployment/dev/coraza/crs/rules/@owasp_crs", "rule files of CRS that the engine uses")
	origin := flag.String("origin", "127.0.0.1:18694", "address for the application behind the engine")
	only := flag.String("only", "", "send only this rule or test (942100 or 942100-3) and show each answer")
	propose := flag.Bool("propose", false, "print the lines that known.txt would need for this result")
	report := flag.String("report", "", "also write the tables to this file (Markdown)")
	var targets, references []target
	flag.Func("site", "NAME,LEVEL,ADDRESS,LOGS of a site; may be repeated", func(s string) error {
		f := strings.SplitN(s, ",", 4)
		if len(f) != 4 {
			return errors.New("expected NAME,LEVEL,ADDRESS,LOGS")
		}
		level, err := strconv.Atoi(f[1])
		targets = append(targets, target{f[0], level, f[2], f[3]})
		return err
	})
	flag.Func("unchanged", "NAME,ADDRESS of unchanged CRS with the settings of site NAME; may be repeated", func(s string) error {
		name, addr, _ := strings.Cut(s, ",")
		references = append(references, target{name: name, addr: addr})
		return nil
	})
	flag.Parse()

	version, cases, err := readCases(*table)
	check(err)
	levels, err := readLevels(*rules)
	check(err)
	content, err := os.ReadFile(*knownFile)
	check(err)
	known, err := readKnown(string(content), cases)
	check(err)
	listener, err := net.Listen("tcp", *origin)
	check(err)
	go func() { _ = http.Serve(listener, http.HandlerFunc(application)) }()

	if *only != "" {
		show(cases, append(targets, references...), *only)
		return
	}
	out := &bytes.Buffer{}
	fmt.Fprintf(out, "Tests of OWASP CRS %s, rules of CRS %s, %s\n\n", version, rulesVersion(*rules), time.Now().Format("2006-01-02"))
	if gone := withoutRule(cases, levels); len(gone) > 0 {
		fmt.Fprintf(out, "Not compared, because these rules of CRS do not have them any more: %s\n\n", strings.Join(gone, ", "))
	}
	results, unchanged := map[string][]result{}, map[string][]result{}
	for _, t := range references {
		unchanged[t.name] = t.run(cases)
	}
	var problems []string
	for _, t := range targets {
		began := time.Now()
		got := t.run(cases)
		results[t.name] = got
		problems = append(problems, compare(cases, got, unchanged[t.name], levels, known, t)...)
		summary(out, cases, got, levels, t, time.Since(began))
	}
	if len(targets) == 2 {
		onlyFirst(out, cases, levels, targets, results)
	}
	why(out, cases, results, levels, targets, known)
	if len(references) > 0 {
		sideBySide(out, cases, results, unchanged, levels, targets)
	}
	fmt.Print(out)
	if *report != "" {
		check(os.WriteFile(*report, out.Bytes(), 0o644))
	}
	if *propose {
		fmt.Print("\n" + proposal(cases, results, unchanged, levels, targets, known))
	}
	if len(problems) > 0 {
		fmt.Printf("\nFAIL: %d results are not as expected (tests/crs/known.txt):\n", len(problems))
		for i, p := range problems {
			if i == 40 {
				fmt.Printf("  ... and %d more\n", len(problems)-i)
				break
			}
			fmt.Println("  " + p)
		}
		fmt.Println("Look at one with: ONLY=" + strings.TrimSuffix(strings.Fields(problems[0])[1], ":") + " tests/crs/run.sh")
		os.Exit(1)
	}
	fmt.Println("\nOK: every result is as expected or stands in tests/crs/known.txt with its reason.")
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(2)
	}
}

// application answers every request that comes through.
func application(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	w.Header().Set(marker, "yes")
	w.Header().Set("Content-Type", "text/plain")
	_, _ = io.WriteString(w, "ok\n")
}

// ---- Files -------------------------------------------------------------------------------

func readCases(name string) (version string, cases []testCase, err error) {
	f, err := os.Open(name)
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		return "", nil, err
	}
	lines := json.NewDecoder(z)
	var head struct {
		CRS      string `json:"crs"`
		Requests int    `json:"requests"`
	}
	if err := lines.Decode(&head); err != nil {
		return "", nil, err
	}
	for lines.More() {
		var c testCase
		if err := lines.Decode(&c); err != nil {
			return "", nil, err
		}
		cases = append(cases, c)
	}
	if len(cases) == 0 || len(cases) != head.Requests {
		return "", nil, fmt.Errorf("%s has %d tests, its first line says %d", name, len(cases), head.Requests)
	}
	return head.CRS, cases, nil
}

var (
	ruleID  = regexp.MustCompile(`"id:(\d+),`)
	ruleTag = regexp.MustCompile(`paranoia-level/(\d)`)
	comment = regexp.MustCompile(`(?m)^\s*#.*$`)
	release = regexp.MustCompile(`OWASP CRS ver\.(\S+)`)
)

// readLevels finds the paranoia level of every rule. Rules without one always run.
func readLevels(dir string) (map[int]int, error) {
	files, _ := filepath.Glob(filepath.Join(dir, "*.conf"))
	levels := map[int]int{}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		text := comment.ReplaceAllString(string(b), "")
		found := ruleID.FindAllStringSubmatchIndex(text, -1)
		for i, at := range found {
			end := len(text)
			if i+1 < len(found) {
				end = found[i+1][0]
			}
			id, _ := strconv.Atoi(text[at[2]:at[3]])
			levels[id] = 1
			if tag := ruleTag.FindStringSubmatch(text[at[0]:end]); tag != nil {
				levels[id], _ = strconv.Atoi(tag[1])
			}
		}
	}
	if len(levels) < 100 {
		return nil, fmt.Errorf("no rules of CRS in %s", dir)
	}
	return levels, nil
}

func rulesVersion(dir string) string {
	b, _ := os.ReadFile(filepath.Join(dir, "REQUEST-901-INITIALIZATION.conf"))
	if m := release.FindSubmatch(b); m != nil {
		return string(m[1])
	}
	return "unknown"
}

// accepted is an accepted difference; readKnown returns them by "strict 942100-3".
type accepted struct {
	line   int
	class  string // the first word of the reason, one of classes
	reason string
}

// classes of reasons, in the order of the report.
var classes = []struct{ name, meaning string }{
	{"crs", "the same with unchanged CRS"},
	{"tuned", "changed on purpose, so that ordinary requests pass"},
	{"setting", "a setting of the site decides about it"},
	{"hole", "gap that is still open"},
	{"alarm", "false alarm of our own that is still open"},
}

// readKnown reads lines of the form
//
//	missed 943110 strict:1-9,13 standard:1-9 tuned: reason in words
//
// "missed": CRS expects a match and the request reaches the application. "refused": CRS
// expects that this rule does not match, and the request is refused all the same.
func readKnown(content string, cases []testCase) (map[string]accepted, error) {
	exists := map[string]testCase{}
	for _, c := range cases {
		exists[c.name()] = c
	}
	known := map[string]accepted{}
	for i, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		bad := func(why string) error { return fmt.Errorf("known.txt line %d: %s", i+1, why) }
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "missed" && f[0] != "refused" {
			return nil, bad("expected: missed|refused RULE SITE:TESTS... REASON")
		}
		rest := f[2:]
		sites := map[string]string{}
		for len(rest) > 0 {
			site, tests, ok := strings.Cut(rest[0], ":")
			if !ok || tests == "" {
				break
			}
			sites[site], rest = tests, rest[1:]
		}
		reason := strings.Join(rest, " ")
		class, _, _ := strings.Cut(reason, ":")
		if len(sites) == 0 || !slices.ContainsFunc(classes, func(c struct{ name, meaning string }) bool { return c.name == class }) {
			return nil, bad("needed: a list of tests, then crs:, tuned:, setting:, hole: or alarm: and the reason")
		}
		for site, list := range sites {
			tests, err := expand(list)
			if err != nil {
				return nil, bad(err.Error())
			}
			for _, test := range tests {
				c, ok := exists[f[1]+"-"+test]
				if !ok {
					return nil, bad("there is no test " + f[1] + "-" + test)
				}
				if c.Refuse != (f[0] == "missed") {
					return nil, bad("CRS expects the opposite for " + c.name())
				}
				key := site + " " + c.name()
				if _, twice := known[key]; twice {
					return nil, bad(key + " is there twice")
				}
				known[key] = accepted{i + 1, class, reason}
			}
		}
	}
	return known, nil
}

// expand turns "1-3,7,8.2" into single tests.
func expand(list string) ([]string, error) {
	var out []string
	for _, part := range strings.Split(list, ",") {
		from, to, isRange := strings.Cut(part, "-")
		if !isRange {
			out = append(out, part)
			continue
		}
		a, err1 := strconv.Atoi(from)
		b, err2 := strconv.Atoi(to)
		if err1 != nil || err2 != nil || b < a || b-a > 10000 {
			return nil, fmt.Errorf("%q is no range of tests", part)
		}
		for n := a; n <= b; n++ {
			out = append(out, strconv.Itoa(n))
		}
	}
	return out, nil
}

// shorten is the opposite of expand.
func shorten(tests []string) string {
	var out []string
	for i := 0; i < len(tests); {
		first, err := strconv.Atoi(tests[i])
		end := i + 1
		for err == nil && end < len(tests) && tests[end] == strconv.Itoa(first+end-i) {
			end++
		}
		if end-i > 2 {
			out = append(out, tests[i]+"-"+tests[end-1])
		} else {
			out = append(out, tests[i:end]...)
		}
		i = end
	}
	return strings.Join(out, ",")
}

// ---- Sending -----------------------------------------------------------------------------

// run sends all tests with six connections. Those that must pass come first: the security
// log writes only a few thousand lines per minute in full, and for a false alarm it matters
// which rule it was.
func (t target) run(cases []testCase) []result {
	out := make([]result, len(cases))
	order := make([]int, 0, len(cases))
	for _, refuse := range []bool{false, true} {
		for i, c := range cases {
			if c.Refuse == refuse {
				order = append(order, i)
			}
		}
	}
	next := make(chan int)
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for i := range next {
				out[i] = t.send(cases[i].bytes(), i)
			}
		})
	}
	for _, i := range order {
		next <- i
	}
	close(next)
	wg.Wait()
	t.readLog(out)
	return out
}

// visitor gives test i an address of the range for measurements (RFC 2544).
func visitor(i int) string { return fmt.Sprintf("198.18.%d.%d", i>>8, i&255) }

func (t target) send(request []byte, i int) result {
	var r result
	for try := range 3 {
		if r = t.sendOnce(request, i); r.err == nil {
			break
		}
		time.Sleep(time.Duration(try+1) * 200 * time.Millisecond)
	}
	return r
}

func (t target) sendOnce(request []byte, i int) result {
	c, err := net.DialTimeout("tcp", t.addr, patient)
	if err != nil {
		return result{err: err}
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(patient))
	_, port, _ := net.SplitHostPort(c.LocalAddr().String())
	// The engine may answer and close before it has read everything, so an error of writing
	// says nothing yet.
	if t.logs != "" {
		request = append(fmt.Appendf(nil, "PROXY TCP4 %s 127.0.0.1 %s 80\r\n", visitor(i), port), request...)
	}
	_, _ = c.Write(request)
	reader := bufio.NewReader(c)
	for {
		answer, err := http.ReadResponse(reader, nil)
		if err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() {
				return result{err: errors.New("no answer within " + patient.String())}
			}
			return result{refused: true}
		}
		if answer.StatusCode < 200 { // 100 Continue
			continue
		}
		if answer.StatusCode == http.StatusServiceUnavailable {
			return result{err: errors.New("the engine is too busy (503)")}
		}
		return result{refused: answer.Header.Get(marker) == "", status: answer.StatusCode}
	}
}

// readLog adds what the engine has written about each request.
func (t target) readLog(results []result) {
	if t.logs == "" {
		return
	}
	seen := map[string][2]string{}
	for range 20 { // the engine writes a moment later
		before := len(seen)
		files, _ := filepath.Glob(filepath.Join(t.logs, "*.jsonl"))
		for _, name := range files {
			b, _ := os.ReadFile(name)
			for _, line := range bytes.Split(b, []byte("\n")) {
				var e struct {
					Client  string `json:"client_ip"`
					Action  string `json:"action"`
					Rule    string `json:"rule_id"`
					Threat  string `json:"threat"`
					Matched string `json:"matched_vars"`
				}
				if json.Unmarshal(line, &e) == nil && e.Client != "" {
					what := e.Matched
					if what == "" {
						what = strings.TrimSpace(e.Rule + " " + e.Threat)
					}
					seen[e.Client] = [2]string{e.Action, what}
				}
			}
		}
		if before > 0 && before == len(seen) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for i := range results {
		if e, ok := seen[visitor(i)]; ok {
			results[i].action, results[i].rules = e[0], e[1]
		}
	}
}

// show sends single tests one after the other and prints everything about them.
func show(cases []testCase, targets []target, only string) {
	shown := 0
	for i, c := range cases {
		if c.name() != only && strconv.Itoa(c.Rule) != only {
			continue
		}
		shown++
		want := "must pass"
		if c.Refuse {
			want = "must be refused"
		}
		request := c.bytes()
		if len(request) > 2000 {
			request = append(request[:2000:2000], "..."...)
		}
		fmt.Printf("---- %s: %s\n%q\n", c.name(), want, request)
		for _, t := range targets {
			r := make([]result, len(cases))
			r[i] = t.send(c.bytes(), i)
			t.readLog(r)
			name := t.name
			if t.logs == "" {
				name += ", unchanged CRS"
			}
			fmt.Printf("  %-24s %s\n", name, r[i])
		}
	}
	if shown == 0 {
		check(errors.New("no test " + only))
	}
}

func (r result) String() string {
	switch {
	case r.err != nil:
		return r.err.Error()
	case r.refused:
		return strings.TrimSpace(fmt.Sprintf("refused (%d) %s", r.status, r.rules))
	case r.rules != "":
		return "passed, but recorded: " + r.rules
	}
	return "passed"
}

// ---- Comparing ---------------------------------------------------------------------------

// counts reports whether a site has the rule of the test at all. What must pass counts also
// when this version of CRS has no such rule.
func (t target) counts(c testCase, levels map[int]int) bool {
	level, ok := levels[c.Rule]
	return level <= t.level && (ok || !c.Refuse)
}

// withoutRule lists the attacks for rules that this version of CRS does not have.
func withoutRule(cases []testCase, levels map[int]int) []string {
	var out []string
	for _, c := range cases {
		if _, ok := levels[c.Rule]; !ok && c.Refuse {
			out = append(out, c.name())
		}
	}
	return out
}

func compare(cases []testCase, results, unchanged []result, levels map[int]int, known map[string]accepted, t target) []string {
	var out []string
	for i, c := range cases {
		r := results[i]
		k, isKnown := known[t.name+" "+c.name()]
		say := func(format string, args ...any) {
			out = append(out, fmt.Sprintf("%s %s: ", t.name, c.name())+fmt.Sprintf(format, args...))
		}
		switch {
		case !t.counts(c, levels):
			if isKnown {
				say("this policy does not have the rule, take it out of line %d", k.line)
			}
		case r.err != nil:
			say("%v", r.err)
		case r.refused == c.Refuse && isKnown:
			say("is as CRS expects now, take it out of line %d", k.line)
		case r.refused != c.Refuse && !isKnown && c.Refuse:
			say("an attack gets through (%s)", r)
		case r.refused != c.Refuse && !isKnown:
			say("a false alarm (%s)", r)
		case isKnown && unchanged != nil && unchanged[i].err == nil && (k.class == "crs") != (unchanged[i].refused != c.Refuse):
			say("line %d says %q, but unchanged CRS: %s", k.line, k.class, unchanged[i])
		}
	}
	return out
}

var families = map[int]string{911: "Methods", 913: "Scanners", 920: "Protocol", 921: "Protocol attacks", 922: "Multipart", 930: "Files (LFI)",
	931: "Remote files (RFI)", 932: "Shell commands", 933: "PHP", 934: "Node.js, SSRF and others", 941: "Cross-site scripting", 942: "SQL injection",
	943: "Session fixation", 944: "Java", 949: "Score"}

func summary(out io.Writer, cases []testCase, results []result, levels map[int]int, t target, took time.Duration) {
	type row struct{ attacks, refused, honest, passed, above, aboveRefused int }
	rows := map[int]*row{}
	total := &row{}
	statuses := map[int]int{}
	for i, c := range cases {
		if rows[c.family()] == nil {
			rows[c.family()] = &row{}
		}
		for _, r := range []*row{rows[c.family()], total} {
			switch {
			case !t.counts(c, levels) && c.Refuse:
				r.above++
				if results[i].refused {
					r.aboveRefused++
				}
			case !t.counts(c, levels):
			case c.Refuse:
				r.attacks++
				if results[i].refused {
					r.refused++
				}
			default:
				r.honest++
				if !results[i].refused && results[i].err == nil {
					r.passed++
				}
			}
		}
		if results[i].refused {
			statuses[results[i].status]++
		}
	}
	fmt.Fprintf(out, "Policy %s (rules up to paranoia level %d)\n\n", t.name, t.level)
	fmt.Fprintln(out, "| Family | Attacks refused | Share | Tests that must not match, passed | Attacks of higher levels, refused all the same |")
	fmt.Fprintln(out, "| --- | ---: | ---: | ---: | ---: |")
	line := func(name string, r *row) {
		share := "-"
		if r.attacks > 0 {
			share = fmt.Sprintf("%.1f%%", 100*float64(r.refused)/float64(r.attacks))
		}
		fmt.Fprintf(out, "| %s | %d of %d | %s | %d of %d | %d of %d |\n", name, r.refused, r.attacks, share, r.passed, r.honest, r.aboveRefused, r.above)
	}
	for _, f := range slices.Sorted(maps.Keys(rows)) {
		line(fmt.Sprintf("%d %s", f, families[f]), rows[f])
	}
	line("**All**", total)
	fmt.Fprintf(out, "\nAnswers of the refused ones:")
	for _, s := range slices.Sorted(maps.Keys(statuses)) {
		if s == 0 {
			fmt.Fprintf(out, " closed %d,", statuses[s])
		} else {
			fmt.Fprintf(out, " %d %d,", s, statuses[s])
		}
	}
	fmt.Fprintf(out, " in %.1f s.\n\n", took.Seconds())
}

// onlyFirst lists the attacks that the first site refuses and the second lets through.
func onlyFirst(out io.Writer, cases []testCase, levels map[int]int, targets []target, results map[string][]result) {
	a, b := targets[0], targets[1]
	higher, score := map[int]int{}, map[int]int{}
	n := 0
	for i, c := range cases {
		if !c.Refuse || !a.counts(c, levels) || !results[a.name][i].refused || results[b.name][i].refused || results[b.name][i].err != nil {
			continue
		}
		n++
		if b.counts(c, levels) {
			score[c.Rule]++
		} else {
			higher[c.Rule]++
		}
	}
	list := func(m map[int]int) string {
		var parts []string
		for _, rule := range slices.Sorted(maps.Keys(m)) {
			parts = append(parts, fmt.Sprintf("%d (%d)", rule, m[rule]))
		}
		if parts == nil {
			return "none"
		}
		return strings.Join(parts, ", ")
	}
	fmt.Fprintf(out, "Refused with %s only: %d attacks\n\n", a.name, n)
	fmt.Fprintf(out, "- by rules that %s does not have: %s\n", b.name, list(higher))
	fmt.Fprintf(out, "- by rules that both have: %s\n", list(score))
}

// why counts the accepted differences by kind of reason, and names the open ones.
func why(out io.Writer, cases []testCase, results map[string][]result, levels map[int]int, targets []target, known map[string]accepted) {
	count := map[string]int{}
	open := map[int]string{}
	for _, t := range targets {
		for i, c := range cases {
			k, ok := known[t.name+" "+c.name()]
			if !ok || !t.counts(c, levels) || results[t.name][i].refused == c.Refuse {
				continue
			}
			count[fmt.Sprint(t.name, k.class, c.Refuse)]++
			if k.class == "hole" || k.class == "alarm" {
				open[k.line] = fmt.Sprintf("%d %s", c.Rule, k.reason)
			}
		}
	}
	fmt.Fprint(out, "\nWhy the others are not as CRS expects (tests/crs/known.txt)\n\n| Reason |")
	rule := "\n| --- |"
	for _, t := range targets {
		fmt.Fprintf(out, " %s: attacks that pass | %s: refused without this rule |", t.name, t.name)
		rule += " ---: | ---: |"
	}
	fmt.Fprintln(out, rule)
	for _, class := range classes {
		fmt.Fprintf(out, "| %s: %s |", class.name, class.meaning)
		for _, t := range targets {
			fmt.Fprintf(out, " %d | %d |", count[fmt.Sprint(t.name, class.name, true)], count[fmt.Sprint(t.name, class.name, false)])
		}
		fmt.Fprintln(out)
	}
	fmt.Fprintln(out)
	for _, line := range slices.Sorted(maps.Keys(open)) {
		fmt.Fprintf(out, "- %s\n", open[line])
	}
}

// sideBySide compares the totals with those of unchanged CRS.
func sideBySide(out io.Writer, cases []testCase, results, unchanged map[string][]result, levels map[int]int, targets []target) {
	fmt.Fprint(out, "\nThe same with unchanged CRS (same rules, levels and thresholds)\n\n")
	fmt.Fprintln(out, "| Policy | Attacks | refused here | refused by unchanged CRS | Tests that must not match | refused here | refused by unchanged CRS |")
	fmt.Fprintln(out, "| --- | ---: | ---: | ---: | ---: | ---: | ---: |")
	for _, t := range targets {
		if unchanged[t.name] == nil {
			continue
		}
		var n [2]int
		var here, there [2]int
		for i, c := range cases {
			if !t.counts(c, levels) {
				continue
			}
			kind := 0
			if !c.Refuse {
				kind = 1
			}
			n[kind]++
			if results[t.name][i].refused {
				here[kind]++
			}
			if unchanged[t.name][i].refused {
				there[kind]++
			}
		}
		fmt.Fprintf(out, "| %s | %d | %d | %d | %d | %d | %d |\n", t.name, n[0], here[0], there[0], n[1], here[1], there[1])
	}
}

// proposal prints known.txt for these results. Reasons that are there stay; for new ones it
// names what unchanged CRS does too, and leaves "?" where a person has to say why.
func proposal(cases []testCase, results, unchanged map[string][]result, levels map[int]int, targets []target, known map[string]accepted) string {
	type key struct {
		kind   string
		rule   int
		reason string
	}
	tests := map[key]map[string][]string{}
	for _, t := range targets {
		for i, c := range cases {
			r := results[t.name][i]
			if !t.counts(c, levels) || r.err != nil || r.refused == c.Refuse {
				continue
			}
			k := key{"missed", c.Rule, known[t.name+" "+c.name()].reason}
			if !c.Refuse {
				k.kind = "refused"
			}
			if u := unchanged[t.name]; k.reason == "" && u != nil && u[i].refused == r.refused {
				k.reason = "crs: passes there, too"
				if r.refused {
					k.reason = "crs: refused there, too"
				}
			} else if k.reason == "" {
				k.reason = "?"
			}
			if tests[k] == nil {
				tests[k] = map[string][]string{}
			}
			tests[k][t.name] = append(tests[k][t.name], c.Test)
		}
	}
	keys := slices.SortedFunc(maps.Keys(tests), func(a, b key) int {
		return strings.Compare(fmt.Sprint(a.kind, a.rule, a.reason), fmt.Sprint(b.kind, b.rule, b.reason))
	})
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s %d", k.kind, k.rule)
		for _, t := range targets {
			if list := tests[k][t.name]; list != nil {
				fmt.Fprintf(&b, " %s:%s", t.name, shorten(list))
			}
		}
		fmt.Fprintf(&b, " %s\n", k.reason)
	}
	return b.String()
}

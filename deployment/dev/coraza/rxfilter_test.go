package main

import (
	"math/rand"
	"sort"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

// The quick test must never keep a rule from finding something. All expressions of the
// rules are run with and without it on texts made of the very words they look for.
func TestWordFilterChangesNothing(t *testing.T) {
	if _, err := buildSiteWAF(site{Domain: "a.test", Mode: "block", Policy: "strict"}, "strict", ""); err != nil {
		t.Fatal(err)
	}
	scanner := rxCompiled.scan.Load()
	rng := rand.New(rand.NewSource(1))
	glue := []string{" ", "", "'", "\"", ";", "(", ")", "=", "|", "`", "$(", "/", "\\", "<", ">", "\n", "1", "a", "--", "#", ".", ":", "&", "{", "}", "%", ",", "\u212a", "\u017f", "é"}
	word := func() string {
		set := rxCompiled.sets[rng.Intn(len(rxCompiled.sets))]
		w := set[rng.Intn(len(set))]
		if rng.Intn(3) == 0 {
			w = strings.ToUpper(w)
		}
		return w
	}
	matches, skipped := 0, 0
	rounds := 700
	if testing.Short() {
		rounds = 100
	}
	for range rounds {
		var b strings.Builder
		for range 1 + rng.Intn(12) {
			b.WriteString(word())
			b.WriteString(glue[rng.Intn(len(glue))])
		}
		text := b.String()
		found := scanner.scan(text)
		for expr, op := range rxCompiled.byRE {
			may := found == nil
			if !may {
				may = true
				for _, n := range op.needs {
					may = may && found[n/64]&(1<<(n%64)) != 0
				}
			}
			if !may {
				skipped++
			}
			matched := op.re.MatchString(text)
			if op.dfa != nil {
				if got, ok := op.dfa.match(text); ok && got != matched {
					t.Fatalf("the table says %v\ntext %q\nexpression %.300s", got, text, expr)
				}
			}
			if matched {
				matches++
				if !may {
					t.Fatalf("the filter hides a match\ntext %q\nexpression %.300s\nneeds %d sets", text, expr, len(op.needs))
				}
			}
		}
	}
	if matches < rounds || skipped < rounds*50 {
		t.Errorf("only %d matches and %d skipped: the test proves little", matches, skipped)
	}
}

func TestNeededWords(t *testing.T) {
	for expr, want := range map[string]string{
		`(?i)union\s+select`: "\t|\n|\f|\r|  select union",
		`a(?:bc|bd)+x`:       "a bc|bd x",
		`(?:foo)?bar`:        "bar|foobar",
		`[^a]+`:              "",
		`foo|[^a]`:           "",
		`^$`:                 "",
		`[Kk]ey`:             "key",
		`(?i)größe`:          "",
	} {
		var got []string
		for _, set := range neededWords(expr) {
			got = append(got, strings.Join(set, "|"))
		}
		sort.Strings(got)
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %q, want %q", expr, strings.Join(got, " "), want)
		}
	}
}

// Our operator replaces the one of Coraza and must not fall behind it.
func TestPatternsAreReadLikeCorazaReadsThem(t *testing.T) {
	waf, err := buildSiteWAF(site{Domain: "a.test", Mode: "block"}, "basic", "")
	if err != nil {
		t.Fatal(err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	for _, c := range []struct {
		expr, value string
		negated     bool // the rule has !@rx
		want        bool
	}{
		{`^[a-z]+$`, "aman", false, true},
		{`^[a-z]+$`, "aman\n<script>", false, false}, // one good line is not enough
		{`^[a-z]+$`, "<script>\naman", true, false},
		{`(?m)^[a-z]+$`, "<script>\naman", false, true},
		{`a.c`, "a\nc", false, true},
		{`union\s+select`, "union\vselect", false, true},
		{`union[\s(]+select`, "union\v(select", false, true},
		{`^\S+$`, "a\vb", false, false},
		{`(?i)^kelas$`, "KELAS", false, true},
		{`(?i)^kelas$`, "\u212aelas", false, false},
		{`^.{6,}$`, "éééa", false, true}, // seven bytes
		{`^.{6,}$`, "éééa", true, false},
		{`^.{6,}$`, "abcde", false, false},
		{`\xbc.`, "\xbc\xbe", false, true},
	} {
		op, err := newRXOperator(plugintypes.OperatorOptions{Arguments: c.expr})
		if err != nil {
			t.Fatal(err)
		}
		if c.negated {
			op.(interface{ CharMatchOnly() }).CharMatchOnly()
		}
		if got := op.Evaluate(tx.(plugintypes.TransactionState), c.value); got != c.want {
			t.Errorf("%s with %q, negated %v: %v", c.expr, c.value, c.negated, got)
		}
	}
}

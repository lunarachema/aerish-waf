// go test tests/crs/send.go tests/crs/send_test.go
package main

import (
	"slices"
	"strings"
	"testing"
)

var few = []testCase{{Rule: 942100, Test: "1", Refuse: true}, {Rule: 942100, Test: "2", Refuse: true}, {Rule: 942100, Test: "3"},
	{Rule: 942100, Test: "8.2", Refuse: true}, {Rule: 942101, Test: "1", Refuse: true}}

func TestListsOfTests(t *testing.T) {
	for list, want := range map[string]string{"1-4": "1 2 3 4", "1,3": "1 3", "8.2,9-11": "8.2 9 10 11", "7": "7"} {
		got, err := expand(list)
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s: %v %v", list, got, err)
		}
	}
	for _, list := range []string{"3-1", "a-b", "1-99999999"} {
		if _, err := expand(list); err == nil {
			t.Errorf("%s is no list of tests", list)
		}
	}
	if got := shorten([]string{"1", "2", "3", "5", "6", "8.1", "8.2", "9"}); got != "1-3,5,6,8.1,8.2,9" {
		t.Error(got)
	}
}

func TestKnownDifferencesAreChecked(t *testing.T) {
	good := "# comment\nmissed 942100 strict:1,2 standard:1 tuned: a word\nrefused 942100 strict:3 crs: another rule\n"
	known, err := readKnown(good, few)
	if err != nil || len(known) != 4 || known["strict 942100-2"].class != "tuned" || known["strict 942100-3"].reason != "crs: another rule" {
		t.Fatalf("%v %v", known, err)
	}
	for _, bad := range []string{
		"missed 942100 strict:1",                                         // no reason
		"missed 942100 strict:1 because",                                 // no kind of reason
		"missed 942100 tuned: which tests?",                              // no tests
		"missed 942100 strict:9 tuned: no such test",                     //
		"missed 942100 strict:3 tuned: the wrong way",                    // CRS expects no match there
		"refused 942100 strict:1 tuned: the wrong way",                   //
		"passed 942100 strict:1 tuned: not a word of ours",               //
		"missed 942100 strict:1 tuned: a\nmissed 942100 strict:1 crs: b", // twice
	} {
		if _, err := readKnown(bad, few); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

// Every change must be noticed, in both directions, and also a line that is not true.
func TestEveryDifferenceIsReported(t *testing.T) {
	site := target{name: "strict", level: 3}
	levels := map[int]int{942100: 1, 942101: 4}
	asExpected := []result{{refused: true}, {refused: true}, {}, {refused: true}, {}}
	knownTwo, _ := readKnown("missed 942100 strict:2 tuned: a word", few)
	withTwo := slices.Clone(asExpected)
	withTwo[1].refused = false
	changed := func(i int, r result) []result {
		out := slices.Clone(asExpected)
		out[i] = r
		return out
	}
	for name, c := range map[string]struct {
		results, unchanged []result
		known              map[string]accepted
		want               string
	}{
		"as CRS expects":                  {results: asExpected},
		"an accepted one":                 {results: withTwo, known: knownTwo},
		"an attack passes":                {results: changed(0, result{}), want: "942100-1: an attack gets through"},
		"a false alarm":                   {results: changed(2, result{refused: true, status: 403}), want: "942100-3: a false alarm (refused (403))"},
		"accepted, but good now":          {results: asExpected, known: knownTwo, want: "942100-2: is as CRS expects now"},
		"no answer is not refused":        {results: changed(0, result{err: errTest}), want: "942100-1: no answer"},
		"tuned, but CRS does the same":    {results: withTwo, known: knownTwo, unchanged: withTwo, want: `says "tuned", but unchanged CRS: passed`},
		"tuned, and CRS really does more": {results: withTwo, known: knownTwo, unchanged: asExpected},
	} {
		got := strings.Join(compare(few, c.results, c.unchanged, levels, c.known, site), "\n")
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

type testError struct{}

func (testError) Error() string { return "no answer" }

var errTest = testError{}

func TestTableAndLevels(t *testing.T) {
	version, cases, err := readCases("cases.jsonl.gz")
	if err != nil || version == "" || len(cases) < 4000 {
		t.Fatal(version, len(cases), err)
	}
	seen := map[string]bool{}
	for _, c := range cases {
		if seen[c.name()] || len(c.bytes()) == 0 {
			t.Error("twice or empty:", c.name())
		}
		seen[c.name()] = true
	}
	levels, err := readLevels("../../deployment/dev/coraza/crs/rules/@owasp_crs")
	if err != nil {
		t.Fatal(err)
	}
	for rule, want := range map[int]int{942100: 1, 942120: 2, 920272: 3, 944300: 3, 920273: 4, 949110: 1} {
		if levels[rule] != want {
			t.Errorf("rule %d: level %d, want %d", rule, levels[rule], want)
		}
	}
	if gone := withoutRule(cases, levels); len(gone) > 0 {
		t.Errorf("not in the rules of the engine: %v", gone)
	}
	// 942100 has level 1, 942101 level 4 and 942102 is gone: only the first counts for an attack.
	site, own := target{level: 3}, map[int]int{942100: 1, 942101: 4}
	for i, c := range []testCase{{Rule: 942100, Refuse: true}, {Rule: 942102}, {Rule: 942101, Refuse: true}, {Rule: 942102, Refuse: true}, {Rule: 942101}} {
		if site.counts(c, own) != (i < 2) {
			t.Errorf("%+v", c)
		}
	}
}

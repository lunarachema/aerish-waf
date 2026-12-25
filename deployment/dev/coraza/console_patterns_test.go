package main

import (
	"encoding/json"
	"os"
	"regexp"
	"testing"
)

// The Console checks expressions with its own copy of the RE2 grammar
// (deployment/local/console/lib/re2.js). Both sides are tested with the same cases.
func TestConsoleJudgesExpressionsLikeTheEngine(t *testing.T) {
	b, err := os.ReadFile("../../local/console/test/re2-cases.json")
	if err != nil {
		t.Skip("the Console sources are not next to the engine: ", err)
	}
	var cases []struct {
		Pattern string `json:"pattern"`
		Sample  string `json:"sample"`
		CI      bool   `json:"ci"`
		Valid   bool   `json:"valid"`
		Match   bool   `json:"match"`
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		p := c.Pattern
		if c.CI {
			p = "(?i)" + p
		}
		re, err := regexp.Compile(p)
		if (err == nil) != c.Valid {
			t.Errorf("%q: valid=%v, the Console says %v", p, err == nil, c.Valid)
		} else if err == nil && re.MatchString(c.Sample) != c.Match {
			t.Errorf("%q on %q: the Console says %v", p, c.Sample, c.Match)
		}
	}
}

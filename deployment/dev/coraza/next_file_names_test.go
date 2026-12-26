package main

import (
	"math/rand"
	"testing"

	"github.com/corazawaf/libinjection-go"
)

func TestNextFileNamesPass(t *testing.T) {
	const signs = "0123456789abcdefghijklmnopqrstuvwxyz_-"
	names := []string{"0-rtjjt--jeyu.js", "9283--axnfai7.css", "7--jyork974yi.js.map", "1.--pa9izvv7pgf.png"}
	rnd := rand.New(rand.NewSource(1))
	for len(names) < 24 {
		name := make([]byte, 13)
		for i := range name {
			name[i] = signs[rnd.Intn(len(signs))]
		}
		if sql, _ := libinjection.IsSQLi(string(name) + ".js"); sql { // the others passed before as well
			names = append(names, string(name)+".js")
		}
	}
	for _, policy := range []string{"basic", "standard", "strict"} {
		for _, name := range names {
			for _, folder := range []string{"/_next/static/chunks/", "/_next/static/media/", "/_next/static/SOEIkn5x1K5s50dO7rmck/"} {
				if h := probeHeaders(t, policy, folder+name, nil); h.block || len(h.rules) > 0 {
					t.Errorf("%s %s: blocked %v, rules %v", policy, folder+name, h.block, h.rules)
				}
			}
		}
	}
}

// Other folders, other signs and everything beside the path are checked as before.
func TestSQLInFileNamesStaysBlocked(t *testing.T) {
	const file = "/_next/static/chunks/0-rtjjt--jeyu.js"
	for _, policy := range []string{"standard", "strict"} {
		for _, target := range []string{
			"/siswa/0-rtjjt--jeyu.js",
			"/siswa/5--",
			"/api/_next/static/0-rtjjt--jeyu.js",
			"/_next/image/0-rtjjt--jeyu.js",
			"/_next/staticx/0-rtjjt--jeyu.js",
			"/_next/static/../../siswa/5--",
			"/_next/static/%2e%2e/%2e%2e/siswa/5--",
			"/_next/static/chunks/1%27%20OR%20%271%27=%271",
			"/_next/static/chunks/1%20OR%201=1--%20.js",
			"/_next/static/chunks/1%20UNION%20SELECT%20password%20FROM%20users--.js",
			"/_next/static/chunks/0-rtjjt--jeyu.js%0a%27%20OR%20%271%27=%271",
			"/_next/static/chunks/0-rtjjt--jeyu.js%27--",
			file + "?q=%27%20OR%20%271%27=%271",
			file + "?0-rtjjt--jeyu.js=1%27%20OR%20%271%27=%271",
		} {
			if h := probeHeaders(t, policy, target, nil); !h.block {
				t.Errorf("%s %s passed, rules %v", policy, target, h.rules)
			}
		}
	}
	// Other rules refuse a way out of the folder as well, but 942101 must not depend on them.
	for _, target := range []string{"/_next/static/../../siswa/5--", "/_next/static/%2e%2e/%2e%2e/siswa/5--", "/_next/static/chunks/.../5--"} {
		if h := probeHeaders(t, "standard", target, nil); !containsStr(h.rules, "942101") {
			t.Errorf("%s: 942101 did not read it, rules %v", target, h.rules)
		}
	}
	for _, header := range []string{"User-Agent", "Referer"} {
		if h := probeHeaders(t, "standard", file, map[string]string{header: "' OR '1'='1' -- "}); !h.block {
			t.Errorf("SQL in %s passed, rules %v", header, h.rules)
		}
	}
}

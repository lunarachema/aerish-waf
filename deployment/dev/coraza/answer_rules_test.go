package main

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/types"

	"aerish.com/coraza-waf/crs"
)

// The rules about the body of an answer run only for error pages, because the engine never
// gives Coraza that body. A rule of that phase that looks for something else would be lost
// silently, so an update of CRS that brings one has to fail here.
func TestAnswerRulesNeedTheBody(t *testing.T) {
	aerishRulesOnce.Do(loadAerishRules)
	texts := map[string]string{"Aerish": siteWAFDirectives(site{Policy: "strict"}, "strict", "")}
	err := fs.WalkDir(crs.FS, "@owasp_crs", func(path string, _ fs.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(path, ".conf") {
			var content []byte
			content, err = fs.ReadFile(crs.FS, path)
			texts[path] = string(content)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	phase4, sum := regexp.MustCompile(`phase:'?(?:4|response\b)`), regexp.MustCompile(`"id:(?:959\d{3})`)
	rules := 0
	for file, text := range texts {
		lines := strings.Split(strings.ReplaceAll(text, "\\\n", " "), "\n")
		for i, line := range lines {
			if line = strings.TrimSpace(line); !strings.HasPrefix(line, "Sec") || strings.HasPrefix(line, "SecDefaultAction") || !phase4.MatchString(line) {
				continue
			}
			rules++
			whole := line
			for ; strings.Contains(lines[i], "chain") && i+1 < len(lines); i++ {
				whole += lines[i+1]
			}
			looks := strings.Contains(line, "tag:'attack-") || strings.Contains(line, "deny") || strings.Contains(line, "block,") || strings.Contains(line, "msg:")
			if looks && !strings.Contains(whole, "RESPONSE_BODY") && !sum.MatchString(line) {
				t.Errorf("%s: a rule of phase 4 without RESPONSE_BODY: %.200s", file, line)
			}
		}
	}
	if rules < 100 {
		t.Errorf("only %d rules of phase 4 found", rules)
	}
}

// readBody is awaitBody for a body that is there.
func (in *inspection) readBody(tx types.Transaction) error {
	_, err := in.awaitBody(tx)
	return err
}

// What is reported about an answer stays the same with and without phase 4.
func TestSkippedAnswerRulesChangeNothing(t *testing.T) {
	for _, mode := range []string{"block", "monitor"} {
		for _, policy := range policies {
			waf := policyHandler(t, mode, policy).waf()
			for _, target := range []string{"/halaman?id=5", "/halaman?id=" + "1%27%20UNION%20SELECT%20password%20FROM%20users--%20-"} {
				for _, status := range []int{200, 204, 301, 304, 401, 403, 404, 418, 499, 500, 502, 503, 599} {
					request := func() *http.Request {
						r := httptest.NewRequest("GET", "https://"+crsTestHost+target, nil)
						r.Header.Set("User-Agent", browser)
						r.Header.Set("Accept", "*/*")
						return r
					}
					in := &inspection{waf: waf, r: request()}
					tx := in.newTransaction()
					if in.readHeaders(tx) == nil {
						in.readBody(tx)
					}
					if tx.Interruption() == nil {
						tx.ProcessResponseHeaders(status, "HTTP/1.1")
						_, _ = tx.ProcessResponseBody()
						want := in.result(rulesResult(tx))
						want.Status = status
						origin := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) })
						if got := serveCoraza(waf, origin, httptest.NewRecorder(), request(), "answer"); fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
							t.Errorf("%s, %s, %s, %d:\n%+v\n%+v", mode, policy, target, status, got, want)
						}
						// The same when the origin took so long that the transaction had to go before.
						slow := &inspection{waf: waf, r: request()}
						judge := &answerJudge{in: slow, tx: slow.newTransaction()}
						if slow.readHeaders(judge.tx) == nil {
							slow.readBody(judge.tx)
						}
						judge.hurry()
						if judge.tx != nil {
							t.Fatal("the transaction is still there")
						}
						late := slow.result(judge.of(status))
						late.Status = status
						if status >= 500 && want.inAnswer == false {
							late.MatchedVars = want.MatchedVars // that it was an error is not said there
						}
						if fmt.Sprintf("%+v", late) != fmt.Sprintf("%+v", want) {
							t.Errorf("%s, %s, %s, %d, a slow origin:\n%+v\n%+v", mode, policy, target, status, late, want)
						}
					}
					endTransaction(tx)
				}
			}
		}
	}
}

// crsTexts returns the rule files of CRS as Coraza reads them.
func crsTexts(t *testing.T, files fs.FS) []string {
	t.Helper()
	var out []string
	list, err := fs.ReadDir(crs.FS, "@owasp_crs")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range list {
		if strings.HasSuffix(f.Name(), ".conf") {
			content, err := fs.ReadFile(files, "@owasp_crs/"+f.Name())
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, string(content))
		}
	}
	return out
}

var hasChain = regexp.MustCompile(`[,"\s]chain\s*["',]`)

// chainedRules returns the rules that consist of several, each on one line.
func chainedRules(text string) [][]string {
	var out [][]string
	var chain []string
	for _, line := range strings.Split(strings.ReplaceAll(text, "\\\n", " "), "\n") {
		if line = strings.TrimSpace(line); !strings.HasPrefix(line, "SecRule ") && !strings.HasPrefix(line, "SecAction ") {
			continue
		}
		if chain = append(chain, line); hasChain.MatchString(line) {
			continue
		}
		if len(chain) > 1 {
			out = append(out, chain)
		}
		chain = nil
	}
	return out
}

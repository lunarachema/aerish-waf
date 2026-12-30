package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
)

// What browsers, apps and services send to widespread applications (testdata/apps). The presets
// of the Console are made from it. A request with "needs": "exception" is refused at the policy
// standard until the site has an exception; every other one must pass there. Whoever repairs a
// rule sets it to "nothing", and this test says so.
//
// APPS_LINES=1 prints which rule refuses what, at each policy.

type appRequest struct {
	Name    string            `json:"name"`
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
	Binary  []byte            `json:"body_base64"`
	Needs   string            `json:"needs"` // nothing | exception
}

// webdavMethods is what a site has to allow for files, calendars and contacts of Nextcloud.
var webdavMethods = []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE", "PROPFIND", "PROPPATCH", "REPORT",
	"MKCOL", "MKCALENDAR", "COPY", "MOVE", "LOCK", "UNLOCK", "SEARCH"}

// appLimits: so many honest requests are refused with the policies basic and strict, at most. At
// standard it is the number of requests with needs = exception.
var appLimits = map[string]struct {
	methods       []string
	basic, strict int
}{
	"wordpress": {basic: 3, strict: 7},
	"nextcloud": {basic: 7, strict: 9, methods: webdavMethods},
	"laravel":   {basic: 0, strict: 2},
	"nextjs":    {basic: 0, strict: 4},
}

func readApp(t *testing.T, name string) []appRequest {
	t.Helper()
	content, err := os.ReadFile("testdata/apps/" + name + ".jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var out []appRequest
	for _, line := range bytes.Split(bytes.TrimSpace(content), []byte("\n")) {
		var a appRequest
		in := json.NewDecoder(bytes.NewReader(line))
		in.DisallowUnknownFields()
		if err := in.Decode(&a); err != nil {
			t.Fatalf("%s: %v in %.100s", name, err, line)
		}
		if a.Needs != "nothing" && a.Needs != "exception" {
			t.Errorf("%s: %s: needs is %q", name, a.Name, a.Needs)
		}
		out = append(out, a)
	}
	return out
}

func (a appRequest) build(t *testing.T) *http.Request {
	t.Helper()
	body := a.Binary
	if body == nil {
		body = []byte(a.Body)
	}
	req, err := http.NewRequest(a.Method, "https://"+a.Headers["Host"]+a.Path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("%s: %v", a.Name, err)
	}
	req.RequestURI, req.URL.Scheme, req.URL.Host, req.RemoteAddr = a.Path, "", "", "192.0.2.1:1234"
	for name, value := range a.Headers {
		if name != "Host" {
			req.Header.Set(name, value)
		}
	}
	if len(body) > 0 || a.Method == http.MethodPost || a.Method == http.MethodPut {
		req.Header.Set("Content-Length", itoa(len(body)))
	}
	return req
}

func TestApplications(t *testing.T) {
	for app, limit := range appLimits {
		requests := readApp(t, app)
		for _, policy := range []string{"basic", "standard", "strict"} {
			s := site{Domain: requests[0].Headers["Host"], Mode: "block", Policy: policy, CRSAllowedMethods: limit.methods}
			waf, err := buildSiteWAF(s, "standard", "")
			if err != nil {
				t.Fatal(err)
			}
			s.Mode = "monitor"
			watch, err := buildSiteWAF(s, "standard", "")
			if err != nil {
				t.Fatal(err)
			}
			refused, lines := 0, []string{}
			for _, a := range requests {
				res := serveCoraza(waf, okOrigin(), httptest.NewRecorder(), a.build(t), "app")
				if res.Blocked {
					refused++
					all := serveCoraza(watch, okOrigin(), httptest.NewRecorder(), a.build(t), "app") // also what comes after the first rule
					lines = append(lines, a.Name+": "+a.Method+" "+a.Path+"  <=  "+res.RuleID+"; "+all.MatchedVars)
				}
				if policy == "standard" && res.Blocked != (a.Needs == "exception") {
					t.Errorf("%s: %q refused: %v, needs: %s (rule %s; %s)", app, a.Name, res.Blocked, a.Needs, res.RuleID, res.MatchedVars)
				}
			}
			t.Logf("%s, %s: %d of %d refused", app, policy, refused, len(requests))
			if os.Getenv("APPS_LINES") != "" {
				t.Log(strings.Join(lines, "\n"))
			}
			if policy == "basic" && refused > limit.basic || policy == "strict" && refused > limit.strict {
				t.Errorf("%s, %s: more refused than before:\n%s", app, policy, strings.Join(lines, "\n"))
			}
		}
	}
}

// The files go into a public repository: only names and addresses that are kept for examples.
func TestApplicationsHaveNoRealAddresses(t *testing.T) {
	mail := regexp.MustCompile(`[\w.+-]+(?:@|%40|%2540)([\w-]+(?:\.[\w-]+)+)`)
	for app := range appLimits {
		for _, a := range readApp(t, app) {
			for _, m := range mail.FindAllStringSubmatch(a.Path+" "+a.Body, -1) {
				if !strings.Contains(m[1], "example") && m[1] != "o1.ingest.sentry.io" {
					t.Errorf("%s: %s: %s", app, a.Name, m[0])
				}
			}
		}
	}
}

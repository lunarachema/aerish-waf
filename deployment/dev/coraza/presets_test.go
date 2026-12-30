package main

import (
	"bytes"
	"encoding/json"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The presets of the Console (lib/site-presets.js there writes testdata/app_presets.json; its test
// says when the file is old) with the honest requests of the same applications at standard.

// presetRefuses names every honest request that a site with the preset still refuses, and why no
// exception was made for it.
var presetRefuses = map[string]map[string]string{
	"wordpress": {
		"comment about logic":                    "1=1 in a comment: a field for strangers, and the rule stands for SQL injection there",
		"editor: authors":                        "the list of users tells strangers the names to sign in with",
		"editor: script of a statistics service": "a script in a post is what a stolen account of an editor would write",
		"editor: icon as a drawing":              "SVG in a post can hold scripts",
		"admin: page builder":                    "eight rules at once would be off in a field that strangers can send too",
	},
	"nextcloud": {
		"web: file, linux tips.md":                     "commands in a text",
		"web: file, sql.md":                            "SQL in a text",
		"web: file, index.php":                         "program code",
		"web: file, backup.sh":                         "program code",
		"web: file, index.html":                        "scripts in a page",
		"web: file, app.js":                            "program code",
		"web: file, dump.sql":                          "a copy of a database",
		"desktop: a file whose name starts with a dot": "such names are the settings of a server",
	},
}

// presetCosts: so many attacks of the corpus, sent in the field of an exception, get through with
// the preset and not without it, at most. In every other field none may.
var presetCosts = map[string]int{}

// fileRequests are honest requests for files whose name alone is refused elsewhere (920440): each
// ending with the ways to use a file, at each address where the application has files.
func fileRequests(app string) []appRequest {
	if app != "nextcloud" {
		return nil
	}
	var out []appRequest
	add := func(method, path string) {
		out = append(out, appRequest{Name: method + " " + path, Method: method, Path: path, Needs: "exception",
			Headers: map[string]string{"Host": "cloud.example.org", "User-Agent": "Mozilla/5.0 (Linux) mirall/3.15.3 (Nextcloud)", "Accept": "*/*"}})
	}
	for _, ending := range strings.Fields(strings.ReplaceAll(restrictedExtensions, "/", "")) {
		if ending == ".pass" || ending == ".pwd" {
			continue // files with passwords: another rule refuses them everywhere, and that stays
		}
		add("PUT", "/remote.php/dav/files/alice/Papers/talk%202026"+ending)
		add("GET", "/public.php/dav/files/Qf3kZ8xN2mPw7Lt/talk"+ending)
	}
	for _, method := range []string{"GET", "HEAD", "PROPFIND", "PROPPATCH", "COPY", "MOVE", "DELETE", "LOCK", "UNLOCK", "MKCOL", "REPORT"} {
		add(method, "/remote.php/dav/files/alice/Papers/talk.key")
	}
	for _, folder := range []string{"/remote.php/webdav/Papers/", "/public.php/webdav/"} {
		add("PUT", folder+"server.LOG")
		add("GET", folder+"server.log")
	}
	add("GET", "/s/Qf3kZ8xN2mPw7Lt/download/settings.ini")
	add("GET", "/index.php/s/Qf3kZ8xN2mPw7Lt/download/settings.ini")
	return out
}

// Elsewhere the names stay refused, also when the address only looks like one for files.
func TestPresetNamesOfFilesElsewhere(t *testing.T) {
	s, _ := presetSite(t, readPresets(t)["nextcloud"], map[string]any{"domain": "cloud.example.org", "mode": "block", "policy": "standard"})
	waf, err := buildSiteWAF(s, "standard", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/nextcloud.log", "/occ.bak", "/themes/a.conf", "/remote.php/dav/x.log", "/remote.php/dav/calendars/alice/x.log", "/sx/a.log", "/s", "/s.log",
		"/remote.php/dav/files/../../../nextcloud.log", "/remote.php/dav/files/%2e%2e/%2e%2e/nextcloud.log", "/s/..%2f..%2fnextcloud.log", "/s/..;/nextcloud.log", `/s/..\nextcloud.log`} {
		a := appRequest{Name: path, Method: "GET", Path: path, Headers: map[string]string{"Host": "cloud.example.org", "User-Agent": "Mozilla/5.0", "Accept": "*/*"}}
		req, err := http.NewRequest(a.Method, "https://cloud.example.org/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if req.URL, err = url.ParseRequestURI(strings.ReplaceAll(path, `\`, "%5C")); err != nil {
			t.Fatal(err)
		}
		req.RequestURI, req.RemoteAddr = path, "192.0.2.1:1234"
		for name, value := range a.Headers {
			req.Header.Set(name, value)
		}
		if blocked := serveSite(waf, s, req).Blocked; blocked != (path != "/s") {
			t.Errorf("%s: refused: %v", path, blocked)
		}
	}
}

func readPresets(t *testing.T) map[string]json.RawMessage {
	t.Helper()
	content, err := os.ReadFile("testdata/app_presets.json")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]json.RawMessage{}
	if err := json.Unmarshal(content, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// presetSite is a site that was made with the preset, as it stands in the site file.
func presetSite(t *testing.T, preset json.RawMessage, more map[string]any) (site, string) {
	t.Helper()
	file := map[string]any{}
	if err := json.Unmarshal(preset, &file); err != nil {
		t.Fatal(err)
	}
	for k, v := range more {
		file[k] = v
	}
	text, err := json.Marshal([]any{file})
	if err != nil {
		t.Fatal(err)
	}
	var sites []site
	if err := json.Unmarshal(text, &sites); err != nil {
		t.Fatal(err)
	}
	return sites[0], string(text)
}

func TestPresetsLetTheirApplicationWork(t *testing.T) {
	o := testOrigin(t, answer("ok"))
	for app, preset := range readPresets(t) {
		requests := append(readApp(t, app), fileRequests(app)...)
		s, file := presetSite(t, preset, map[string]any{"domain": requests[0].Headers["Host"], "mode": "block", "policy": "standard", "origins": []origin{o}})
		compileExceptions(s, func(_, message string) { t.Errorf("%s: %s", app, message) })
		// Through the whole engine: the paths that the preset closes and its limits count too.
		lab := startOriginLab(t, site{Domain: s.Domain, Origins: s.Origins})
		lab.writeSites(file)
		lab.e.load(false)
		used, refused := make([]bool, len(s.RuleExceptions)), presetRefuses[app]
		waf, err := buildSiteWAF(s, "standard", "")
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range requests {
			req := a.build(t)
			body, _ := io.ReadAll(req.Body)
			var headers []string
			for name, values := range req.Header {
				if name != "Content-Length" {
					headers = append(headers, name, values[0])
				}
			}
			status, _, _ := lab.do(a.Method, s.Domain, a.Path, bytes.NewReader(body), headers...)
			if _, named := refused[a.Name]; named != (status != http.StatusOK) {
				t.Errorf("%s: %q: status %d, named as refused: %v", app, a.Name, status, named)
			}
			// An exception that no request needs any more has to go.
			for i := range s.RuleExceptions {
				if !used[i] && a.Needs == "exception" && status == http.StatusOK {
					less := s
					less.RuleExceptions = slices.Delete(slices.Clone(s.RuleExceptions), i, i+1)
					used[i] = serveSite(waf, less, a.build(t)).Blocked
				}
			}
		}
		for i, ex := range s.RuleExceptions {
			if !used[i] && !slices.ContainsFunc(s.RuleExceptions, func(o ruleException) bool {
				return used[slices.IndexFunc(s.RuleExceptions, func(x ruleException) bool { return x == o })] && o.RuleID == ex.RuleID && o.Param == ex.Param
			}) {
				t.Errorf("%s: no honest request needs the exception %d %s %s %s", app, ex.RuleID, ex.Method, ex.Path, ex.Param)
			}
			// The name of the file is in the address, whatever the method.
			if !ex.Scoped || ex.Path == "" || ex.Path == "/" && ex.PathMatch != "exact" || ex.Param == "" || ex.Method == "" && ex.Param != "REQUEST_BASENAME" {
				t.Errorf("%s: the exception for %d has to name a path, a parameter and a method", app, ex.RuleID)
			}
		}
	}
}

// attackValues are the values of the attack corpus, for any field.
func attackValues(t *testing.T) []string {
	seen, out := map[string]bool{}, []string{}
	for _, c := range readCorpus(t, "attack_requests.txt") {
		if !slices.Contains([]string{"query", "form", "json"}, c.kind) {
			continue
		}
		var fields map[string]any
		if err := json.Unmarshal([]byte(c.data), &fields); err != nil {
			t.Fatalf("%s: %v", c.line, err)
		}
		for _, v := range fields {
			if text, ok := v.(string); ok && len(text) > 3 && !seen[text] {
				seen[text] = true
				out = append(out, text)
			}
		}
	}
	slices.Sort(out)
	return out
}

// slots are the places of a that an attack can stand in, as the engine names them, and what
// builds the request with it. Every other text is "a1" then, and what only passes with an
// exception is not there.
func (a appRequest) slots(exceptions []ruleException) ([]string, func(t *testing.T, param, value string) *http.Request) {
	keep := map[string]string{"Host": a.Headers["Host"], "User-Agent": a.Headers["User-Agent"], "Accept": "*/*", "Content-Type": a.Headers["Content-Type"]}
	path, query, _ := strings.Cut(a.Path, "?")
	folder, inName := path[:strings.LastIndex(path, "/")+1], slices.ContainsFunc(exceptions, func(ex ruleException) bool { return ex.Param == "REQUEST_BASENAME" }) && !strings.HasSuffix(path, "/")
	if inName {
		path = folder + "a1"
	}
	inForm, inJSON := url.Values{}, map[string]string{}
	inQuery, _ := url.ParseQuery(query)
	raw := ""
	var tree any
	switch kind := a.Headers["Content-Type"]; {
	case strings.HasPrefix(kind, "application/x-www-form-urlencoded"):
		inForm, _ = url.ParseQuery(a.Body)
	case strings.HasPrefix(kind, "multipart/"):
	case a.Body != "" && json.Unmarshal([]byte(a.Body), &tree) == nil:
		for _, name := range leaves(tree, "json") {
			inJSON[name] = "a1"
		}
	case a.Body != "" || a.Binary != nil:
		raw = "a1"
	}
	build := func(t *testing.T, param, value string) *http.Request {
		t.Helper()
		b := appRequest{Name: a.Name, Method: a.Method, Path: path, Headers: map[string]string{}, Body: raw}
		for name, v := range keep {
			if v != "" {
				b.Headers[name] = v
			}
		}
		form := func(values url.Values) string {
			next := url.Values{}
			for name := range values {
				next.Set(name, "a1")
				if param == "ARGS:"+name {
					next.Set(name, value)
				}
			}
			return next.Encode()
		}
		if param == "REQUEST_BASENAME" {
			b.Path = folder + url.PathEscape(value)
		}
		if len(inQuery) > 0 {
			b.Path += "?" + form(inQuery)
		}
		switch name, header := strings.CutPrefix(param, "REQUEST_HEADERS:"); {
		case header:
			b.Headers[name] = value
		case param == "ARGS:body" && raw != "":
			b.Body = value
		}
		if strings.Contains(keep["Content-Type"], "xml") {
			b.Body = "<a>" + html.EscapeString(b.Body) + "</a>"
		}
		if len(inForm) > 0 {
			b.Body = form(inForm)
		} else if len(inJSON) > 0 {
			var tree any
			_ = json.Unmarshal([]byte(a.Body), &tree)
			for name, v := range inJSON {
				if param == "ARGS:"+name {
					v = value
				}
				tree = replaceLeaf(tree, strings.Split(name, ".")[1:], v)
			}
			for _, ex := range exceptions {
				if name, ok := strings.CutPrefix(ex.Param, "ARGS_NAMES:json."); ok && param != "ARGS:json."+name {
					delete(tree.(map[string]any), name)
				}
			}
			text, _ := json.Marshal(tree)
			b.Body = string(text)
		}
		return b.build(t)
	}
	for _, ex := range exceptions {
		if ex.Param == "REQUEST_HEADERS:Content-Type" {
			keep["Content-Type"] = "application/octet-stream"
		}
	}
	var out []string
	add := func(param string) { out = append(out, param) }
	for name := range inQuery {
		add("ARGS:" + name)
	}
	for name := range inForm {
		add("ARGS:" + name)
	}
	for name := range inJSON {
		add("ARGS:" + name)
	}
	if raw != "" {
		add("ARGS:body")
	}
	if inName {
		add("REQUEST_BASENAME")
	}
	for name := range a.Headers {
		if slices.Contains([]string{"If", "Lock-Token", "Content-Type", "X-HTTP-Method-Override", "Referer", "User-Agent", "Cookie"}, name) {
			add("REQUEST_HEADERS:" + name)
		}
	}
	slices.Sort(out)
	return out, build
}

// leaves are the names of the texts in a JSON document as the engine writes them.
func leaves(v any, at string) (out []string) {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			if !strings.Contains(k, ".") {
				out = append(out, leaves(x, at+"."+k)...)
			}
		}
	case []any:
		if len(v) > 0 {
			out = leaves(v[0], at+".0")
		}
	case string:
		out = []string{at}
	}
	return out
}

func replaceLeaf(v any, path []string, value string) any {
	if len(path) == 0 {
		return value
	}
	switch v := v.(type) {
	case map[string]any:
		v[path[0]] = replaceLeaf(v[path[0]], path[1:], value)
	case []any:
		i, _ := strconv.Atoi(path[0])
		v[i] = replaceLeaf(v[i], path[1:], value)
	}
	return v
}

// Every attack of the corpus, in every field of every request that an exception touches.
func TestPresetsLoseNoAttackElsewhere(t *testing.T) {
	attacks := attackValues(t)
	if len(attacks) < 120 {
		t.Fatalf("only %d attacks in the corpus", len(attacks))
	}
	sameField := strings.NewReplacer("ARGS_NAMES:", "ARGS:", "REQUEST_HEADERS_NAMES:", "REQUEST_HEADERS:")
	costs, lines, sent := map[string]int{}, map[string][]string{}, 0
	for app, preset := range readPresets(t) {
		s, _ := presetSite(t, preset, map[string]any{"domain": readApp(t, app)[0].Headers["Host"], "mode": "block", "policy": "standard"})
		waf, err := buildSiteWAF(s, "standard", "")
		if err != nil {
			t.Fatal(err)
		}
		without, seen := s, map[string]bool{}
		without.RuleExceptions = nil
		for _, a := range append(readApp(t, app), fileRequests(app)...) {
			fields, where := map[string]string{}, ""
			for _, ex := range s.RuleExceptions {
				if one := (site{RuleExceptions: []ruleException{ex}}); len(compileExceptions(one, ignoreReport).forRequest(a.build(t))) > 0 {
					field := sameField.Replace(ex.Param)
					fields[field] = app + " " + ex.Method + " " + ex.Path + " " + field
					where += ex.Path + " " + ex.Param + " "
				}
			}
			if len(fields) == 0 || presetRefuses[app][a.Name] != "" {
				continue // the same rules as without the preset, or refused in any case
			}
			places, build := a.slots(s.RuleExceptions)
			if res := serveSite(waf, without, build(t, "", "")); res.Blocked {
				t.Errorf("%s: %s %s is refused without any attack, so it proves nothing (rule %s; %s)", app, a.Method, a.Path, res.RuleID, res.MatchedVars)
			}
			for n, param := range places {
				if key := app + a.Method + where + param; seen[key] {
					continue
				} else {
					seen[key] = true
				}
				field, touched := fields[param]
				for i, attack := range attacks {
					if !touched && i%5 != n%5 {
						continue // a fifth is enough where nothing should have changed
					}
					sent++
					if serveSite(waf, s, build(t, param, attack)).Blocked || !serveSite(waf, without, build(t, param, attack)).Blocked {
						continue
					}
					if !touched {
						t.Errorf("%s: %q gets through in %s of %s %s", app, attack, param, a.Method, a.Path)
						continue
					}
					if strings.HasPrefix(param, "REQUEST_HEADERS:") && !serveSite(waf, without, build(t, "REQUEST_HEADERS:X-Note", attack)).Blocked {
						continue // only the name of the header was refused; in any other one this gets through as well
					}
					costs[field]++
					lines[field] = append(lines[field], attack)
				}
			}
		}
	}
	t.Logf("%d attacks sent", sent)
	for field, n := range costs {
		t.Logf("%s: %d of %d get through only with the preset", field, n, len(attacks))
		if n > presetCosts[field] {
			t.Errorf("%s: %d, at most %d:\n%s", field, n, presetCosts[field], strings.Join(lines[field], "\n"))
		}
	}
}

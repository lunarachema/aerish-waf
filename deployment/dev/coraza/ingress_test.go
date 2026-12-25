package main

import (
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func text(s string) *string { return &s }

func TestRoutesByPath(t *testing.T) {
	echo := func(name string) origin {
		return testOrigin(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, name+" "+r.RequestURI) })
	}
	lab := startOriginLab(t,
		site{Domain: "a.test", Routes: []siteRoute{
			{Match: "exact", Path: "/api/health", Origins: []origin{echo("health")}},
			{Path: "/api/", Origins: []origin{echo("api")}, ReplacePrefix: text("/")},
			{Path: "/v2", Origins: []origin{echo("v2")}, ReplacePrefix: text("/new/")},
			{Match: "regex", Path: `(?i)/shop(/|$)(.*)`, Origins: []origin{echo("shop")}, Rewrite: "/$2"},
			{Path: "/empty"},
			{Path: "/", Origins: []origin{echo("web")}},
		}},
		site{Domain: "b.test", Routes: []siteRoute{{Path: "/only", Origins: []origin{echo("only")}}}},
		site{Domain: "c.test", Origins: []origin{echo("site")}, Routes: []siteRoute{{Path: "/x", Origins: []origin{echo("x")}}}},
	)
	for _, c := range []struct {
		host, path string
		status     int
		body       string
	}{
		{"a.test", "/", 200, "web /"},
		{"a.test", "/api/health", 200, "health /api/health"},
		{"a.test", "/api/health/x", 200, "api /health/x"},
		{"a.test", "/api", 200, "api /"},
		{"a.test", "/api/", 200, "api /"},
		{"a.test", "/api/users?a=1&b=%2F", 200, "api /users?a=1&b=%2F"},
		{"a.test", "/api/group%2Fname", 200, "api /group%2Fname"},
		{"a.test", "/%61pi/users", 200, "api /users"},
		{"a.test", "/%61pi/a%2Fb", 400, ""},
		{"a.test", "/apis", 200, "web /apis"},
		{"a.test", "/API/users", 200, "web /API/users"},
		{"a.test", "/v2/a", 200, "v2 /new/a"},
		{"a.test", "/v2", 200, "v2 /new/"},
		{"a.test", "/Shop/cart/1?q=1", 200, "shop /cart/1?q=1"},
		{"a.test", "/shop", 200, "shop /"},
		{"a.test", "/empty/x", 503, ""},
		{"a.test", "/open/%2e%2e/api/x", 400, ""},
		{"a.test", `/open/..%5capi`, 400, ""},
		{"a.test", "/.well-known/x", 200, "web /.well-known/x"},
		{"b.test", "/only/1", 200, "only /only/1"},
		{"b.test", "/", 404, ""},
		{"c.test", "/x", 200, "x /x"},
		{"c.test", "/y", 200, "site /y"},
	} {
		status, body, _ := lab.do("GET", c.host, c.path, nil)
		if status != c.status || c.body != "" && body != c.body {
			t.Errorf("%s%s: got %d %.80q, want %d %q", c.host, c.path, status, body, c.status, c.body)
		}
	}
}

func TestRouteErrorsAreReported(t *testing.T) {
	for want, r := range map[string]siteRoute{
		"rewrite needs a regex":          {Path: "/a", Rewrite: "/b"},
		"replace_prefix needs a prefix":  {Match: "exact", Path: "/a", ReplacePrefix: text("/")},
		"replace_prefix must start with": {Path: "/a", ReplacePrefix: text("b")},
		"does not work":                  {Match: "regex", Path: "/a("},
		"Unknown kind":                   {Match: "glob", Path: "/a"},
	} {
		rt := buildRouter([]site{{Domain: "a.test", Mode: "off", Routes: []siteRoute{r}}}, "standard", "")
		if len(rt.problems) != 1 || !strings.Contains(rt.problems[0].Error, want) {
			t.Errorf("%+v: %+v, want %q", r, rt.problems, want)
		}
	}
}

// Attacks are stopped whichever route they take, and the event names the right origin.
func TestRoutesAreInspected(t *testing.T) {
	reached := false
	api := testOrigin(t, func(http.ResponseWriter, *http.Request) { reached = true })
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Policy: "standard", Routes: []siteRoute{{Path: "/api", Origins: []origin{api}}}})
	if status := lab.get("a.test", "/api/x?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"); status != 403 || reached {
		t.Fatalf("attack on a route: status %d, reached the origin: %v", status, reached)
	}
	if status := lab.get("a.test", "/api/x?id=1"); status != 200 || !reached {
		t.Fatalf("ordinary request: status %d, reached %v", status, reached)
	}
}

func TestRouteAddressLists(t *testing.T) {
	ok := []origin{testOrigin(t, answer("ok"))}
	lab := startOriginLab(t, site{Domain: "a.test", Routes: []siteRoute{
		{Path: "/office", Origins: ok, AllowIPs: []string{"192.0.2.0/24"}},
		{Path: "/broken", Origins: ok, AllowIPs: []string{"office"}},
		{Path: "/local", Origins: ok, AllowIPs: []string{"127.0.0.0/8"}},
		{Path: "/banned", Origins: ok, BlockIPs: []string{"127.0.0.1"}},
		{Path: "/", Origins: ok},
	}})
	for path, want := range map[string]int{"/office": 403, "/office/x": 403, "/%6fffice": 403, "/broken": 403, "/banned": 403, "/local": 200, "/": 200, "/open": 200} {
		if status := lab.get("a.test", path); status != want {
			t.Errorf("%s: %d, want %d", path, status, want)
		}
	}
}

// A restarted pod changes the origins. The visitor's counters must survive that.
func TestCountersSurviveNewOrigins(t *testing.T) {
	s := site{Domain: "a.test", Mode: "off", ConnLimit: 5,
		RateLimit: rateLimitCfg{Enabled: true, Rate: 1, Key: "ip"},
		RateRules: []rateRule{{ID: "r", Enabled: true, Path: "/login", Requests: 1, Period: 60}},
		Routes:    []siteRoute{{Path: "/", Origins: []origin{{Addr: "127.0.0.1:1"}}}}}
	b := newRouterBuilder("standard", "", nil)
	first := b.build(nil, []siteEntry{{site: s}})
	moved := s
	moved.Routes = []siteRoute{{Path: "/", Origins: []origin{{Addr: "127.0.0.1:2"}}}}
	second := b.build(first, []siteEntry{{site: moved}})
	x, y := first.byHost["a.test"], second.byHost["a.test"]
	if x == y || x.rateLimit != y.rateLimit || x.rateRules != y.rateRules || x.connLimit != y.connLimit {
		t.Fatal("the counters started again")
	}
	moved.RateLimit.Rate, moved.ConnLimit = 2, 6
	moved.RateRules = []rateRule{{ID: "r", Enabled: true, Path: "/login", Requests: 2, Period: 60}}
	z := b.build(second, []siteEntry{{site: moved}}).byHost["a.test"]
	if z.rateLimit == y.rateLimit || z.rateRules == y.rateRules || z.connLimit == y.connLimit {
		t.Fatal("new limits are not used")
	}
}

func writeSites(t *testing.T, path string, sites ...site) {
	t.Helper()
	if sites == nil {
		sites = []site{}
	}
	b, err := json.Marshal(sites)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".new", b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

func TestIngressSites(t *testing.T) {
	file := filepath.Join(t.TempDir(), "ingress.json")
	t.Setenv("INGRESS_SITES_JSON", file)
	named := func(domain, name string, aliases ...string) site {
		return site{Domain: domain, Mode: "off", Aliases: aliases, Routes: []siteRoute{{Path: "/", Origins: []origin{testOrigin(t, answer(name))}}}}
	}
	lab := startOriginLab(t, site{Domain: "console.test", Aliases: []string{"alias.test", "*.wild.test"}, Origins: []origin{testOrigin(t, answer("console"))}})

	if reason := lab.e.notReady(); !strings.Contains(reason, "ingress controller") {
		t.Fatalf("ready before the controller wrote its sites: %q", reason)
	}
	writeSites(t, file, named("console.test", "stolen"), named("alias.test", "stolen"), named("app.wild.test", "app"),
		named("k8s.test", "k8s"), named("*.star.test", "star"), named("*", "any"))
	lab.e.load(false)
	if reason := lab.e.notReady(); reason != "" {
		t.Fatalf("not ready: %s", reason)
	}
	want := func(cases map[string]string) {
		t.Helper()
		for host, answer := range cases {
			if status, body, _ := lab.do("GET", host, "/", nil); status != 200 || body != answer {
				t.Errorf("%s: got %d %.60q, want %q", host, status, body, answer)
			}
		}
	}
	want(map[string]string{"console.test": "console", "alias.test": "console", "x.wild.test": "console", "app.wild.test": "app",
		"k8s.test": "k8s", "a.star.test": "star", "star.test": "any", "a.b.star.test": "any", "other.test": "any"})

	st := lab.e.status()
	if st.Config.Ingress == nil || st.Config.Ingress.Sites != 6 || len(st.Config.SiteErrors) != 2 || !st.Config.SiteErrors[0].Ingress {
		t.Errorf("status: %+v %+v", st.Config.Ingress, st.Config.SiteErrors)
	}
	// A probe by address still gets the engine, whatever the catch-all application says.
	if _, body, _ := lab.do("GET", "192.0.2.1", "/healthz", nil); !strings.HasPrefix(body, "ok") {
		t.Errorf("/healthz: %q", body)
	}
	v := lab.e.validate([]byte(`[{"domain":"k8s.test","mode":"off","origins":[{"addr":"127.0.0.1:1"}]}]`))
	if !v.OK || len(v.Warnings) != 1 || v.Warnings[0].Field != "domain" {
		t.Errorf("a new site with the name of an Ingress: %+v", v)
	}

	// Damage keeps the list, an update replaces it, a wildcard is no name for the Console.
	if err := os.WriteFile(file, []byte("[{"), 0o644); err != nil {
		t.Fatal(err)
	}
	lab.e.load(false)
	want(map[string]string{"k8s.test": "k8s"})
	if lab.e.status().Config.Ingress.LastError == "" {
		t.Error("the damaged file is not reported")
	}
	writeSites(t, file, named("k8s.test", "new"))
	lab.e.load(false)
	want(map[string]string{"k8s.test": "new", "console.test": "console"})
	if status := lab.get("other.test", "/"); status != 404 {
		t.Errorf("the catch-all site is gone but answers %d", status)
	}
	if rt := buildRouter([]site{named("*", "x")}, "standard", ""); len(rt.problems) != 1 {
		t.Error("the Console can create a site for every name")
	}
}

func TestDefaultCertificate(t *testing.T) {
	ca := newTestCA(t)
	dir := t.TempDir()
	s := newCertStore(dir, func(string) *siteHandler { return nil })
	if _, err := s.certificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("a certificate out of nowhere")
	}
	for folder, name := range map[string]string{defaultCertFolder: "default.test", "a.test": "a.test"} {
		certPEM, keyPEM := ca.issue(t, false, name, name)
		storeCert(t, dir, folder, certPEM, keyPEM)
	}
	for name, want := range map[string]string{"a.test": "a.test", "b.test": "default.test", "": "default.test", "_default": "default.test"} {
		cert, err := s.certificate(&tls.ClientHelloInfo{ServerName: name})
		if err != nil || cert.Leaf.DNSNames[0] != want {
			t.Errorf("%q: %v, want %s", name, err, want)
		}
	}
	if _, err := s.certificateFor("b.test"); err == nil {
		t.Error("the default certificate counts as one for b.test, so no page would warn")
	}
}

func TestACMEBehindTheController(t *testing.T) {
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == acmeChallengePrefix+"tok-console" {
			_, _ = io.WriteString(w, "from the console")
			return
		}
		http.NotFound(w, r)
	}))
	defer console.Close()
	t.Setenv("ACME_UPSTREAM", console.URL)
	t.Setenv("ACME_WEBROOT", t.TempDir())
	solver := testOrigin(t, answer("from cert-manager"))
	web := testOrigin(t, answer("web"))
	lab := startOriginLab(t, site{Domain: "a.test", Redirect: true, AccessRules: accessRules{AllowIPs: []string{"192.0.2.1"}}, Routes: []siteRoute{
		{Match: "exact", Path: acmeChallengePrefix + "tok-cm", Origins: []origin{solver}},
		{Path: "/", Origins: []origin{web}},
	}})
	for token, want := range map[string]string{"tok-cm": "from cert-manager", "tok-console": "from the console"} {
		if status, body, _ := lab.do("GET", "a.test", acmeChallengePrefix+token, nil); status != 200 || body != want {
			t.Errorf("%s: %d %q", token, status, body)
		}
	}
	if status, body, _ := lab.do("GET", "a.test", acmeChallengePrefix+"unknown", nil); status != 404 || body == "web" {
		t.Errorf("an unknown token opens the site: %d %q", status, body)
	}
}

func TestLogsOverTheControlPort(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", dir)
	lab := startOriginLab(t, site{Domain: "a.test", AccessRules: accessRules{BlockIPs: []string{"127.0.0.1"}}, Origins: []origin{testOrigin(t, answer("ok"))}})
	settings := filepath.Join(filepath.Dir(lab.e.sitesPath), "engine-settings.json")
	if err := os.WriteFile(settings, []byte(`{"control_key":"k"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	ask := func(path, key string) (int, string) {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = "127.0.0.1:1"
		r.Header.Set("X-Aerish-Key", key)
		w := httptest.NewRecorder()
		lab.e.controlHandler().ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	lab.get("a.test", "/x")
	var list struct{ Files []logListItem }
	// The file is there a moment before its first line.
	for end := time.Now().Add(20 * time.Second); (len(list.Files) == 0 || list.Files[0].Size == 0) && time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		_, body := ask("/logs", "k")
		_ = json.Unmarshal([]byte(body), &list)
	}
	if len(list.Files) != 1 {
		t.Fatalf("files: %+v", list.Files)
	}
	name := list.Files[0].Name
	if status, body := ask("/logs/"+name, "k"); status != 200 || !strings.Contains(body, `"ip_block"`) {
		t.Errorf("content: %d %q", status, body)
	}
	if _, body := ask("/logs/"+name+"?from=5", "k"); strings.HasPrefix(body, "{") {
		t.Error("from= is ignored")
	}
	for path, key := range map[string]string{"/logs": "", "/logs/" + name: "x"} {
		if status, _ := ask(path, key); status != 403 {
			t.Errorf("%s without the key: %d", path, status)
		}
	}
	for _, bad := range []string{"/logs/..%2Fsites.json", "/logs/sites.json", "/logs/" + name + "?from=-1", "/logs/" + name + "?from=x"} {
		if status, _ := ask(bad, "k"); status != 404 {
			t.Errorf("%s: %d", bad, status)
		}
	}
}

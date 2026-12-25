package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const browserAgent = "Mozilla/5.0 (Linux; Android 13) Chrome/126.0"

var asBrowser = []string{"User-Agent", browserAgent, "Accept", "text/html,*/*;q=0.8", "Accept-Language", "id-ID,id;q=0.9"}

func challengeLab(t *testing.T) *originLab {
	t.Helper()
	o := []origin{testOrigin(t, answer("the site"))}
	return startOriginLab(t, site{Domain: "a.test", Challenge: challengeCfg{Enabled: true}, Origins: o},
		site{Domain: "b.test", Challenge: challengeCfg{Enabled: true}, Origins: o})
}

// pageSettings returns what the page hands to its script.
func pageSettings(t *testing.T, page string) (cfg struct {
	Ticket        string
	Puzzles, Bits int
	Next          string
}) {
	t.Helper()
	_, rest, ok := strings.Cut(page, "<script>var C=")
	if !ok {
		t.Fatalf("no check page: %.200s", page)
	}
	if err := json.NewDecoder(strings.NewReader(rest)).Decode(&cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func solve(ticket string, count, bits int) []int64 {
	var out []int64
	for i := range count {
		for n := int64(0); ; n++ {
			sum := sha256.Sum256([]byte(ticket + ":" + itoa(i) + ":" + itoa(int(n))))
			if binary.BigEndian.Uint32(sum[:4])>>(32-bits) == 0 {
				out = append(out, n)
				break
			}
		}
	}
	return out
}

func (l *originLab) sendSolution(host, ticket string, nonces []int64, headers ...string) (int, string) {
	body, _ := json.Marshal(map[string]any{"ticket": ticket, "nonces": nonces})
	status, _, h := l.do("POST", host, "/__aerish/challenge/solve", bytes.NewReader(body), append([]string{"Content-Type", "application/json"}, headers...)...)
	cookie, _, _ := strings.Cut(h.Get("Set-Cookie"), ";")
	return status, cookie
}

// gopath17: the engine does the whole check; what is solved counts once, here, for the
// address that solved it.
func TestBrowserCheck(t *testing.T) {
	lab := challengeLab(t)
	status, page, h := lab.do("GET", "a.test", "/x?a=1", nil, asBrowser...)
	if status != 200 || h.Get("X-Aerish-Challenge") != "1" || h.Get("Cache-Control") != "no-store" || !strings.Contains(page, "Memeriksa browser Anda") {
		t.Fatalf("%d %v %.200s", status, h, page)
	}
	cfg := pageSettings(t, page)
	nonces := solve(cfg.Ticket, cfg.Puzzles, cfg.Bits)
	wrong := append([]int64{}, nonces...)
	wrong[0]++
	for name, c := range map[string]struct {
		host, ticket string
		nonces       []int64
		from         string
	}{
		"wrong number":    {"a.test", cfg.Ticket, wrong, "127.0.0.1"},
		"missing numbers": {"a.test", cfg.Ticket, nonces[:3], "127.0.0.1"},
		"another site":    {"b.test", cfg.Ticket, nonces, "127.0.0.1"},
		"another address": {"a.test", cfg.Ticket, nonces, "203.0.113.5"},
		"forged ticket":   {"a.test", "zzzzzz.AAAA.AAAA", solve("zzzzzz.AAAA.AAAA", 4, 15), "127.0.0.1"},
	} {
		if s, cookie := lab.sendSolution(c.host, c.ticket, c.nonces, "X-Forwarded-For", c.from); s != 403 || cookie != "" {
			t.Errorf("%s: %d %q", name, s, cookie)
		}
	}
	s, cookie := lab.sendSolution("a.test", cfg.Ticket, nonces)
	if s != 200 || !strings.HasPrefix(cookie, clearanceCookie+"=") {
		t.Fatalf("right solution: %d %q", s, cookie)
	}
	if s, again := lab.sendSolution("a.test", cfg.Ticket, nonces); s != 403 || again != "" {
		t.Errorf("the same solution again: %d", s)
	}
	open := func(host string, more ...string) bool {
		_, body, _ := lab.do("GET", host, "/", nil, append(append([]string{"Cookie", cookie}, asBrowser...), more...)...)
		return body == "the site"
	}
	if !open("a.test") {
		t.Error("the cookie does not open the site")
	}
	if open("b.test") || open("a.test", "X-Forwarded-For", "203.0.113.5") {
		t.Error("the cookie works elsewhere")
	}
	lab.e.check.now = func() time.Time { return time.Now().Add(clearanceTime + time.Second) }
	if open("a.test") {
		t.Error("the cookie never ends")
	}
}

// Programs cannot solve a page, so they get a clear refusal; health checks pass.
func TestBrowserCheckForPrograms(t *testing.T) {
	lab := challengeLab(t)
	for _, headers := range [][]string{{"Accept", "application/json"}, {"Accept", "*/*"}, append([]string{"Sec-Fetch-Mode", "cors"}, asBrowser...)} {
		if s, body, h := lab.do("GET", "a.test", "/api", nil, headers...); s != 403 || !strings.Contains(body, `"browser_check_required"`) || h.Get("Content-Type") == "" {
			t.Errorf("%v: %d %s", headers, s, body)
		}
	}
	for path, want := range map[string]bool{"/robots.txt": true, "/healthz": true, "/.well-known/x": true, "/.well-known/../admin": false, "/.well-known/%2e%2e/admin": false, "/robots.txt/x": false} {
		if _, body, _ := lab.do("GET", "a.test", path, nil, "Accept", "*/*"); (body == "the site") != want {
			t.Errorf("%s: %.60q", path, body)
		}
	}
	_, page, _ := lab.do("POST", "a.test", "/form", strings.NewReader("a=1"), append([]string{"Content-Type", "application/x-www-form-urlencoded"}, asBrowser...)...)
	if next := pageSettings(t, page).Next; next != "resend" {
		t.Errorf("a form that was sent: %q", next)
	}
}

type fakeDNS struct {
	names map[string][]string
	hosts map[string][]string
}

func (f fakeDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	if n, ok := f.names[addr]; ok {
		return n, nil
	}
	return nil, errors.New("no name")
}
func (f fakeDNS) LookupHost(_ context.Context, host string) ([]string, error) {
	return f.hosts[host], nil
}

func TestSearchEnginesAreVerified(t *testing.T) {
	c := newRobotCheck(fakeDNS{
		names: map[string][]string{"66.249.1.1": {"crawl.googlebot.com."}, "203.0.113.5": {"crawl.googlebot.com."}, "203.0.113.6": {"evilgooglebot.com."}},
		hosts: map[string][]string{"crawl.googlebot.com": {"66.249.1.1"}, "evilgooglebot.com": {"203.0.113.6"}},
	})
	r, _ := http.NewRequest("GET", "http://a.test/", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")
	for ip, want := range map[string]bool{"66.249.1.1": true, "203.0.113.5": false, "203.0.113.6": false, "203.0.113.7": false} {
		if got := c.verified(r, net.ParseIP(ip)); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
	r.Header.Set("User-Agent", browserAgent)
	if c.verified(r, net.ParseIP("66.249.1.1")) {
		t.Error("an ordinary browser on a crawler's address")
	}
}

// consauth6: nothing under /__aerish/ leads to the Console, whatever the spelling.
func TestUnknownOwnPathsAreNotForwarded(t *testing.T) {
	asked := ""
	o := testOrigin(t, func(_ http.ResponseWriter, r *http.Request) { asked = r.RequestURI })
	t.Setenv("AERISH_CP_UPSTREAM", o.Addr)
	lab := startOriginLab(t, site{Domain: "a.test", Dynamic: dynamicProtectionCfg{Enabled: true}, Origins: []origin{o}})
	for _, path := range []string{"/__aerish/verify", "/__aerish/../api/login", "/__aerish/%2e%2e/api/login", "/__aerish/cdp/report/../../x", "/__aerish/cdp.js/", "/__aerish/"} {
		if a := lab.raw(2*time.Second, "GET "+path+" HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n"); !strings.HasPrefix(a, "HTTP/1.1 404") || asked != "" {
			t.Errorf("%s: %.40q, forwarded %q", path, a, asked)
		}
	}
	if s, body, _ := lab.do("GET", "a.test", "/__aerish/cdp.js", nil); s != 200 || !strings.Contains(body, "webdriver") {
		t.Errorf("script: %d", s)
	}
	if s := lab.get("a.test", "/ok"); s != 200 || asked != "/ok" {
		t.Errorf("the site itself: %d %q", s, asked)
	}
}

// The page's own script, run by node with the few browser functions it uses. Its SHA-256
// must agree with ours, also where the text crosses a 64 byte block.
func TestCheckPageScript(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	lab := challengeLab(t)
	_, page, _ := lab.do("GET", "a.test", "/", nil, asBrowser...)
	_, script, _ := strings.Cut(page, "<script>")
	script, _, _ = strings.Cut(script, "</script>")
	ticket := pageSettings(t, page).Ticket
	run := func(setup string) string {
		const browser = `var els={},jar='',reloads=0;
var document={getElementById:function(i){return els[i]=els[i]||{hidden:true,textContent:''}},get cookie(){return jar},set cookie(v){if(!nocookies)jar=v}};
var sessionStorage={d:{},getItem:function(k){return this.d[k]||null},setItem:function(k,v){this.d[k]=v},removeItem:function(k){delete this.d[k]}};
var location={reload:function(){console.log('reload')},replace:function(u){console.log('open '+u)}};
function XMLHttpRequest(){this.open=function(m,p){this.p=m+' '+p};this.setRequestHeader=function(){};this.send=function(b){console.log(this.p+' '+b);this.status=200;this.onload()}}
var nocookies=false;`
		cmd := exec.Command(node, "-e", browser+setup+script+";setTimeout(function(){if(els.go&&!els.go.hidden)console.log('stopped: '+els.msg.textContent)},50)")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
	}
	out := run("")
	line, rest, _ := strings.Cut(out, "\n")
	body, ok := strings.CutPrefix(line, "POST /__aerish/challenge/solve ")
	if !ok || rest != "reload\n" {
		t.Fatalf("script output: %s", out)
	}
	var sent struct {
		Ticket string
		Nonces []int64
	}
	if json.Unmarshal([]byte(body), &sent) != nil || sent.Ticket != ticket {
		t.Fatalf("sent %s", body)
	}
	if s, cookie := lab.sendSolution("a.test", sent.Ticket, sent.Nonces); s != 200 || cookie == "" {
		t.Errorf("the solution of the script was refused: %d", s)
	}
	if out := run("nocookies=true;"); !strings.Contains(out, "stopped: "+checkTexts["id"].NoCookies) {
		t.Errorf("without cookies: %s", out)
	}
	if out := run("sessionStorage.d.__aerish_tries=JSON.stringify([Date.now(),Date.now(),Date.now()]);"); !strings.Contains(out, "stopped: "+checkTexts["id"].Failed) {
		t.Errorf("reload loop: %s", out)
	}
}

// The page keeps working while signs of a robot are only recorded.
func TestAutomationSignsAreRecordedOnly(t *testing.T) {
	r := request("POST", "/__aerish/cdp/report", `{"signs":["webdriver","<b>","webdriver"]}`)
	if got := automationSigns(r); got != "automated browser: webdriver" {
		t.Errorf("signs = %q", got)
	}
	if got := automationSigns(request("POST", "/", `{"signs":[]}`)); got != "" {
		t.Errorf("signs = %q", got)
	}
}

package main

import (
	"bytes"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func request(method, target, body string, headers ...string) *http.Request {
	r := httptest.NewRequest(method, "http://a.test"+target, strings.NewReader(body))
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	return r
}

var visitorIP = net.ParseIP("203.0.113.5")

// gopath8, conssites13, consui11: a virtual patch cannot be walked around.
func TestCustomRulesSeeEveryValue(t *testing.T) {
	regex := func(field, name, value string) customRule {
		return customRule{Field: field, Name: name, Op: "regex", Value: value}
	}
	arg, cookie, header := regex("arg", "userId", "evil"), regex("cookie", "Sess", "evil"), regex("header", "X-Tool", "evil")
	uri := regex("uri", "", `/old\.php\?cmd=evil`)
	for _, c := range []struct {
		name string
		rule customRule
		r    *http.Request
		want bool
	}{
		{"plain", arg, request("GET", "/?userId=evil", ""), true},
		{"other name", arg, request("GET", "/?userid=evil", ""), false},
		{"harmless", arg, request("GET", "/?userId=5", ""), false},
		{"second value", arg, request("GET", "/?userId=1&userId=evil", ""), true},
		{"semicolon", arg, request("GET", "/?a=1;userId=evil", ""), true},
		{"broken pair first", arg, request("GET", "/?x=1;y&userId=evil", ""), true},
		{"encoded", arg, request("GET", "/?%75serId=%65vil", ""), true},
		{"encoded twice", arg, request("GET", "/?userId=%2565vil", ""), true},
		{"PHP array", arg, request("GET", "/?userId[]=evil", ""), true},
		{"cookie", cookie, request("GET", "/", "", "Cookie", "a=1; Sess=evil"), true},
		{"second cookie", cookie, request("GET", "/", "", "Cookie", "Sess=1; Sess=evil"), true},
		{"second cookie line", cookie, request("GET", "/", "", "Cookie", "Sess=1", "Cookie", "Sess=evil"), true},
		{"header", header, request("GET", "/", "", "X-Tool", "ok", "X-Tool", "evil"), true},
		{"address", uri, request("GET", "/old.php?cmd=evil", ""), true},
		{"address, encoded", uri, request("GET", "/%6fld.php?cmd=%65vil", ""), true},
		{"address, dots", uri, request("GET", "/x/..//old.php?cmd=evil", ""), true},
		{"override", customRule{Field: "method", Op: "equals", Value: "DELETE"}, request("POST", "/", "", "X-HTTP-Method-Override", "DELETE"), true},
		{"missing header", customRule{Field: "header", Name: "X-Token", Op: "equals"}, request("GET", "/", ""), true},
		{"present header", customRule{Field: "header", Name: "X-Token", Op: "equals"}, request("GET", "/", "", "X-Token", "1"), false},
		{"certificate validation", regex("uri", "", "."), request("GET", acmeChallengePrefix+"token", ""), false},
	} {
		no := compilePolicy(site{CustomRules: []customRule{c.rule}}).check(c.r, visitorIP)
		if (no != nil) != c.want || no != nil && no.threat != "custom_rule" {
			t.Errorf("%s: %+v", c.name, no)
		}
	}
	var problems []string
	compilePolicyWith(site{CustomRules: []customRule{regex("arg", "", "x"), regex("arg", "a", "("), regex("body", "a", "x"), {Field: "uri", Op: "like"}},
		AccessRules: accessRules{BlockIPs: []string{"1.2.3.4", "nonsense"}}},
		func(field, message string) { problems = append(problems, field) })
	if len(problems) != 5 {
		t.Errorf("reported: %v", problems)
	}
}

func tryTimes(l *limiter, n int, r func(i int) *http.Request, ip func(i int) net.IP) (allowed int) {
	for i := range n {
		if l.check(r(i), ip(i)) == nil {
			allowed++
		}
	}
	return allowed
}

// gopath5, gopath21, conssites14, conssites15, consui4: what is counted.
func TestRateLimitKeys(t *testing.T) {
	same := func(int) net.IP { return visitorIP }
	other := func(i int) net.IP { return net.IPv4(10, 1, byte(i/256), byte(i)) }
	ask := func(target string, headers ...string) func(int) *http.Request {
		return func(i int) *http.Request {
			h := make([]string, len(headers))
			for j := range h {
				h[j] = strings.ReplaceAll(headers[j], "#", itoa(i))
			}
			return request("GET", strings.ReplaceAll(target, "#", itoa(i)), "", h...)
		}
	}
	for _, c := range []struct {
		name     string
		key, arg string
		r        func(int) *http.Request
		ip       func(int) net.IP
		min, max int // of 100 requests at 1 per second, burst 1
	}{
		{"one address", "ip", "", ask("/"), same, 2, 3},
		{"many addresses", "ip", "", ask("/"), other, 100, 100},
		{"one IPv6 customer", "ip", "", ask("/"), func(i int) net.IP { return net.ParseIP("2001:db8:0:1::" + itoa(i+1)) }, 2, 3},
		{"one key, many addresses", "header", "X-Api-Key", ask("/", "X-Api-Key", "k"), other, 2, 3},
		{"name stored by an old Console", "header", "x_api_key", ask("/", "X-Api-Key", "k#"), other, 100, 100},
		{"missing header counts the address", "header", "X-Api-Key", ask("/"), other, 100, 100},
		{"missing header, one address", "header", "X-Api-Key", ask("/"), same, 2, 3},
		{"new value for every request", "header", "X-Api-Key", ask("/", "X-Api-Key", "k#"), same, 40, 42},
		{"token", "auth", "", ask("/", "Authorization", "Bearer x"), other, 2, 3},
		{"token, old name", "jwt_sub", "", ask("/", "Authorization", "Bearer x"), other, 2, 3},
		{"cookie", "cookie", "Sess-Id", ask("/", "Cookie", "Sess-Id=x"), other, 2, 3},
		{"argument", "arg", "user", ask("/?user=Budi"), other, 2, 3},
		{"argument hidden behind another", "arg", "user", ask("/?user=#&user=Budi"), other, 2, 3},
		{"address and argument", "ip+arg", "user", ask("/?user=budi"), other, 100, 100},
	} {
		l := newLimiter(site{Domain: "a.test", RateLimit: rateLimitCfg{Enabled: true, Rate: 1, Burst: 1, Key: c.key, Name: c.arg}}, nil, ignoreReport)
		if n := tryTimes(l, 100, c.r, c.ip); n < c.min || n > c.max {
			t.Errorf("%s: %d of 100 allowed, want %d to %d", c.name, n, c.min, c.max)
		}
	}
	bodies := newLimiter(site{Domain: "a.test", RateLimit: rateLimitCfg{Enabled: true, Rate: 1, Burst: 1, Key: "arg", Name: "user"}}, nil, ignoreReport)
	n := tryTimes(bodies, 100, func(int) *http.Request {
		return request("POST", "/login", "user=budi&pass=x", "Content-Type", "application/x-www-form-urlencoded")
	}, other)
	if n > 3 {
		t.Errorf("body argument: %d of 100 allowed", n)
	}
}

// gopath23: a flood of new keys neither fills the memory nor slows the others down.
func TestCounterTableIsBounded(t *testing.T) {
	table, now := newCounterTable(), time.Now()
	start := time.Now()
	const flood = counterShards * countersInShard * 2
	for i := range flood {
		table.takeToken(itoa(i), 1, 5, now)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("%d new keys took %s", flood, d)
	}
	total := 0
	for i := range table.shards {
		total += len(table.shards[i].counters)
	}
	if total > counterShards*countersInShard {
		t.Errorf("%d counters are kept", total)
	}
}

func TestWindowLimit(t *testing.T) {
	table, now := newCounterTable(), time.Now()
	take := func(n int) (allowed int) {
		for range n {
			if table.takeInWindow("k", 5, time.Minute, now) {
				allowed++
			}
		}
		return allowed
	}
	if n := take(20); n != 5 {
		t.Errorf("first minute: %d", n)
	}
	now = now.Add(75 * time.Second) // three quarters of the period before still count
	if n := take(20); n != 1 {
		t.Errorf("a quarter into the second minute: %d", n)
	}
	now = now.Add(3 * time.Minute)
	if n := take(20); n != 5 {
		t.Errorf("after a pause: %d", n)
	}
}

// Contract rate_rules: a field of the body can be counted, and the body stays complete.
func TestRateRules(t *testing.T) {
	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	_ = mw.WriteField("phone", "0812")
	part, _ := mw.CreateFormFile("doc", "a.bin")
	_, _ = part.Write(bytes.Repeat([]byte("x"), 200<<10))
	_ = mw.Close()

	var got int
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = len(b)
	})
	rules := []rateRule{
		{ID: "otp", Enabled: true, Path: "/otp", PathMatch: "exact", Methods: []string{"POST"}, Key: "arg", KeyName: "phone", Requests: 2, Period: 60, Action: "block"},
		{ID: "off", Enabled: false, Path: "/", Requests: 1, Period: 60},
		{ID: "watch", Enabled: true, Path: "/watched", Requests: 1, Period: 60, Action: "monitor"},
	}
	for name, c := range map[string]struct{ contentType, body string }{
		"form":      {"application/x-www-form-urlencoded", "a=1&phone=0812&z=" + strings.Repeat("y", 100<<10)},
		"json":      {"application/json", `{"user":{"phone":"0812"},"pad":"` + strings.Repeat("y", 100<<10) + `"}`},
		"multipart": {mw.FormDataContentType(), form.String()},
	} {
		for _, path := range []string{"/otp", "//otp", "/%6ftp"} {
			mode := "off"
			if path == "/otp" {
				mode = "block" // the inspection reads the body too
			}
			lab := startOriginLab(t, site{Domain: "a.test", Mode: mode, Origins: []origin{o}, RateRules: rules})
			post := func() (int, http.Header) {
				s, _, h := lab.do("POST", "a.test", path, strings.NewReader(c.body), "Content-Type", c.contentType, "User-Agent", "Mozilla/5.0", "Accept", "*/*")
				return s, h
			}
			for range 2 {
				got = 0
				if s, _ := post(); s != 200 || got != len(c.body) {
					t.Errorf("%s %s: %d, origin read %d of %d", name, path, s, got, len(c.body))
				}
			}
			if s, h := post(); s != 429 || h.Get("Retry-After") != "60" {
				t.Errorf("%s %s: third request %d, Retry-After %q", name, path, s, h.Get("Retry-After"))
			}
			if name == "form" && path == "/otp" {
				if s := lab.get("a.test", "/otp"); s != 200 {
					t.Errorf("another method: %d", s)
				}
				for range 3 {
					if s := lab.get("a.test", "/watched"); s != 200 {
						t.Errorf("a rule that only watches: %d", s)
					}
				}
			}
		}
	}
}

// conssites25: bans count attacks only, never hit our own proxy, and can be lifted.
func TestTemporaryBans(t *testing.T) {
	o := testOrigin(t, answer("ok"))
	lab := startOriginLab(t, site{Domain: "a.test", Mode: "block", Origins: []origin{o}}, site{Domain: "watch.test", Mode: "monitor", Origins: []origin{o}})
	settings := &engineSettings{ControlKey: strings.Repeat("k", 40)}
	lab.e.settings.cur.Store(settings)
	from := func(ip, host, path string) int {
		return lab.get(host, path, "X-Forwarded-For", ip, "User-Agent", "Mozilla/5.0", "Accept", "*/*")
	}
	const attack = "/?q=1%27%20OR%201=1--%20-"
	for range 12 {
		from("203.0.113.5", "a.test", attack)
	}
	if s := from("203.0.113.5", "a.test", "/"); s != 200 {
		t.Fatalf("banned although switched off: %d", s)
	}
	settings = &engineSettings{ControlKey: settings.ControlKey}
	settings.AutoBan.Enabled, settings.AutoBan.Blocks, settings.AutoBan.Exempt = true, 3, []string{"203.0.113.77"}
	lab.e.settings.cur.Store(settings)
	for range 5 {
		from("203.0.113.6", "watch.test", attack)
		from("203.0.113.77", "a.test", attack)
		lab.get("a.test", attack, "User-Agent", "Mozilla/5.0", "Accept", "*/*") // from this machine, a listed proxy
		from("203.0.113.5", "a.test", attack)
	}
	for ip, want := range map[string]int{"203.0.113.6": 200, "203.0.113.77": 200, "203.0.113.5": 403, "203.0.113.99": 200} {
		if s := from(ip, "a.test", "/"); s != want {
			t.Errorf("%s: %d, want %d", ip, s, want)
		}
	}
	if s := lab.get("watch.test", "/"); s != 200 {
		t.Errorf("own proxy: %d", s)
	}
	if s := from("203.0.113.5", "watch.test", "/"); s != 403 {
		t.Errorf("a ban covers every site: %d", s)
	}
	if code, body := lab.control("GET", "/bans", settings.ControlKey, ""); code != 200 || strings.Count(body, `"ip"`) != 1 || !strings.Contains(body, "203.0.113.5") {
		t.Errorf("bans: %d %s", code, body)
	}
	if code, _ := lab.control("DELETE", "/bans/203.0.113.5", "wrong", ""); code != 403 {
		t.Errorf("lifted without the key: %d", code)
	}
	if code, _ := lab.control("DELETE", "/bans/203.0.113.5", settings.ControlKey, ""); code != 200 {
		t.Errorf("lift: %d", code)
	}
	if s := from("203.0.113.5", "a.test", "/"); s != 200 {
		t.Errorf("after lifting: %d", s)
	}
}

func writeFileNow(t *testing.T, path, content string) {
	t.Helper()
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Duration(stampCounter.Add(1)) * time.Second)
	_ = os.Chtimes(path, later, later)
}

// gopath12, gopath13, gopath26, conssites18, conssites19, consui6, consui7, deploydocs17
func TestCountryAndNetworkRules(t *testing.T) {
	folder := t.TempDir()
	geoFile := filepath.Join(folder, "countries.txt")
	t.Setenv("GEOIP_CIDR_FILE", geoFile)
	writeFileNow(t, geoFile, "203.0.113.0/24,ID\n198.51.100.0-198.51.100.255 US\n")
	t.Setenv("GLOBAL_BLOCKLIST_FILE", filepath.Join(folder, "global.json"))
	t.Setenv("THREAT_FEED_FILE", filepath.Join(folder, "feed.conf"))
	t.Setenv("AUTOBAN_FEED_FILE", filepath.Join(folder, "bans.conf"))
	writeFileNow(t, filepath.Join(folder, "feed.conf"), "198.51.100.8/32 1;\n")
	writeFileNow(t, filepath.Join(folder, "bans.conf"), "198.51.100.9/32 1;\n")
	lists := newAddressLists(filepath.Join(folder, "sites.json"))
	lists.refresh()
	if !lists.countries.loaded() {
		t.Fatal("country data not loaded")
	}
	handler := func(s site) *siteHandler {
		return &siteHandler{geo: s.GeoBlock, vpn: s.VpnBlock, vpnExtra: buildCIDRSet(s.VpnBlock.ExtraCIDRs)}
	}
	threat := func(h *siteHandler, ip string, on threatSwitches) string {
		if no := lists.check(h, net.ParseIP(ip), on, false); no != nil {
			return no.threat
		}
		return ""
	}
	only := handler(site{GeoBlock: geoBlockCfg{Mode: "allow", Countries: []string{"ID"}}})
	onlyKnown := handler(site{GeoBlock: geoBlockCfg{Mode: "allow", Countries: []string{"ID"}, Unknown: "block"}})
	not := handler(site{GeoBlock: geoBlockCfg{Mode: "block", Countries: []string{"US"}}})
	notKnown := handler(site{GeoBlock: geoBlockCfg{Mode: "block", Countries: []string{"US"}, Unknown: "block"}})
	vpn := handler(site{VpnBlock: vpnBlockCfg{Enabled: true, ExtraCIDRs: []string{"192.0.2.0/24", "2001:db8:5::/48"}}})
	plain := handler(site{})
	none, all := threatSwitches{}, threatSwitches{true, true}
	for _, c := range []struct {
		name string
		h    *siteHandler
		ip   string
		on   threatSwitches
		want string
	}{
		{"own country", only, "203.0.113.1", none, ""}, {"other country", only, "198.51.100.1", none, "geo_block"},
		{"private", onlyKnown, "192.168.1.1", none, ""}, {"loopback", notKnown, "127.0.0.1", none, ""},
		{"IPv6, block rule", not, "2a00::1", none, ""}, {"IPv6 refused on request", notKnown, "2a00::1", none, "geo_block"},
		{"block rule", not, "198.51.100.1", none, "geo_block"}, {"mapped address", not, "::ffff:198.51.100.1", none, "geo_block"},
		{"extra range", vpn, "192.0.2.4", none, "vpn_block"}, {"extra range, IPv6", vpn, "2001:db8:5::1", none, "vpn_block"},
		{"range of another site", plain, "192.0.2.4", none, ""},
		{"feed, not enforced", plain, "198.51.100.8", none, ""}, {"feed", plain, "198.51.100.8", all, "threat_feed"},
		{"ban, not enforced", plain, "198.51.100.9", none, ""}, {"ban", plain, "198.51.100.9", all, "temp_ban"},
	} {
		if got := threat(c.h, c.ip, c.on); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	writeFileNow(t, geoFile, "198.51.100.0/24,ID\n")
	writeFileNow(t, filepath.Join(folder, "global.json"), `["203.0.113.9"]`)
	lists.refresh()
	if got := threat(not, "198.51.100.1", none) + threat(plain, "203.0.113.9", none); got != "global_blocklist" {
		t.Errorf("after the files changed: %q", got)
	}
	writeFileNow(t, filepath.Join(folder, "global.json"), `["203.0.1`)
	lists.refresh()
	if got := threat(plain, "203.0.113.9", none); got != "global_blocklist" {
		t.Error("a damaged file emptied the list")
	}

	off := false
	for _, word := range []string{"1", "true", "YES", "on"} {
		t.Setenv("THREAT_INTEL_ENFORCE", word)
		if s := (&engineSettings{}).threatSwitches(); s != all {
			t.Errorf("THREAT_INTEL_ENFORCE=%s: %+v", word, s)
		}
	}
	settings := &engineSettings{}
	settings.Threat.EnforceFeeds = &off
	if s := settings.threatSwitches(); s.feeds || !s.bans {
		t.Errorf("the setting does not win: %+v", s)
	}
}

// Monitor mode watches the inspection; what the owner forbade himself stays forbidden.
func TestEachGateHasItsThreatName(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	o := []origin{testOrigin(t, answer("ok"))}
	sites := []site{
		{Domain: "ip.test", AccessRules: accessRules{BlockIPs: []string{"203.0.113.5"}}},
		{Domain: "only.test", AccessRules: accessRules{AllowIPs: []string{"203.0.113.0/30"}}},
		{Domain: "path.test", PathRules: []pathRule{{Path: "/x", Action: "block"}}},
		{Domain: "bot.test", BotBlock: botBlockCfg{Enabled: true}},
		{Domain: "rate.test", RateLimit: rateLimitCfg{Enabled: true, Rate: 1}},
		{Domain: "custom.test", CustomRules: []customRule{{Field: "uri", Op: "equals", Value: "/x"}}},
	}
	for i := range sites {
		sites[i].Origins, sites[i].Mode = o, "monitor"
	}
	lab := startOriginLab(t, sites...)
	for range 2 { // the second one is over the rate
		for _, s := range sites {
			lab.get(s.Domain, "/x", "X-Forwarded-For", "203.0.113.5", "User-Agent", "sqlmap/1.8")
		}
	}
	want := map[string]string{"ip.test": "ip_block", "only.test": "ip_block", "path.test": "path_rule", "bot.test": "bot", "rate.test": "rate_limit", "custom.test": "custom_rule"}
	seen := map[string]string{}
	for end := time.Now().Add(20 * time.Second); len(seen) < len(want) && time.Now().Before(end); { // written in the background
		for _, row := range readAuditRows(t, filepath.Join(logs, "blocked-"+time.Now().UTC().Format(logDayLayout)+".jsonl")) {
			seen[row.Host] = row.Threat
		}
	}
	for host, threat := range want {
		if seen[host] != threat {
			t.Errorf("%s: %q, want %q", host, seen[host], threat)
		}
	}
}

// trusted_ips: known visitors pass what is only a guess about visitors, but no attack and no
// block of the owner.
func TestTrustedAddresses(t *testing.T) {
	t.Setenv("THREAT_INTEL_ENFORCE", "true")
	o := []origin{testOrigin(t, answer("ok"))}
	rules := func(block ...string) accessRules {
		return accessRules{AllowIPs: []string{"192.0.2.1"}, BlockIPs: block, TrustedIPs: []string{"203.0.113.0/28"}}
	}
	lab := startOriginLab(t,
		site{Domain: "a.test", Origins: o, Mode: "block", AccessRules: rules(), BotBlock: botBlockCfg{Enabled: true, BlockEmptyUA: true}, GeoBlock: geoBlockCfg{Mode: "allow", Countries: []string{"ID"}, Unknown: "block"},
			VpnBlock: vpnBlockCfg{Enabled: true, ExtraCIDRs: []string{"203.0.113.0/24"}}, RateLimit: rateLimitCfg{Enabled: true, Rate: 1}, Challenge: challengeCfg{Enabled: true}},
		site{Domain: "b.test", Origins: o, Mode: "block", AccessRules: rules("203.0.113.5")})
	get := func(host, path, ip string) int {
		return lab.get(host, path, "X-Forwarded-For", ip, "User-Agent", "")
	}
	for range 5 {
		if s := get("a.test", "/", "203.0.113.5"); s != 200 {
			t.Fatalf("trusted visitor: %d", s)
		}
	}
	if s := get("a.test", "/?id=1%27%20OR%20%271%27=%271%27--%20", "203.0.113.5"); s != 403 {
		t.Errorf("attack from a trusted address: %d", s)
	}
	if s := get("a.test", "/", "203.0.113.99"); s != 403 {
		t.Errorf("somebody else: %d", s)
	}
	if s := get("b.test", "/", "203.0.113.5"); s != 403 {
		t.Errorf("trusted and blocked by the owner: %d", s)
	}
}

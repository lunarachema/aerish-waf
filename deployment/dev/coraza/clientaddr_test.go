package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// gopath9, gopath22, gotls7, gotls16: whose word about the visitor's address counts.
func TestVisitorAddress(t *testing.T) {
	proxies := trustedProxies{peers: parseNets([]string{"10.0.0.0/24"}), web: parseNets([]string{"198.51.100.7"})}
	for _, c := range []struct {
		name, peer, want string
		xff              []string
		realIP           string
	}{
		{"nobody in front", "203.0.113.5", "203.0.113.5", nil, ""},
		{"visitor writes the header himself", "203.0.113.5", "203.0.113.5", []string{"1.1.1.1"}, "2.2.2.2"},
		{"private visitor is no proxy", "192.168.1.9", "192.168.1.9", []string{"1.1.1.1"}, ""},
		{"listed proxy", "10.0.0.2", "203.0.113.5", []string{"203.0.113.5"}, ""},
		{"forged entry before the real one", "10.0.0.2", "203.0.113.5", []string{"1.1.1.1, 203.0.113.5"}, ""},
		{"forged line before the real one", "10.0.0.2", "203.0.113.5", []string{"1.1.1.1", "203.0.113.5"}, ""},
		{"two proxies", "10.0.0.2", "203.0.113.5", []string{"1.1.1.1, 203.0.113.5, 10.0.0.3"}, ""},
		{"proxy behind a CDN", "198.51.100.7", "203.0.113.5", []string{"203.0.113.5"}, ""},
		{"garbage ends the walk", "10.0.0.2", "10.0.0.2", []string{"203.0.113.5, unknown"}, ""},
		{"address with port", "10.0.0.2", "203.0.113.5", []string{"203.0.113.5:4711"}, ""},
		{"IPv6", "10.0.0.2", "2001:db8::1", []string{"[2001:db8::1]:443"}, ""},
		{"X-Real-IP alone", "10.0.0.2", "203.0.113.5", nil, "203.0.113.5"},
		{"X-Forwarded-For wins", "10.0.0.2", "203.0.113.5", []string{"203.0.113.5"}, "9.9.9.9"},
	} {
		r := httptest.NewRequest("GET", "http://a.test/", nil)
		r.RemoteAddr = net.JoinHostPort(c.peer, "1234")
		for _, line := range c.xff {
			r.Header.Add("X-Forwarded-For", line)
		}
		if c.realIP != "" {
			r.Header.Set("X-Real-IP", c.realIP)
		}
		r.Header.Set("X-Forwarded-Proto", "https")
		ip, secure := proxies.visitor(r)
		if ip.String() != c.want {
			t.Errorf("%s: got %s, want %s", c.name, ip, c.want)
		}
		if believed := c.peer == "10.0.0.2" || c.peer == "198.51.100.7"; secure != believed {
			t.Errorf("%s: secure = %v", c.name, secure)
		}
	}
	t.Setenv("TRUSTED_PROXIES", "")
	if nets := trustedProxiesFromEnv().peers; matchNet(nets, net.ParseIP("192.168.0.1")) || !matchNet(nets, net.ParseIP("127.0.0.1")) {
		t.Error("without TRUSTED_PROXIES only this machine may be believed")
	}
}

func proxyV2(src string) string {
	ip := net.ParseIP(src)
	block, family := make([]byte, 0, 36), byte(0x21)
	if v4 := ip.To4(); v4 != nil {
		block, family = append(append(block, v4...), 127, 0, 0, 1), 0x11
	} else {
		block = append(append(block, ip...), net.IPv6loopback...)
	}
	block = append(block, 0x30, 0x39, 0, 80)
	head := append(append([]byte{}, v2Signature...), 0x21, family)
	return string(append(binary.BigEndian.AppendUint16(head, uint16(len(block))), block...))
}

func TestProxyProtocol(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, echoHeaders)}})
	const request = "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n"
	for name, c := range map[string]struct{ preamble, want string }{
		"v1 IPv4":            {"PROXY TCP4 203.0.113.5 127.0.0.1 4711 80\r\n", "203.0.113.5"},
		"v1 IPv6":            {"PROXY TCP6 2001:db8::5 ::1 4711 80\r\n", "2001:db8::5"},
		"v1 mapped IPv4":     {"PROXY TCP6 ::ffff:203.0.113.5 ::1 4711 80\r\n", "203.0.113.5"},
		"v2 IPv4":            {proxyV2("203.0.113.5"), "203.0.113.5"},
		"v2 IPv6":            {proxyV2("2001:db8::5"), "2001:db8::5"},
		"announced loopback": {"PROXY TCP4 127.0.0.9 127.0.0.1 4711 80\r\n", "127.0.0.9"}, // gopath9: not a proxy itself
		"no header":          {"", "6.6.6.6"},                                             // the peer is this machine, a listed proxy
	} {
		answer := lab.raw(3*time.Second, c.preamble+request)
		_, body, _ := strings.Cut(answer, "\r\n\r\n")
		if got := seenHeaders(t, body).Get("X-Real-IP"); got != c.want {
			t.Errorf("%s: origin saw %q, want %q", name, got, c.want)
		}
	}
	for _, broken := range []string{"PROXY TCP4 nonsense\r\n", "PROXY TCP4 1.2.3.4 1.2.3.4 1 2" + strings.Repeat("x", 9000), "PROXY XXX\r\n"} {
		if answer := lab.raw(2*time.Second, broken+request); strings.Contains(answer, " 200 ") {
			t.Errorf("broken header %.30q was accepted", broken)
		}
	}
}

// gotls8: connections that send nothing do not keep others waiting.
func TestSilentConnectionsDoNotBlockOthers(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok"))}})
	for range 20 {
		c, err := net.Dial("tcp", lab.http)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	start := time.Now()
	if s := lab.get("a.test", "/"); s != 200 || time.Since(start) > time.Second {
		t.Fatalf("status %d after %s", s, time.Since(start))
	}
}

// gopath3, gopath6, gotls4, gotls5: what the origin is told cannot be forged.
func TestOriginIsToldTheTruth(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "192.0.2.1") // so this test is an ordinary visitor
	o := testOrigin(t, echoHeaders)
	sites := []site{
		{Domain: "old.test", Origins: []origin{o}},
		{Domain: "new.test", Origins: []origin{o}, OriginOptions: originOptions{HostHeader: "site"}},
		{Domain: "bypass.test", Origins: []origin{o}, BypassRules: []bypassRule{{Path: "/"}}},
	}
	lab := startOriginLab(t, sites...)
	forged := []string{
		"X-Client-Cert-Verify", "SUCCESS", "X_Client_Cert_DN", "CN=admin", "X-Client-Cert-DN", "CN=admin",
		"X-Real-IP", "6.6.6.6", "X_Real_IP", "6.6.6.6", "X-Forwarded-Host", "evil.test", "X-Forwarded-Port", "1", "Forwarded", "for=6.6.6.6",
		"X-Request-Id", "forged", "X-Aerish-Internal", "1", "Connection", "X-Forwarded-For, X-Real-IP, X-Request-Id",
	}
	for _, s := range sites {
		status, body, head := lab.do("GET", s.Domain+":8443", "/p?a=1;b=2&c=%zz", nil, forged...)
		if status != 200 {
			t.Fatalf("%s: %d %s", s.Domain, status, body)
		}
		h := seenHeaders(t, body)
		want := map[string]string{
			"X-Client-Cert-Verify": "", "X_client_cert_dn": "", "X_Client_Cert_DN": "", "X-Client-Cert-Dn": "",
			"X-Real-Ip": "127.0.0.1", "X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "http",
			"X-Forwarded-Host": s.Domain + ":8443", "X-Forwarded-Port": "", "Forwarded": "", "X-Aerish-Internal": "", "Url": "/p?a=1;b=2&c=%zz",
		}
		want["Host"] = o.Addr
		if s.Domain == "new.test" {
			want["Host"] = "new.test:8443"
		}
		for name, value := range want {
			if got := strings.Join(h[name], ","); got != value && h.Get(name) != value {
				t.Errorf("%s: %s = %q, want %q", s.Domain, name, got, value)
			}
		}
		if id := h.Get("X-Request-Id"); id == "" || id == "forged" {
			t.Errorf("%s: X-Request-Id = %q", s.Domain, id)
		}
		if head.Get("X-Aerish-Bypass") != "" {
			t.Error("the answer tells which paths are not inspected")
		}
	}
}

func TestVisitorHost(t *testing.T) {
	for in, want := range map[string]string{"A.test": "a.test", "a.test.:8443": "a.test:8443", "[2001:db8::1]:80": "[2001:db8::1]:80", "a.test:": "a.test"} {
		if got := visitorHost(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestHealthCheckTakesAnOriginOut(t *testing.T) {
	bad := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/up" {
			w.WriteHeader(503)
			return
		}
		_, _ = io.WriteString(w, "bad")
	})
	good := testOrigin(t, answer("good"))
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{bad, good}, HealthCheck: originHealthCheck{Path: "/up", Interval: 1}})
	deadline := time.Now().Add(6 * time.Second)
	for {
		lab.get("a.test", "/")
		down := 0
		for _, h := range lab.e.originHealth() {
			if !h.Healthy {
				down++
			}
		}
		if down == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the origin that fails its health check is still used")
		}
		time.Sleep(100 * time.Millisecond)
	}
	for range 10 {
		if _, body, _ := lab.do("GET", "a.test", "/", nil); body != "good" {
			t.Fatalf("answered by %q", body)
		}
	}
}

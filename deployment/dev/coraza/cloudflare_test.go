package main

import (
	"net/http/httptest"
	"testing"
)

// Behind Cloudflare every connection comes from Cloudflare. Limits and lists must still
// work with the address of the visitor, and nobody else may choose that address.
func TestVisitorBehindCloudflare(t *testing.T) {
	proxies := trustedProxies{web: trustedNets("HTTP_TRUSTED_PROXIES", "Cloudflare")}
	if len(proxies.web) != len(cloudflareRanges) {
		t.Fatalf("%d of %d ranges are readable", len(proxies.web), len(cloudflareRanges))
	}
	for _, c := range []struct{ peer, forwarded, want string }{
		{"172.68.10.4:443", "203.0.113.9", "203.0.113.9"},
		{"172.68.10.4:443", "10.0.0.1, 203.0.113.9", "203.0.113.9"}, // the visitor wrote the first entry
		{"[2606:4700::1]:443", "2001:db8::5", "2001:db8::5"},
		{"198.51.100.7:443", "203.0.113.9", "198.51.100.7"}, // around Cloudflare: not believed
	} {
		r := httptest.NewRequest("GET", "https://a.test/", nil)
		r.RemoteAddr = c.peer
		r.Header.Set("X-Forwarded-For", c.forwarded)
		if ip, _ := proxies.visitor(r); ip.String() != c.want {
			t.Errorf("%s, %q: %s, want %s", c.peer, c.forwarded, ip, c.want)
		}
	}
}

// Cloudflare "Flexible" comes over HTTP for a visitor on HTTPS. Sending it to HTTPS would
// never end, whether or not the operator listed Cloudflare. Everybody else is still sent.
func TestNoEndlessRedirectBehindFlexible(t *testing.T) {
	o := []origin{testOrigin(t, answer("ok"))}
	for _, list := range []string{"", "cloudflare"} {
		t.Setenv("HTTP_TRUSTED_PROXIES", list)
		lab := startOriginLab(t, site{Domain: "a.test", Redirect: true, Origins: o})
		for _, c := range []struct {
			peer, proto string
			want        int
		}{
			{"172.68.10.4:443", "https", 200},
			{"[2606:4700::1]:443", "https", 200},
			{"172.68.10.4:443", "http", 301},
			{"172.68.10.4:443", "", 301},
			{"198.51.100.7:443", "https", 301},
		} {
			r := httptest.NewRequest("GET", "http://a.test/a?b=1", nil)
			r.RemoteAddr = c.peer
			if c.proto != "" {
				r.Header.Set("X-Forwarded-Proto", c.proto)
			}
			w := httptest.NewRecorder()
			lab.e.ServeHTTP(w, r)
			if w.Code != c.want {
				t.Errorf("list %q, %+v: %d", list, c, w.Code)
			}
		}
	}
}

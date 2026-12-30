package main

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// startNameServer answers every question for the A record of a name with 127.0.0.1, or does what
// mode says. It counts the questions.
func startNameServer(t *testing.T) (mode *atomic.Value, asked *atomic.Int64) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mode, asked = new(atomic.Value), new(atomic.Int64)
	mode.Store("answer")
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			asked.Add(1)
			end := 12
			for end < n && buf[end] != 0 {
				end += int(buf[end]) + 1
			}
			end += 5 // the last label, type and class
			if end > n {
				continue
			}
			out := append([]byte(nil), buf[:end]...)
			out[2], out[3], out[7], out[9], out[11] = 0x81, 0x80, 0, 0, 0
			switch mode.Load() {
			case "silent":
				continue
			case "garbage":
				out = []byte("nonsense")
			case "servfail":
				out[3] = 0x82
			case "no such name":
				out[3] = 0x83
			case "cluster is silent": // only the DNS outside answers
				out[3] = 0x83
				if bytes.Contains(buf[:end], []byte("cluster")) {
					out[3] = 0x82
				}
			case "answer":
				if out[end-3] == 1 { // A
					out[7] = 1
					out = append(out, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1)
				}
			}
			_, _ = pc.WriteTo(out, from)
		}
	}()
	before := net.DefaultResolver
	// With a resolver of its own: a question that is asked again after the test must not look at the one that changes.
	dialer := &net.Dialer{Resolver: &net.Resolver{}}
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = before; _ = pc.Close() })
	return mode, asked
}

// The application runs, but nobody says where: its last address goes on being used.
func TestOriginStaysWhileTheNameServerIsSilent(t *testing.T) {
	for _, c := range []struct {
		mode string
		want int
	}{{"servfail", 200}, {"garbage", 200}, {"silent", 200}, {"no such name", 502}} {
		t.Run(c.mode, func(t *testing.T) {
			lastOriginNames = &originNames{known: map[string]*originName{}}
			mode, asked := startNameServer(t)
			o := testOrigin(t, func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Connection", "close") })
			_, port, _ := net.SplitHostPort(o.Addr)
			o.Addr = net.JoinHostPort("app.example.internal", port)
			lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{o}}, site{Domain: "b.test", Origins: []origin{{Scheme: "http", Addr: "new.example.internal:" + port}}})
			if s := lab.get("a.test", "/"); s != 200 {
				t.Fatalf("with a name server: %d", s)
			}
			mode.Store(c.mode)
			begin := time.Now()
			if s := lab.get("a.test", "/"); s != c.want {
				t.Errorf("the first request: %d, want %d", s, c.want)
			}
			if d := time.Since(begin); d > namePatience+time.Second {
				t.Errorf("it took %s", d)
			}
			if c.want == 200 {
				before, begin := asked.Load(), time.Now()
				for range 20 {
					if s := lab.get("a.test", "/"); s != 200 {
						t.Errorf("a later request: %d", s)
					}
				}
				if n := asked.Load() - before; n > 0 && time.Since(begin) < nameAskAgain {
					t.Errorf("%d more questions within %s", n, time.Since(begin))
				}
				// Not for ever.
				k := lastOriginNames.known["app.example.internal"]
				k.failing, k.asked = k.failing.Add(-nameHeld), k.asked.Add(-nameHeld)
				if c.mode == "servfail" {
					if s := lab.get("a.test", "/"); s != 502 {
						t.Errorf("after %s: %d", nameHeld, s)
					}
				}
			}
			if c.mode == "servfail" || c.mode == "no such name" { // nobody knows an address of this one
				if s := lab.get("b.test", "/"); s != 502 {
					t.Errorf("a name that never had an address: %d", s)
				}
			}
			mode.Store("answer")
			if a, b := lab.get("a.test", "/"), lab.get("b.test", "/"); a != 200 || b != 200 {
				t.Errorf("when it answers again: %d %d", a, b)
			}
		})
	}
}

// Where an answer leads counts, also when nobody is there, and an old address is checked anew.
func TestOldAddressOfAnOrigin(t *testing.T) {
	mode, _ := startNameServer(t)
	o := testOrigin(t, answer("ok"))
	_, port, _ := net.SplitHostPort(o.Addr)
	n := &originNames{known: map[string]*originName{"app.example.internal": {ip: "127.0.0.1"}, "cloud.example.internal": {ip: "169.254.169.254"}}}
	guarded := &net.Dialer{Timeout: time.Second, Control: allowedOriginsFromEnv().refuse}
	dial := func(host, port string) error {
		c, err := n.dial(t.Context(), guarded, "tcp", net.JoinHostPort(host, port))
		if err == nil {
			_ = c.Close()
		}
		return err
	}
	n.known["app.example.internal"].ip = "192.0.2.1"
	if err := dial("app.example.internal", port); err != nil || n.known["app.example.internal"].ip != "127.0.0.1" {
		t.Errorf("a new answer: %v, %+v", err, n.known["app.example.internal"])
	}
	mode.Store("servfail")
	if err := dial("app.example.internal", port); err != nil {
		t.Error(err)
	}
	if err := dial("cloud.example.internal", "80"); err == nil || !errors.Is(err, errCloudService) {
		t.Errorf("an old address at a cloud service: %v", err)
	}
}

// A short name in a cluster: the DNS of the cluster cannot answer, and the one outside says that
// there is no such name.
func TestShortNameOfAnOrigin(t *testing.T) {
	before := resolvConf
	resolvConf = filepath.Join(t.TempDir(), "resolv.conf")
	defer func() { resolvConf = before }()
	if err := os.WriteFile(resolvConf, []byte("nameserver 10.96.0.10\nsearch old.example\nsearch toko.svc.cluster.local svc.cluster.local cluster.local.\noptions ndots:5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if d := searchDomains(); len(d) != 3 || d[2] != "cluster.local" {
		t.Errorf("search domains: %q", d)
	}
	mode, _ := startNameServer(t)
	o := testOrigin(t, answer("ok"))
	_, port, _ := net.SplitHostPort(o.Addr)
	for host, stays := range map[string]bool{"shop": true, "shop.toko": true, "shop.toko.svc": true, "shop.": false} {
		n := &originNames{known: map[string]*originName{}}
		dial := func() error {
			c, err := n.dial(t.Context(), &net.Dialer{Timeout: 3 * time.Second}, "tcp", net.JoinHostPort(host, port))
			if err == nil {
				_ = c.Close()
			}
			return err
		}
		mode.Store("answer")
		if err := dial(); err != nil {
			t.Fatal(host, err)
		}
		mode.Store("cluster is silent")
		for range 3 {
			if err := dial(); (err == nil) != stays {
				t.Errorf("%s while the cluster is silent: %v", host, err)
			}
		}
		if stays {
			n.known[host].asked = time.Time{}
			mode.Store("no such name") // from all of them: the application is gone
			if err := dial(); err == nil || n.known[host] != nil {
				t.Errorf("%s is gone, but its address is used: %v", host, err)
			}
		}
	}
}

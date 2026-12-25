package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const testKey = "0123456789abcdef0123456789abcdef0123456789abcdef"

// fakeEngine confirms the file it finds, as the real one does.
func fakeEngine(t *testing.T, dir string, reloads *atomic.Int32) string {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/reload" {
			reloads.Add(1)
			if r.Header.Get("X-Aerish-Key") != testKey {
				w.WriteHeader(http.StatusForbidden)
				return
			}
		}
		content, _ := os.ReadFile(filepath.Join(dir, ingressFile))
		sum := sha256.Sum256(content)
		fmt.Fprintf(w, `{"config":{"site_errors":[],"ingress":{"sha256":%q}}}`, hex.EncodeToString(sum[:]))
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func testGateway(t *testing.T, reloads *atomic.Int32, objects ...client.Object) (*gateway, client.Client) {
	t.Helper()
	c := fake.NewClientBuilder().WithScheme(newScheme()).WithObjects(objects...).WithStatusSubresource(&networking.Ingress{}, &WafPolicy{}).Build()
	cfg := config{dataDir: t.TempDir(), certsDir: t.TempDir(), className: "aerish", controllerName: "x/y", namespace: "waf"}
	g := &gateway{client: c, cfg: cfg, key: testKey, engine: newEngineClient(fakeEngine(t, cfg.dataDir, reloads), testKey), done: make(chan struct{}), report: func(*outcome) {}}
	var err error
	if g.own, err = selfSigned(time.Now()); err != nil {
		t.Fatal(err)
	}
	g.data, _ = openFolder(cfg.dataDir)
	g.certs, _ = openFolder(cfg.certsDir)
	return g, c
}

func pass(t *testing.T, g *gateway) {
	t.Helper()
	if _, err := g.Reconcile(context.Background(), onePass); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, parts ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(parts...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func classOf(name string) *string { return &name }

func TestOnePass(t *testing.T) {
	var reloads atomic.Int32
	l := newLab()
	mine, other, old, none := l.ingress("a", "mine", nil, "mine.test/=web"), l.ingress("a", "other", nil, "other.test/=web"), l.ingress("a", "old", map[string]string{legacyClass: "aerish"}, "old.test/=web"), l.ingress("a", "none", nil, "none.test/=web")
	mine.Spec.IngressClassName, other.Spec.IngressClassName = classOf("waf"), classOf("nginx")
	class := &networking.IngressClass{ObjectMeta: meta.ObjectMeta{Name: "waf"}, Spec: networking.IngressClassSpec{Controller: "x/y"}}
	g, _ := testGateway(t, &reloads, mine, other, old, none, class)
	pass(t, g)
	got := read(t, g.cfg.dataDir, ingressFile)
	for host, want := range map[string]bool{"mine.test": true, "old.test": true, "other.test": false, "none.test": false} {
		if strings.Contains(got, host) != want {
			t.Errorf("%s served: %v, want %v", host, !want, want)
		}
	}
	if s := read(t, g.cfg.dataDir, settingsFileName); !strings.Contains(s, testKey) {
		t.Errorf("no control key for the engine: %s", s)
	}
	expect(t, "sites of the Console", read(t, g.cfg.dataDir, sitesFile), "[]")
	read(t, g.cfg.certsDir, defaultCertFolder, keyFile)
	pass(t, g)
	expect(t, "loads without a change", reloads.Load(), int32(1))
	g.cfg.withoutClass = true
	pass(t, g)
	expect(t, "loads after a change", reloads.Load(), int32(2))
	if !strings.Contains(read(t, g.cfg.dataDir, ingressFile), "none.test") {
		t.Error("an Ingress without a class is not served")
	}
}

// The files of the Console arrive byte for byte, their certificates win over those of an
// Ingress, and what the Console removes disappears.
func TestFilesOfTheConsole(t *testing.T) {
	var mu sync.Mutex
	files, etag, down := map[string][]byte{}, "", false
	put := func(tag string, f map[string]string) {
		mu.Lock()
		defer mu.Unlock()
		files, etag = map[string][]byte{}, tag
		for name, content := range f {
			files[name] = []byte(content)
		}
	}
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case down || r.Header.Get("X-Aerish-Key") != testKey:
			w.WriteHeader(http.StatusForbidden)
		case r.Header.Get("If-None-Match") == etag:
			mu.Unlock()
			time.Sleep(20 * time.Millisecond)
			mu.Lock()
			w.WriteHeader(http.StatusNotModified)
		default:
			w.Header().Set("ETag", etag)
			_ = json.NewEncoder(w).Encode(map[string]any{"files": files})
		}
	}))
	defer console.Close()
	sites := "[ {\"domain\": \"c.test\"} ]\n"
	put("1", map[string]string{sitesFile: sites, "certs/c.test/fullchain.pem": "chain", "certs/c.test/privkey.pem": "key",
		"certs/../../x/fullchain.pem": "bad", "../evil": "bad", "tor-exit-nodes.json": "[]"})

	var reloads atomic.Int32
	g, _ := testGateway(t, &reloads)
	woken := make(chan struct{}, 16)
	wait := func() {
		t.Helper()
		select {
		case <-woken:
		case <-time.After(10 * time.Second):
			t.Fatal("nothing came from the Console")
		}
	}
	noCopy := func(context.Context) ([]byte, error) { return nil, os.ErrNotExist }
	g.console = newConsoleSync(console.URL, testKey, time.Second, noCopy, func() { woken <- struct{}{} })
	pass(t, g)
	if _, err := os.Stat(filepath.Join(g.cfg.dataDir, ingressFile)); err == nil {
		t.Fatal("served before the Console was asked")
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() { _ = g.console.Start(ctx) }()
	wait()
	pass(t, g)
	expect(t, "sites", read(t, g.cfg.dataDir, sitesFile), sites)
	expect(t, "certificate", read(t, g.cfg.certsDir, "c.test", chainFile), "chain")
	if _, err := os.Stat(filepath.Join(g.cfg.certsDir, "..", "evil")); err == nil {
		t.Error("a file outside the folder was written")
	}
	packed := []byte(read(t, g.cfg.dataDir, copyFile))

	put("2", map[string]string{sitesFile: "[]"})
	wait()
	pass(t, g)
	expect(t, "sites after the change", read(t, g.cfg.dataDir, sitesFile), "[]")
	for _, gone := range []string{filepath.Join(g.cfg.certsDir, "c.test"), filepath.Join(g.cfg.dataDir, "tor-exit-nodes.json")} {
		if _, err := os.Stat(gone); err == nil {
			t.Errorf("%s is still there", gone)
		}
	}
	stop()

	// Another pod starts while the Console is away.
	mu.Lock()
	down = true
	mu.Unlock()
	h, _ := testGateway(t, &reloads)
	h.console = newConsoleSync(console.URL, testKey, time.Second, func(context.Context) ([]byte, error) { return packed, nil }, func() { woken <- struct{}{} })
	ctx, stop = context.WithCancel(context.Background())
	defer stop()
	go func() { _ = h.console.Start(ctx) }()
	wait()
	pass(t, h)
	expect(t, "sites from the copy", read(t, h.cfg.dataDir, sitesFile), sites)
	expect(t, "certificate from the copy", read(t, h.cfg.certsDir, "c.test", keyFile), "key")
	if h.latest.Load().copy != nil {
		t.Error("an old copy would replace the one in the Secret")
	}
}

func TestControlKeyIsSharedByAllPods(t *testing.T) {
	id := types.NamespacedName{Namespace: "waf", Name: "keys"}
	c := fake.NewClientBuilder().WithScheme(newScheme()).WithObjects(&core.Secret{ObjectMeta: meta.ObjectMeta{Namespace: id.Namespace, Name: id.Name}}).Build()
	keys := make(chan string, 8)
	for range cap(keys) {
		go func() {
			key, err := controlKey(context.Background(), c, id)
			if err != nil {
				t.Error(err)
			}
			keys <- key
		}()
	}
	first := <-keys
	if !keyForm.MatchString(first) {
		t.Fatalf("not a key: %q", first)
	}
	for range cap(keys) - 1 {
		expect(t, "key", <-keys, first)
	}
}

type eventLog []string

func (e *eventLog) Eventf(about, _ runtime.Object, _, reason, _, format string, args ...any) {
	*e = append(*e, about.(client.Object).GetName()+" "+reason+" "+fmt.Sprintf(format, args...))
}

func TestStatusOfTheObjects(t *testing.T) {
	l := newLab()
	ing := l.ingress("a", "main", nil, "a.test/=web")
	p := l.policy("a", "p", `{}`, "main")
	svc := &core.Service{ObjectMeta: meta.ObjectMeta{Namespace: "waf", Name: "gw"}, Spec: core.ServiceSpec{Type: core.ServiceTypeLoadBalancer}}
	svc.Status.LoadBalancer.Ingress = []core.LoadBalancerIngress{{IP: "203.0.113.7"}, {Hostname: "lb.example.com"}}
	cache := &core.Secret{ObjectMeta: meta.ObjectMeta{Namespace: "waf", Name: "copy"}}
	var reloads atomic.Int32
	_, c := testGateway(t, &reloads, ing, p, svc, cache)
	var events eventLog
	w := newStatusWriter(c, c, config{namespace: "waf", cacheSecret: "copy", publishName: types.NamespacedName{Namespace: "waf", Name: "gw"}}, &events)
	now := testStart
	w.now = func() time.Time { return now }
	o := &outcome{served: l.ingresses, policies: l.snapshot.policies, copy: []byte("packed"),
		problems: map[types.NamespacedName]string{{Namespace: "a", Name: "p"}: "no"}, notes: []note{{ing, "Bad", "100% wrong"}}}
	write := func() {
		t.Helper()
		if err := w.write(context.Background(), o); err != nil {
			t.Fatal(err)
		}
	}
	write()
	write()
	expect(t, "events", []string(events), []string{"main Bad 100% wrong"})
	now = now.Add(time.Hour)
	write()
	expect(t, "events after an hour", len(events), 2)

	var got networking.Ingress
	_ = c.Get(context.Background(), client.ObjectKeyFromObject(ing), &got)
	expect(t, "address", got.Status.LoadBalancer.Ingress, []networking.IngressLoadBalancerIngress{{IP: "203.0.113.7"}, {Hostname: "lb.example.com"}})
	var policy WafPolicy
	_ = c.Get(context.Background(), client.ObjectKeyFromObject(p), &policy)
	expect(t, "condition", []string{string(policy.Status.Conditions[0].Status), policy.Status.Conditions[0].Message}, []string{"False", "no"})
	var s core.Secret
	_ = c.Get(context.Background(), client.ObjectKeyFromObject(cache), &s)
	expect(t, "copy", string(s.Data[cacheKey]), "packed")
}

func TestStateNeedsTheKey(t *testing.T) {
	g := &gateway{key: testKey, done: make(chan struct{})}
	ask := func(path, key string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("X-Aerish-Key", key)
		w := httptest.NewRecorder()
		g.handler().ServeHTTP(w, r)
		return w.Code
	}
	expect(t, "answers", []int{ask("/state", ""), ask("/state", testKey), ask("/readyz", ""), ask("/healthz", "")}, []int{403, 200, 503, 200})
}

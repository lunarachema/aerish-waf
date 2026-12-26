package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// Somebody gave the Console a new volume, because the old one was lost. The sites stay online.
func TestNewVolumeOfTheConsoleTakesNothingAway(t *testing.T) {
	var saved atomic.Bool // the backup is restored
	console := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sites, etag := `[]`, `"new"`
		if saved.Load() {
			sites, etag = `[{"domain":"b.test"}]`, `"restored"`
		} else {
			w.Header().Set("X-Aerish-New", "1")
		}
		if r.Header.Get("If-None-Match") == etag {
			time.Sleep(20 * time.Millisecond)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_ = json.NewEncoder(w).Encode(map[string]any{"files": map[string][]byte{sitesFile: []byte(sites)}})
	}))
	defer console.Close()
	before := map[string][]byte{sitesFile: []byte(`[{"domain":"a.test"}]`), "auto-ban-blocklist.conf": []byte("203.0.113.9\n")}
	packed, err := packCache(before)
	if err != nil {
		t.Fatal(err)
	}
	start := func(cache func(context.Context) ([]byte, error)) (*consoleSync, chan struct{}, context.CancelFunc) {
		woken := make(chan struct{}, 16)
		c := newConsoleSync(console.URL, testKey, time.Second, cache, func() { woken <- struct{}{} })
		ctx, stop := context.WithCancel(context.Background())
		go func() { _ = c.Start(ctx) }()
		return c, woken, stop
	}
	wait := func(woken chan struct{}) {
		t.Helper()
		select {
		case <-woken:
		case <-time.After(10 * time.Second):
			t.Fatal("nothing happened")
		}
	}

	// One failed read of the copy must not make the empty volume count.
	var reads atomic.Int32
	c, woken, stop := start(func(context.Context) ([]byte, error) {
		if reads.Add(1) == 1 {
			return nil, errors.New("the API server is busy")
		}
		return packed, nil
	})
	defer stop()
	wait(woken)
	files, live, _ := c.files()
	expect(t, "sites with a new volume", string(files[sitesFile]), string(before[sitesFile]))
	expect(t, "bans with a new volume", string(files["auto-ban-blocklist.conf"]), string(before["auto-ban-blocklist.conf"]))
	expect(t, "taken for the Console's own word, so that the copy is replaced", live, false)
	saved.Store(true)
	wait(woken)
	files, live, _ = c.files()
	expect(t, "sites after the backup is restored", string(files[sitesFile]), `[{"domain":"b.test"}]`)
	expect(t, "live after that", live, true)

	// A first installation has nothing to lose and does not wait.
	saved.Store(false)
	c, woken, stop = start(func(context.Context) ([]byte, error) { return nil, nil }) // the Secret is there and empty
	defer stop()
	wait(woken)
	_, live, ready := c.files()
	expect(t, "a first installation is served", live && ready, true)
}

// Hundreds of certificates do not fit into one Secret.
func TestCopyInSeveralSecrets(t *testing.T) {
	ctx := context.Background()
	b := fake.NewClientBuilder().WithScheme(newScheme())
	for i := range cacheParts {
		b = b.WithObjects(&core.Secret{ObjectMeta: meta.ObjectMeta{Namespace: "waf", Name: copySecret("copy", i)}})
	}
	c := b.Build()
	for _, size := range []int{10, 2*cacheMax + 5, cacheParts * cacheMax, cacheMax} {
		packed := make([]byte, size)
		_, _ = rand.Read(packed)
		if err := saveCopy(ctx, c, c, "waf", "copy", packed); err != nil {
			t.Fatal(err)
		}
		got, err := loadCopy(ctx, c, "waf", "copy")
		if err != nil || !bytes.Equal(got, packed) {
			t.Errorf("%d bytes: %d came back, %v", size, len(got), err)
		}
	}
	if err := saveCopy(ctx, c, c, "waf", "copy", make([]byte, cacheParts*cacheMax+1)); err == nil {
		t.Error("a copy that does not fit was not refused")
	}
	// Half written: the parts belong to different copies.
	if err := saveCopy(ctx, c, c, "waf", "copy", make([]byte, cacheMax+1)); err != nil {
		t.Fatal(err)
	}
	var s core.Secret
	_ = c.Get(ctx, types.NamespacedName{Namespace: "waf", Name: "copy-1"}, &s)
	s.Data[cacheSum] = []byte("another")
	_ = c.Update(ctx, &s)
	if _, err := loadCopy(ctx, c, "waf", "copy"); err == nil {
		t.Error("a mixed copy was used")
	}
}

// Bans and downloaded lists survive a restart of the controller while the Console is away.
func TestListsStayWithoutTheConsole(t *testing.T) {
	var reloads atomic.Int32
	g, _ := testGateway(t, &reloads)
	g.console = newConsoleSync("http://127.0.0.1:1", testKey, time.Second, nil, func() {})
	g.console.current = &bundle{files: map[string][]byte{sitesFile: []byte("[]")}}
	list := filepath.Join(g.cfg.dataDir, "threat-intel-blocklist.conf")
	if err := os.WriteFile(list, []byte("198.51.100.0/24\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.data, _ = openFolder(g.cfg.dataDir)
	pass(t, g)
	expect(t, "list", read(t, g.cfg.dataDir, "threat-intel-blocklist.conf"), "198.51.100.0/24\n")
	g.console.live = true // the Console says that there is no such list any more
	pass(t, g)
	if _, err := os.Stat(list); err == nil {
		t.Error("a list that the Console removed is still used")
	}
}

func TestAddressOfADeadNodeIsNotPublished(t *testing.T) {
	pod := func(name, ip string, ready core.ConditionStatus) *core.Pod {
		return &core.Pod{ObjectMeta: meta.ObjectMeta{Namespace: "waf", Name: name, Labels: map[string]string{"app": "gw"}},
			Status: core.PodStatus{Phase: core.PodRunning, HostIP: ip, Conditions: []core.PodCondition{{Type: core.PodReady, Status: ready}}}}
	}
	ask := func(pods ...*core.Pod) []networking.IngressLoadBalancerIngress {
		b := fake.NewClientBuilder().WithScheme(newScheme())
		for _, p := range pods {
			b = b.WithObjects(p)
		}
		out, err := publishedAddresses(context.Background(), b.Build(), config{namespace: "waf", publishNodes: "app=gw"})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	a, b := networking.IngressLoadBalancerIngress{IP: "192.0.2.1"}, networking.IngressLoadBalancerIngress{IP: "192.0.2.2"}
	expect(t, "one node is dead", ask(pod("a", "192.0.2.1", "True"), pod("b", "192.0.2.2", "False")), []networking.IngressLoadBalancerIngress{a})
	expect(t, "no pod is ready", ask(pod("a", "192.0.2.1", "False"), pod("b", "192.0.2.2", "False")), []networking.IngressLoadBalancerIngress{a, b})
}

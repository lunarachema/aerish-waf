package main

// The engine: everything one data-plane process shares between requests, and the
// watcher that swaps in a new routing table when the Console writes sites.json.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type engine struct {
	sitesPath      string
	defaultPolicy  string
	engineOverride string
	startedAt      time.Time
	timeouts       timeouts
	builder        *routerBuilder

	rates    sharedRateStore // nil = in-memory limiter per process
	events   *emitter        // ClickHouse + security log (events.go)
	latency  *latencyEmitter // per-request timing (latency.go)
	trusted  trustedProxies  // whose word about the visitor's address is taken (clientaddr.go)
	lists    *addressLists   // countries, VPN networks, blocklists (addresslists.go)
	bans     *banList        // temporary bans this engine made (bans.go)
	check    *browserCheck   // browser check and client script (challenge.go)
	certs    *certStore      // certificates and TLS settings by server name (tls.go)
	settings *settingsStore  // engine-settings.json (settings.go)

	current  atomic.Pointer[router]
	draining atomic.Bool // shutdown started: health says so, traffic is still served
	upgrades *upgradedConns

	validating chan struct{} // holds one entry while a candidate is compiled (control.go)

	loadMu    sync.Mutex // one load at a time
	stamp     fileStamp  // of the last sites.json that was looked at
	content   []byte     // of the sites.json in use
	entries   []siteEntry
	ingress   *ingressSites // nil = no ingress controller (ingress.go)
	loadError atomic.Pointer[string]
}

// policyEnv reads the process-wide policy defaults.
func policyEnv() (defaultPolicy, engineOverride string) {
	defaultPolicy = strings.ToLower(env("DEFAULT_POLICY", "standard"))
	if _, ok := policyParanoia[defaultPolicy]; !ok {
		defaultPolicy = "standard"
	}
	return defaultPolicy, strings.TrimSpace(os.Getenv("ENGINE_OVERRIDE"))
}

func newEngine(sitesPath, defaultPolicy, engineOverride string) *engine {
	e := &engine{
		sitesPath: sitesPath, defaultPolicy: defaultPolicy, engineOverride: engineOverride,
		startedAt:  time.Now(),
		timeouts:   timeoutsFromEnv(),
		rates:      sharedRateStoreFromEnv(),
		events:     newEmitter(),
		latency:    newLatencyEmitter(),
		trusted:    trustedProxiesFromEnv(),
		lists:      newAddressLists(sitesPath),
		settings:   newSettingsStore(sitesPath),
		upgrades:   newUpgradedConns(),
		validating: make(chan struct{}, 1),
	}
	e.bans, e.check = newBanList(e.trusted), newBrowserCheck(e.settings)
	e.certs = newCertStore(env("CERTS_DIR", "/etc/aerish/certs"), e.siteFor)
	e.builder = newRouterBuilder(defaultPolicy, engineOverride, e.rates)
	e.ingress = ingressSitesFromEnv()
	e.loadError.Store(new(string))
	e.current.Store(&router{problems: []siteError{}})
	e.load(true)
	e.events.run()
	e.latency.run()
	return e
}

// watch polls the files the Console writes. POST /reload does the same at once.
func (e *engine) watch(every time.Duration) {
	for range time.Tick(every) {
		e.settings.refresh()
		e.lists.refresh()
		e.load(false)
	}
}

// load brings the engine up to date with sites.json. Without force it returns early
// when the file did not change, except that a failed load is tried again every time.
//
// While nothing was loaded yet, a damaged or missing file is replaced by the Console's
// previous good version (sites.json.bak). Later on, the running configuration stays.
func (e *engine) load(force bool) {
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	ingressChanged := e.ingress.refresh()
	stamp, statErr := stampOf(e.sitesPath) // before reading: see fileStamp
	cur := e.current.Load()
	if !force && !ingressChanged && statErr == nil && stamp == e.stamp && *e.loadError.Load() == "" && !cur.rebuildDue(time.Now()) {
		return
	}
	e.stamp = stamp
	content, entries, err := readSites(e.sitesPath)
	if err == nil {
		e.setLoadError("")
		e.publish(content, entries)
		return
	}
	if errors.Is(err, fs.ErrNotExist) && !cur.loaded {
		if _, bakErr := os.Stat(e.sitesPath + ".bak"); bakErr != nil {
			e.setLoadError("") // a new installation: the Console has not written sites yet
			return
		}
	}
	e.setLoadError("sites.json could not be read: " + err.Error())
	if cur.loaded {
		if ingressChanged {
			e.publish(e.content, e.entries)
		}
		return
	}
	if content, entries, err = readSites(e.sitesPath + ".bak"); err == nil {
		log.Printf("[aerish-coraza] starting with the previous good version, %s.bak", e.sitesPath)
		e.publish(content, entries)
	}
}

// setLoadError keeps the reason for /status and logs it when it is new.
func (e *engine) setLoadError(message string) {
	if old := e.loadError.Swap(&message); *old != message && message != "" {
		log.Printf("[aerish-coraza] %s", message)
	}
}

// publish compiles a configuration and makes it live for new requests and handshakes.
// Requests already running finish on the settings they started with.
func (e *engine) publish(content []byte, entries []siteEntry) {
	e.content, e.entries = content, entries
	prev := e.current.Load()
	rt := e.builder.build(prev, e.ingress.addTo(entries))
	rt.loaded, rt.loadedAt, rt.sha256 = true, time.Now(), fmt.Sprintf("%x", sha256.Sum256(content))
	e.current.Store(rt)

	prev.releaseUnless(rt)
	log.Printf("[aerish-coraza] loaded %d of %d site(s), %d unique WAF(s), %d without inspection from %s", rt.count, rt.configured, rt.wafCount, rt.offCount, e.sitesPath)
	for _, p := range rt.problems {
		log.Printf("[aerish-coraza] site %q (serving: %s): %s", p.Domain, p.Serving, p.Error)
	}
}

// notReady says why this engine should get no traffic; empty = ready. The text is
// public, details are in /status.
func (e *engine) notReady() string {
	rt := e.current.Load()
	switch {
	case !e.ingress.ready():
		return "waiting for the ingress controller"
	case !rt.loaded && *e.loadError.Load() != "":
		return "sites.json could not be loaded"
	case rt.configured > 0 && rt.count == 0:
		return "none of the configured sites can be served"
	}
	return ""
}

func (e *engine) siteCount() int { return e.current.Load().count }

// siteFor returns the live site that answers for host, or nil.
func (e *engine) siteFor(host string) *siteHandler { return e.current.Load().siteFor(host) }

// close runs once, after the last request.
func (e *engine) close() {
	e.closeTelemetry()
	e.loadMu.Lock()
	defer e.loadMu.Unlock()
	for _, sh := range e.current.Swap(&router{}).handlers {
		sh.release()
	}
	if c, ok := e.rates.(interface{ Close() error }); ok {
		_ = c.Close()
	}
}

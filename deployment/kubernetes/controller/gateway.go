package main

// One pass: read the cluster, translate it, write the files of the engine in this pod and
// have it load them. Every gateway pod does this for itself, so a pod needs no other pod.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	networking "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const (
	legacyClass   = "kubernetes.io/ingress.class"
	everyPass     = 5 * time.Minute // certificates expire and engines restart without an event
	engineRetry   = 2 * time.Second
	passesApart   = 250 * time.Millisecond
	readTime      = 30 * time.Second // the cache waits without a limit for a kind it cannot list
	consolePoll   = time.Second
	policyProblem = "NotAccepted"
)

type gateway struct {
	client  client.Reader // the cache
	direct  client.Reader // the API itself, for Secrets with passwords (access.go)
	cfg     config
	key     string
	engine  *engineClient
	console *consoleSync
	data    *folder
	certs   *folder
	own     certificate       // self-signed
	base    map[string][]byte // files that count while the Console sends none
	loaded  string            // hash of the ingress file the engine has confirmed

	passwords passwordSecrets // access.go

	kinds   atomic.Pointer[gatewayKinds]        // of the Gateway API; nil = none (gatewayapi_watch.go)
	bundles map[types.NamespacedName]heldBundle // certificates of authorities (gatewayapi_tls.go)

	uses   atomic.Pointer[map[string]bool]
	latest atomic.Pointer[outcome]
	done   chan struct{} // closed after the first pass
	once   sync.Once
	report func(*outcome)
}

// outcome is what one pass found, for the status of the objects and for the Console.
type outcome struct {
	served   []*networking.Ingress
	policies []*WafPolicy
	problems map[types.NamespacedName]string // of policies
	notes    []note
	sites    []map[string]any
	owners   map[string]client.Object
	gateways gatewayResult
	copy     []byte // packed files of the Console, nil = nothing new to keep
}

func (g *gateway) isOurs(ing *networking.Ingress, classes map[string]bool) bool {
	if c := ing.Spec.IngressClassName; c != nil {
		return classes[*c]
	}
	if c, ok := ing.Annotations[legacyClass]; ok {
		return c == g.cfg.className || classes[c]
	}
	return g.cfg.withoutClass
}

func (g *gateway) read(ctx context.Context) (snapshot, error) {
	s := snapshot{
		services: map[types.NamespacedName]*core.Service{}, secrets: map[types.NamespacedName]*core.Secret{},
		slices: map[types.NamespacedName][]*discovery.EndpointSlice{},
	}
	var classes networking.IngressClassList
	var ingresses networking.IngressList
	var policies WafPolicyList
	var services core.ServiceList
	var slices discovery.EndpointSliceList
	var secrets core.SecretList
	for _, list := range []client.ObjectList{&classes, &ingresses, &policies, &services, &slices, &secrets} {
		if err := g.client.List(ctx, list, client.UnsafeDisableDeepCopy); err != nil {
			return s, err
		}
	}
	ours := map[string]bool{}
	for _, c := range classes.Items {
		if c.Spec.Controller == g.cfg.controllerName {
			ours[c.Name] = true
		}
	}
	for i := range ingresses.Items {
		if ing := &ingresses.Items[i]; ing.DeletionTimestamp == nil && g.isOurs(ing, ours) {
			s.ingresses = append(s.ingresses, ing)
		}
	}
	for i := range policies.Items {
		s.policies = append(s.policies, &policies.Items[i])
	}
	for i := range services.Items {
		s.services[client.ObjectKeyFromObject(&services.Items[i])] = &services.Items[i]
	}
	for i := range slices.Items {
		slice := &slices.Items[i]
		id := types.NamespacedName{Namespace: slice.Namespace, Name: slice.Labels[discovery.LabelServiceName]}
		s.slices[id] = append(s.slices[id], slice)
	}
	for i := range secrets.Items {
		s.secrets[client.ObjectKeyFromObject(&secrets.Items[i])] = &secrets.Items[i]
	}
	if err := g.readGateways(ctx, &s); err != nil {
		return s, err
	}
	return s, g.readAccess(ctx, &s) // last: a policy counts only when its target is ours
}

func (g *gateway) Reconcile(ctx context.Context, _ reconcile.Request) (reconcile.Result, error) {
	fromConsole, live, ready := g.console.files()
	if !ready {
		return reconcile.Result{RequeueAfter: consolePoll}, nil
	}
	began := time.Now()
	limited, cancel := context.WithTimeout(ctx, readTime)
	snap, err := g.read(limited)
	cancel()
	var notYet *cache.ErrResourceNotCached
	if errors.As(err, &notYet) { // a new kind, whose first objects are on their way
		return reconcile.Result{RequeueAfter: engineRetry}, nil
	}
	if err != nil {
		return reconcile.Result{}, err
	}
	o := g.cfg.options
	o.now = began
	t := translate(snap, o)
	if g.cfg.defaultCert.Name != "" {
		t.uses[secretKey(g.cfg.defaultCert)] = true
	}
	// An object that this pass needs for the first time may have changed while we were
	// reading, and its event was then thrown away (see needs). So look once more.
	before := g.uses.Swap(&t.uses)
	again := before == nil || !maps.Equal(*before, t.uses)

	ingressJSON, err := json.Marshal(sitesForEngine(t.sites))
	if err != nil {
		return reconcile.Result{}, err
	}
	data, certs, err := g.wanted(ctx, fromConsole, live, t, snap)
	if err != nil {
		return reconcile.Result{}, err
	}
	data[ingressFile] = ingressJSON
	// The certificates come first and the list of sites last: a new host must not be served
	// for a moment without its certificate.
	certsChanged, err := g.certs.sync(certs)
	if err != nil {
		return reconcile.Result{}, err
	}
	dataChanged, err := g.data.sync(data, settingsFileName, sitesFile, ingressFile)
	if err != nil {
		return reconcile.Result{}, err
	}
	sum := sha256.Sum256(ingressJSON)
	hash := hex.EncodeToString(sum[:])

	changed := certsChanged || dataChanged || g.loaded != hash
	status, engineErr := g.engine.ask(ctx, changed)
	if engineErr == nil && status.Config.Ingress.SHA256 != hash {
		engineErr = errors.New("the engine still uses another list of sites " + status.Config.Ingress.LastError)
		g.loaded = ""
	}
	if engineErr == nil {
		if changed {
			log.FromContext(ctx).Info("configuration loaded", "hosts", len(t.sites), "ingresses", len(snap.ingresses), "milliseconds", time.Since(began).Milliseconds())
		}
		g.loaded = hash
		addEngineNotes(&t, status)
	}
	g.publish(snap, t, data[copyFile], live)
	if engineErr != nil {
		// At the start the engine is still compiling its rules. It reads the files by itself.
		log.FromContext(ctx).V(1).Info("the engine does not answer yet", "reason", engineErr.Error())
		return reconcile.Result{RequeueAfter: engineRetry}, nil
	}
	// A pause between two passes keeps a rolling update from causing hundreds of them.
	if rest := passesApart - time.Since(began); rest > 0 {
		time.Sleep(rest)
	}
	if again {
		return reconcile.Result{RequeueAfter: passesApart}, nil
	}
	next := g.passwords.next(everyPass)
	if len(g.bundles) > 0 {
		next = min(next, bundleAge)
	}
	return reconcile.Result{RequeueAfter: next}, nil
}

// wanted returns the content of the two folders, without the sites of the Ingresses.
func (g *gateway) wanted(ctx context.Context, fromConsole map[string][]byte, live bool, t translation, snap snapshot) (data, certs map[string][]byte, err error) {
	data, certs = map[string][]byte{}, map[string][]byte{}
	// Without the Console, lists that the copy does not hold stay as they are: bans, Tor, threats.
	if !live && g.console != nil {
		for name := range bundleNames {
			if old, err := os.ReadFile(filepath.Join(g.cfg.dataDir, filepath.FromSlash(name))); err == nil {
				data[name] = old
			}
		}
	}
	for name, content := range g.base {
		data[name] = content
	}
	for folder, c := range t.certs {
		certs[folder+"/"+chainFile], certs[folder+"/"+keyFile] = c.chain, c.key
	}
	// A folder of the Console replaces the one of an Ingress as a whole.
	for name := range fromConsole {
		if rest, ok := strings.CutPrefix(name, certsPrefix); ok {
			folder, _, _ := strings.Cut(rest, "/")
			delete(certs, folder+"/"+chainFile)
			delete(certs, folder+"/"+keyFile)
		}
	}
	for name, content := range fromConsole {
		if rest, ok := strings.CutPrefix(name, certsPrefix); ok {
			certs[rest] = content
		} else {
			data[name] = content
		}
	}
	if data[sitesFile] == nil {
		data[sitesFile] = []byte("[]")
	}
	if data[settingsFileName], err = withControlKey(data[settingsFileName], g.key); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", settingsFileName, err)
	}
	if len(fromConsole) > 0 {
		if packed, err := packCache(fromConsole); err == nil {
			data[copyFile] = packed
		}
	}
	def := g.own
	if c, ok := t.certs[defaultCertFolder]; ok {
		def = c // of a Gateway listener for every name
	}
	if g.cfg.defaultCert.Name != "" {
		c, problem := readSecret(snap.secrets[g.cfg.defaultCert])
		if problem == "" {
			def = c
		} else {
			log.FromContext(ctx).Info("the default certificate cannot be used, a self-signed one takes its place", "secret", g.cfg.defaultCert.String(), "reason", problem)
		}
	}
	certs[defaultCertFolder+"/"+chainFile], certs[defaultCertFolder+"/"+keyFile] = def.chain, def.key
	return data, certs, nil
}

// withControlKey puts the key of this installation into the settings of the engine.
func withControlKey(settings []byte, key string) ([]byte, error) {
	values := map[string]json.RawMessage{}
	if len(settings) > 0 {
		if err := json.Unmarshal(settings, &values); err != nil {
			return nil, err
		}
	}
	values["control_key"], _ = json.Marshal(key)
	if values["version"] == nil {
		values["version"] = json.RawMessage("1")
	}
	return json.Marshal(values)
}

// addEngineNotes adds what the engine itself refused, for the Ingress and the policies that
// caused it.
func addEngineNotes(t *translation, status *engineStatus) {
	for _, e := range status.Config.SiteErrors {
		ing := t.owners[e.Domain]
		if !e.Ingress || ing == nil {
			continue
		}
		serving := ""
		switch e.Serving {
		case "none":
			serving = " This host is not served."
		case "last_good":
			serving = " The settings before this change stay in use."
		}
		t.notes = append(t.notes, note{ing, "EngineRefused", e.Domain + ": " + e.Error + serving})
		for _, p := range t.byPolicy[e.Domain] {
			if id := client.ObjectKeyFromObject(p); t.policies[id] == "" {
				t.policies[id] = e.Domain + ": " + e.Error + serving
			}
		}
	}
}

func (g *gateway) publish(snap snapshot, t translation, copied []byte, live bool) {
	out := &outcome{served: snap.ingresses, policies: snap.policies, problems: t.policies, notes: t.notes, sites: t.sites, owners: t.owners, gateways: t.gateways}
	if live {
		out.copy = copied
	}
	g.latest.Store(out)
	g.once.Do(func() { close(g.done) })
	g.report(out)
}

// needs reports whether the last pass looked at this Service or Secret.
func (g *gateway) needs(key string) bool {
	uses := g.uses.Load()
	return uses == nil || (*uses)[key]
}

// readBase reads the files that count while the Console sends none.
func (c config) readBase() (map[string][]byte, error) {
	base := map[string][]byte{}
	for name := range bundleNames {
		content, err := os.ReadFile(filepath.Join(c.seedDir, filepath.FromSlash(name)))
		if err == nil {
			base[name] = content
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	if c.settingsFile != "" && c.consoleURL == "" {
		content, err := os.ReadFile(c.settingsFile)
		if err != nil {
			return nil, err
		}
		base[settingsFileName] = content
	}
	return base, nil
}

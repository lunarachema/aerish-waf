// The ingress controller of Aerish WAF. It runs next to the engine in every gateway pod,
// turns the Ingresses of its class into the engine's list of sites, and brings the sites of
// the Console along. The engine does the rest: routing, TLS and protection.
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	networking "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
)

// version is set at build time (-ldflags "-X main.version=1.4.0") or with AERISH_VERSION.
var version = "local"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Println("aerish-ingress-controller", env("AERISH_VERSION", version))
		return
	}
	ctrl.SetLogger(zap.New(zap.UseDevMode(false)))
	if told := tellGoTheMemoryLimit("/sys/fs/cgroup"); told > 0 {
		ctrl.Log.Info("memory limit of the container found", "goUsesAtMostMB", told>>20)
	}
	if err := run(ctrl.SetupSignalHandler()); err != nil {
		ctrl.Log.Error(err, "the controller stops")
		os.Exit(1)
	}
}

// onePass: whatever changes, the whole configuration is made again.
var onePass = reconcile.Request{NamespacedName: types.NamespacedName{Name: "gateway"}}

func watch[T client.Object](c controller.Controller, from cache.Cache, object T, matters func(T) bool) error {
	p := predicate.NewTypedPredicateFuncs(matters)
	enqueue := func(q workqueue.TypedRateLimitingInterface[reconcile.Request]) { q.Add(onePass) }
	return c.Watch(source.Kind(from, object, handler.TypedFuncs[T, reconcile.Request]{
		CreateFunc: func(_ context.Context, _ event.TypedCreateEvent[T], q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q)
		},
		UpdateFunc: func(_ context.Context, _ event.TypedUpdateEvent[T], q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q)
		},
		DeleteFunc: func(_ context.Context, _ event.TypedDeleteEvent[T], q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q)
		},
	}, p))
}

func cacheOptions(cfg config) cache.Options {
	byObject := map[client.Object]cache.ByObject{
		// Other Secrets are never read into memory.
		&core.Secret{}: {Field: fields.OneTermEqualSelector("type", string(core.SecretTypeTLS))},
	}
	watched := map[string]cache.Config{}
	for _, ns := range cfg.namespaces {
		watched[ns] = cache.Config{}
	}
	if len(watched) > 0 && cfg.defaultCert.Name != "" {
		// The default certificate may be in a namespace whose Ingresses are not served.
		secretsIn := map[string]cache.Config{cfg.defaultCert.Namespace: {}}
		for ns := range watched {
			secretsIn[ns] = cache.Config{}
		}
		byObject = map[client.Object]cache.ByObject{&core.Secret{}: {
			Field: fields.OneTermEqualSelector("type", string(core.SecretTypeTLS)), Namespaces: secretsIn,
		}}
	}
	return cache.Options{
		ByObject: byObject, DefaultNamespaces: watched, DefaultTransform: cache.TransformStripManagedFields(),
		// Only watch() starts to watch a kind. A read that did so for a kind whose definition
		// was removed (gatewayapi_watch.go) would wait for it for ever, and every pass with it.
		ReaderFailOnMissingInformer: true,
	}
}

func run(ctx context.Context) error {
	cfg, err := readConfig()
	if err != nil {
		return err
	}
	kube, err := ctrl.GetConfig()
	if err != nil {
		return err
	}
	scheme := newScheme()
	// Who loses the lease stops and starts again, and its pod gets no visitors meanwhile. Only statuses
	// wait for a new leader, so a short pause of the API server need not cost a pod.
	lease, renew, retry := 60*time.Second, 40*time.Second, 5*time.Second
	mgr, err := ctrl.NewManager(kube, ctrl.Options{
		Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"},
		LeaderElection: true, LeaderElectionID: cfg.leaseName, LeaderElectionNamespace: cfg.namespace, LeaderElectionReleaseOnCancel: true,
		LeaseDuration: &lease, RenewDeadline: &renew, RetryPeriod: &retry,
		Cache: cacheOptions(cfg),
	})
	if err != nil {
		return err
	}
	direct, err := client.New(kube, client.Options{Scheme: scheme})
	if err != nil {
		return err
	}
	key, err := controlKey(ctx, direct, types.NamespacedName{Namespace: cfg.namespace, Name: cfg.keysSecret})
	if err != nil {
		return err
	}
	g := &gateway{client: mgr.GetClient(), direct: direct, cfg: cfg, key: key, engine: newEngineClient(cfg.engineURL, key), done: make(chan struct{})}
	if g.base, err = cfg.readBase(); err != nil {
		return err
	}
	if g.own, err = selfSigned(time.Now()); err != nil {
		return err
	}
	if g.data, err = openFolder(cfg.dataDir); err != nil {
		return err
	}
	if g.certs, err = openFolder(cfg.certsDir); err != nil {
		return err
	}
	writer := newStatusWriter(mgr.GetClient(), direct, cfg, mgr.GetEventRecorder("aerish-waf"))
	g.report = writer.offer

	woken := make(chan event.TypedGenericEvent[string], 1)
	if cfg.consoleURL != "" {
		saved := func(ctx context.Context) ([]byte, error) {
			if packed, err := os.ReadFile(filepath.Join(cfg.dataDir, copyFile)); err == nil {
				return packed, nil
			}
			if cfg.cacheSecret == "" {
				return nil, errNoCopy
			}
			return loadCopy(ctx, direct, cfg.namespace, cfg.cacheSecret)
		}
		g.console = newConsoleSync(cfg.consoleURL, key, cfg.consolePeriod, saved, func() {
			select {
			case woken <- event.TypedGenericEvent[string]{Object: "console"}:
			default:
			}
		})
		if err := mgr.Add(g.console); err != nil {
			return err
		}
	}

	everywhere := false
	c, err := controller.New("gateway", mgr, controller.Options{Reconciler: g, MaxConcurrentReconciles: 1, NeedLeaderElection: &everywhere})
	if err != nil {
		return err
	}
	from := mgr.GetCache()
	if err := errors.Join(
		watch(c, from, &networking.Ingress{}, func(*networking.Ingress) bool { return true }),
		watch(c, from, &networking.IngressClass{}, func(*networking.IngressClass) bool { return true }),
		watch(c, from, &WafPolicy{}, func(*WafPolicy) bool { return true }),
		watch(c, from, &core.Service{}, func(s *core.Service) bool { return g.needs(serviceKey(client.ObjectKeyFromObject(s))) }),
		watch(c, from, &discovery.EndpointSlice{}, func(s *discovery.EndpointSlice) bool {
			return g.needs(serviceKey(types.NamespacedName{Namespace: s.Namespace, Name: s.Labels[discovery.LabelServiceName]}))
		}),
		watch(c, from, &core.Secret{}, func(s *core.Secret) bool { return g.needs(secretKey(client.ObjectKeyFromObject(s))) }),
		c.Watch(source.Channel(woken, handler.TypedFuncs[string, reconcile.Request]{
			GenericFunc: func(_ context.Context, _ event.TypedGenericEvent[string], q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
				q.Add(onePass)
			},
		})),
		watchGateways(c, from, mgr, g),
		mgr.Add(writer),
		mgr.Add(&httpServer{&http.Server{Addr: cfg.listen, Handler: g.handler(), ReadHeaderTimeout: 5 * time.Second}}),
	); err != nil {
		return err
	}
	return mgr.Start(ctx)
}

type httpServer struct{ *http.Server }

func (s *httpServer) NeedLeaderElection() bool { return false }

func (s *httpServer) Start(ctx context.Context) error {
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	if err := s.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type stateObject struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

type stateNote struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Reason    string `json:"reason"`
	Message   string `json:"message"`
}

func (g *gateway) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		select {
		case <-g.done:
			_, _ = w.Write([]byte("ok\n"))
		default:
			http.Error(w, "the first pass is not finished", http.StatusServiceUnavailable)
		}
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(metrics.Registry, promhttp.HandlerOpts{}))
	// The Console shows the problems next to each Ingress.
	mux.HandleFunc("GET /state", func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Aerish-Key")), []byte(g.key)) != 1 {
			http.Error(w, "wrong or missing X-Aerish-Key", http.StatusForbidden)
			return
		}
		out := struct {
			Ready     bool             `json:"ready"`
			Class     string           `json:"class"`
			Ingresses []string         `json:"ingresses"` // served here, as namespace/name
			Objects   []stateObject    `json:"objects"`   // the same with the Gateway API
			Sites     []map[string]any `json:"sites"`     // every host with the settings in use
			Notes     []stateNote      `json:"notes"`
		}{Class: g.cfg.className, Ingresses: []string{}, Objects: []stateObject{}, Sites: []map[string]any{}, Notes: []stateNote{}}
		if o := g.latest.Load(); o != nil {
			out.Ready = true
			for _, ing := range o.served {
				out.Ingresses = append(out.Ingresses, nameOf(ing))
				out.Objects = append(out.Objects, stateObject{kindOf(ing), ing.Namespace, ing.Name})
			}
			for _, object := range o.gateways.objects {
				out.Objects = append(out.Objects, stateObject{kindOf(object), object.GetNamespace(), object.GetName()})
			}
			for _, s := range o.sites {
				own := maps.Clone(s)
				if owner := o.owners[fmt.Sprint(s["domain"])]; owner != nil {
					own["owner"], own["owner_kind"] = nameOf(owner), kindOf(owner)
				}
				delete(own, "routes") // the addresses of the pods are nobody's business
				out.Sites = append(out.Sites, own)
			}
			for _, n := range o.notes {
				out.Notes = append(out.Notes, stateNote{kindOf(n.about), n.about.GetNamespace(), n.about.GetName(), n.reason, n.message})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	return mux
}

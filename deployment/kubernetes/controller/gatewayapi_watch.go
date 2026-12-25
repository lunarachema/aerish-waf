package main

// The Gateway API is not a part of Kubernetes: its definitions (CRDs) can be missing, be
// there only in part, or be installed later. This program looks once a minute which kinds
// there are and starts to watch the new ones by itself. Ending the process instead, as many
// controllers do, would make all gateway pods "not ready" in the same minute.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/util/workqueue"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
	gwbeta "sigs.k8s.io/gateway-api/apis/v1beta1"
)

const (
	kindsEvery    = time.Minute
	kindsTimeout  = 15 * time.Second
	kindGrantBeta = kindGrant + "/v1beta1"
	bundleVersion = "gateway.networking.k8s.io/bundle-version"
)

// gatewayKinds is what the cluster has right now, as far as this program may read it.
type gatewayKinds struct {
	has    map[string]bool
	bundle string
}

func (k *gatewayKinds) enough() bool { return k.has[kindClass] && k.has[kindGW] && k.has[kindHTTP] }

// watchedKind is one kind of object with everything that depends on its Go type.
type watchedKind struct {
	name    string
	cluster bool // has no namespace
	object  func() client.Object
	list    func() client.ObjectList
	watch   func(c controller.Controller, from cache.Cache) error
}

// changed leaves out updates of a status only, most of which are our own.
func changed[T client.Object]() predicate.TypedPredicate[T] {
	return predicate.Or[T](
		predicate.TypedGenerationChangedPredicate[T]{}, predicate.TypedLabelChangedPredicate[T]{}, predicate.TypedAnnotationChangedPredicate[T]{},
		predicate.TypedFuncs[T]{UpdateFunc: func(e event.TypedUpdateEvent[T]) bool {
			return (e.ObjectOld.GetDeletionTimestamp() == nil) != (e.ObjectNew.GetDeletionTimestamp() == nil)
		}},
	)
}

func watchedAs[T client.Object](name string, object func() T, list func() client.ObjectList) watchedKind {
	return watchedKind{
		name: name, object: func() client.Object { return object() }, list: list,
		watch: func(c controller.Controller, from cache.Cache) error {
			enqueue := func(q workqueue.TypedRateLimitingInterface[reconcile.Request]) { q.Add(onePass) }
			return c.Watch(source.Kind(from, object(), handler.TypedFuncs[T, reconcile.Request]{
				CreateFunc: func(_ context.Context, _ event.TypedCreateEvent[T], q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
					enqueue(q)
				},
				UpdateFunc: func(_ context.Context, _ event.TypedUpdateEvent[T], q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
					enqueue(q)
				},
				DeleteFunc: func(_ context.Context, _ event.TypedDeleteEvent[T], q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
					enqueue(q)
				},
			}, changed[T]()))
		},
	}
}

// watchedKinds in the order they are looked for.
func watchedKinds() []watchedKind {
	class := watchedAs(kindClass, func() *gwapi.GatewayClass { return &gwapi.GatewayClass{} }, func() client.ObjectList { return &gwapi.GatewayClassList{} })
	spaces := watchedAs(kindSpaces, func() *core.Namespace { return &core.Namespace{} }, func() client.ObjectList { return &core.NamespaceList{} })
	class.cluster, spaces.cluster = true, true
	return []watchedKind{
		class,
		watchedAs(kindGW, func() *gwapi.Gateway { return &gwapi.Gateway{} }, func() client.ObjectList { return &gwapi.GatewayList{} }),
		watchedAs(kindHTTP, func() *gwapi.HTTPRoute { return &gwapi.HTTPRoute{} }, func() client.ObjectList { return &gwapi.HTTPRouteList{} }),
		watchedAs(kindGRPC, func() *gwapi.GRPCRoute { return &gwapi.GRPCRoute{} }, func() client.ObjectList { return &gwapi.GRPCRouteList{} }),
		watchedAs(kindGrant, func() *gwapi.ReferenceGrant { return &gwapi.ReferenceGrant{} }, func() client.ObjectList { return &gwapi.ReferenceGrantList{} }),
		watchedAs(kindGrantBeta, func() *gwbeta.ReferenceGrant { return &gwbeta.ReferenceGrant{} }, func() client.ObjectList { return &gwbeta.ReferenceGrantList{} }),
		watchedAs(kindTLS, func() *gwapi.BackendTLSPolicy { return &gwapi.BackendTLSPolicy{} }, func() client.ObjectList { return &gwapi.BackendTLSPolicyList{} }),
		spaces,
	}
}

type resourceLister interface {
	ServerResourcesForGroupVersion(groupVersion string) (*meta.APIResourceList, error)
}

// gatewayWatcher keeps gateway.kinds up to date.
type gatewayWatcher struct {
	g      *gateway
	api    resourceLister
	direct client.Reader
	c      controller.Controller
	from   cache.Cache
	kinds  []watchedKind
	told   map[string]bool // about kinds we may not read
	woken  chan event.TypedGenericEvent[string]
}

func watchGateways(c controller.Controller, from cache.Cache, mgr manager.Manager, g *gateway) error {
	if !g.cfg.gatewayAPI {
		return nil
	}
	api, err := discovery.NewDiscoveryClientForConfigAndClient(mgr.GetConfig(), mgr.GetHTTPClient())
	if err != nil {
		return err
	}
	w := &gatewayWatcher{g: g, api: api, direct: g.direct, c: c, from: from, kinds: watchedKinds(), told: map[string]bool{}, woken: make(chan event.TypedGenericEvent[string], 1)}
	if err := c.Watch(source.Channel(w.woken, handler.TypedFuncs[string, reconcile.Request]{
		GenericFunc: func(_ context.Context, _ event.TypedGenericEvent[string], q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			q.Add(onePass)
		},
	})); err != nil {
		return err
	}
	// This has to work before the first pass. Going on without an answer would take the hosts
	// of all Gateways away from an engine that is serving them.
	if err := w.look(context.Background()); err != nil {
		return fmt.Errorf("which kinds of the Gateway API there are: %w", err)
	}
	return mgr.Add(w)
}

func (w *gatewayWatcher) NeedLeaderElection() bool { return false }

func (w *gatewayWatcher) Start(ctx context.Context) error {
	tick := time.NewTicker(kindsEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		if err := w.look(ctx); err != nil && ctx.Err() == nil {
			log.FromContext(ctx).Info("the kinds of the Gateway API could not be looked up, nothing changes until the next try", "reason", err.Error())
		}
	}
}

// look compares what the cluster has with what is watched. On an error everything stays.
func (w *gatewayWatcher) look(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, kindsTimeout)
	defer cancel()
	now, err := w.find(ctx)
	if err != nil {
		return err
	}
	before := w.g.kinds.Load()
	if before == nil {
		before = &gatewayKinds{}
	}
	if maps.Equal(before.has, now.has) && before.bundle == now.bundle {
		return nil
	}
	var failed error
	for _, k := range w.kinds {
		switch {
		case now.has[k.name] && !before.has[k.name]:
			err = k.watch(w.c, w.from)
		case !now.has[k.name] && before.has[k.name]:
			err = w.from.RemoveInformer(ctx, k.object())
		default:
			continue
		}
		if err != nil {
			failed = errors.Join(failed, err)
			now.has[k.name] = before.has[k.name] // the next look tries again
		}
	}
	maps.DeleteFunc(now.has, func(_ string, there bool) bool { return !there })
	w.g.kinds.Store(now)
	log.FromContext(ctx).Info("the Gateway API of this cluster", "kinds", strings.Join(slices.Sorted(maps.Keys(now.has)), ", "), "version", now.bundle)
	select {
	case w.woken <- event.TypedGenericEvent[string]{Object: "kinds"}:
	default:
	}
	return failed
}

func (w *gatewayWatcher) find(ctx context.Context) (*gatewayKinds, error) {
	out := &gatewayKinds{has: map[string]bool{}}
	served := map[string]bool{}
	for _, v := range []string{gwapi.GroupVersion.Version, gwbeta.GroupVersion.Version} {
		list, err := w.api.ServerResourcesForGroupVersion(schema.GroupVersion{Group: gwGroup, Version: v}.String())
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, r := range list.APIResources {
			if strings.Contains(r.Name, "/") {
				continue // the status of a kind
			}
			if v == gwapi.GroupVersion.Version {
				served[r.Kind] = true
			} else if r.Kind == kindGrant {
				served[kindGrantBeta] = true
			}
		}
	}
	served[kindGrantBeta] = served[kindGrantBeta] && !served[kindGrant]
	served[kindSpaces] = served[kindGW]
	for _, k := range w.kinds {
		if !served[k.name] {
			delete(w.told, k.name)
			continue
		}
		readable, err := w.readable(ctx, k)
		if err != nil {
			return nil, err
		}
		if out.has[k.name] = readable; !readable {
			delete(out.has, k.name)
		}
	}
	if !out.enough() {
		return &gatewayKinds{has: map[string]bool{}}, nil // half of it is of no use
	}
	out.bundle = w.bundle(ctx)
	return out, nil
}

// readable: a kind we may not list must never be watched. The cache would wait for it for
// ever, and with it every pass, those for the Ingresses too.
func (w *gatewayWatcher) readable(ctx context.Context, k watchedKind) (bool, error) {
	namespaces := w.g.cfg.namespaces
	if k.cluster || len(namespaces) == 0 {
		namespaces = []string{""}
	}
	for _, ns := range namespaces {
		err := w.direct.List(ctx, k.list(), client.InNamespace(ns), client.Limit(1))
		switch {
		case err == nil:
		case apierrors.IsForbidden(err):
			if !w.told[k.name] {
				w.told[k.name] = true
				log.FromContext(ctx).Info("this kind of the Gateway API is not used, because reading it is not allowed (RBAC)", "kind", k.name, "reason", err.Error())
			}
			return false, nil
		case apierrors.IsNotFound(err):
			return false, nil // removed just now
		default:
			return false, err
		}
	}
	return true, nil
}

// bundle reads the version of the installed definitions; it is for information only.
func (w *gatewayWatcher) bundle(ctx context.Context) string {
	crd := &meta.PartialObjectMetadata{}
	crd.SetGroupVersionKind(schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"})
	if err := w.direct.Get(ctx, types.NamespacedName{Name: "gateways." + gwGroup}, crd); err != nil {
		if before := w.g.kinds.Load(); before != nil {
			return before.bundle
		}
		return ""
	}
	return crd.Annotations[bundleVersion]
}

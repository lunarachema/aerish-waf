package main

// What the cluster gets to see: the address in the status of every Ingress, Warning events,
// the condition of every WafPolicy, and the copy of the Console's sites. Only the leading
// gateway pod writes these.

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	eventAgain  = 50 * time.Minute // events are kept for an hour
	statusRetry = 10 * time.Second
	statusEvery = time.Minute // the address of the Service can change
	noteMax     = 1000        // the API takes 1024
)

type eventer interface {
	Eventf(regarding, related runtime.Object, eventtype, reason, action, note string, args ...any)
}

type statusWriter struct {
	client client.Client // reads the cache
	direct client.Reader // reads the API: for objects this program does not watch
	cfg    config
	events eventer
	now    func() time.Time

	in   chan *outcome // holds the newest one only
	sent map[string]time.Time
}

func newStatusWriter(c client.Client, direct client.Reader, cfg config, events eventer) *statusWriter {
	return &statusWriter{client: c, direct: direct, cfg: cfg, events: events, now: time.Now, in: make(chan *outcome, 1), sent: map[string]time.Time{}}
}

func (w *statusWriter) NeedLeaderElection() bool { return true }

// offer replaces an outcome that nobody took yet.
func (w *statusWriter) offer(o *outcome) {
	for {
		select {
		case w.in <- o:
			return
		default:
		}
		select {
		case <-w.in:
		default:
		}
	}
}

func (w *statusWriter) Start(ctx context.Context) error {
	var last *outcome
	timer := time.NewTimer(statusEvery)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case last = <-w.in:
		case <-timer.C:
		}
		wait := statusEvery
		if last != nil {
			if err := w.write(ctx, last); err != nil && ctx.Err() == nil {
				log.FromContext(ctx).Info("the status could not be written, trying again", "reason", err.Error())
				wait = statusRetry
			}
		}
		timer.Reset(wait)
	}
}

func (w *statusWriter) write(ctx context.Context, o *outcome) error {
	w.sendEvents(o.notes)
	var first error
	keep := func(err error) {
		if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) && first == nil {
			first = err
		}
	}
	addresses, err := w.addresses(ctx)
	keep(err)
	if err == nil {
		for _, ing := range o.served {
			keep(w.setAddress(ctx, client.ObjectKeyFromObject(ing), addresses))
		}
	}
	for _, p := range o.policies {
		keep(w.setCondition(ctx, p, o.problems[client.ObjectKeyFromObject(p)]))
	}
	if err == nil || apierrors.IsNotFound(err) { // without a Service there is no address, and that is an answer
		keep(w.writeGateways(ctx, o, addresses))
	}
	keep(w.keepCopy(ctx, o.copy))
	return first
}

func (w *statusWriter) sendEvents(notes []note) {
	now := w.now()
	seen := map[string]bool{}
	for _, n := range notes {
		key := string(n.about.GetUID()) + "|" + nameOf(n.about) + "|" + n.reason + "|" + n.message
		seen[key] = true
		if at, ok := w.sent[key]; ok && now.Sub(at) < eventAgain {
			continue
		}
		w.sent[key] = now
		message := n.message
		if len(message) > noteMax {
			message = strings.ToValidUTF8(message[:noteMax], "") + "..."
		}
		w.events.Eventf(n.about, nil, core.EventTypeWarning, n.reason, "Configure", "%s", message)
	}
	for key := range w.sent {
		if !seen[key] {
			delete(w.sent, key) // when the problem comes back, it is news again
		}
	}
}

// addresses are where visitors reach this gateway.
func (w *statusWriter) addresses(ctx context.Context) ([]networking.IngressLoadBalancerIngress, error) {
	return publishedAddresses(ctx, w.direct, w.cfg)
}

func publishedAddresses(ctx context.Context, direct client.Reader, cfg config) ([]networking.IngressLoadBalancerIngress, error) {
	var out []networking.IngressLoadBalancerIngress
	add := func(address string) {
		if address == "" || address == core.ClusterIPNone {
			return
		}
		if strings.ContainsAny(address, ":") || strings.Trim(address, "0123456789.") == "" {
			out = append(out, networking.IngressLoadBalancerIngress{IP: address})
		} else {
			out = append(out, networking.IngressLoadBalancerIngress{Hostname: address})
		}
	}
	switch {
	case len(cfg.publishFixed) > 0:
		for _, a := range cfg.publishFixed {
			add(a)
		}
	case cfg.publishNodes != "":
		selector, err := labels.Parse(cfg.publishNodes)
		if err != nil {
			return nil, err
		}
		var pods core.PodList
		if err := direct.List(ctx, &pods, client.InNamespace(cfg.namespace), client.MatchingLabelsSelector{Selector: selector}); err != nil {
			return nil, err
		}
		// The pod of a dead node stays "Running", because nobody there says otherwise. It is not ready.
		var running []string
		for _, p := range pods.Items {
			if p.Status.Phase != core.PodRunning || p.DeletionTimestamp != nil {
				continue
			}
			running = append(running, p.Status.HostIP)
			if slices.ContainsFunc(p.Status.Conditions, func(c core.PodCondition) bool { return c.Type == core.PodReady && c.Status == core.ConditionTrue }) {
				add(p.Status.HostIP)
			}
		}
		if len(out) == 0 { // better the old addresses than none
			for _, ip := range running {
				add(ip)
			}
		}
	case cfg.publishName.Name != "":
		var svc core.Service
		if err := direct.Get(ctx, cfg.publishName, &svc); err != nil {
			return nil, err
		}
		for _, i := range svc.Status.LoadBalancer.Ingress {
			out = append(out, networking.IngressLoadBalancerIngress{IP: i.IP, Hostname: i.Hostname})
		}
		for _, ip := range svc.Spec.ExternalIPs {
			add(ip)
		}
		if svc.Spec.Type != core.ServiceTypeLoadBalancer && len(out) == 0 {
			add(svc.Spec.ClusterIP)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP+out[i].Hostname < out[j].IP+out[j].Hostname })
	compact := out[:0]
	for i, a := range out {
		if i == 0 || a.IP != out[i-1].IP || a.Hostname != out[i-1].Hostname {
			compact = append(compact, a)
		}
	}
	return compact, nil
}

func (w *statusWriter) setAddress(ctx context.Context, id types.NamespacedName, addresses []networking.IngressLoadBalancerIngress) error {
	var ing networking.Ingress
	if err := w.client.Get(ctx, id, &ing); err != nil {
		return err
	}
	if len(addresses) == 0 && len(ing.Status.LoadBalancer.Ingress) == 0 || equality.Semantic.DeepEqual(ing.Status.LoadBalancer.Ingress, addresses) {
		return nil
	}
	ing.Status.LoadBalancer.Ingress = addresses
	return w.client.Status().Update(ctx, &ing)
}

func (w *statusWriter) setCondition(ctx context.Context, p *WafPolicy, problem string) error {
	var cur WafPolicy
	if err := w.client.Get(ctx, client.ObjectKeyFromObject(p), &cur); err != nil {
		return err
	}
	c := meta.Condition{Type: conditionAccept, Status: meta.ConditionTrue, Reason: "Accepted", Message: "In use.", ObservedGeneration: p.Generation}
	if problem != "" {
		c.Status, c.Reason, c.Message = meta.ConditionFalse, policyProblem, problem
	}
	if !apimeta.SetStatusCondition(&cur.Status.Conditions, c) {
		return nil
	}
	return w.client.Status().Update(ctx, &cur)
}

// keepCopy stores the Console's sites for gateway pods that start while the Console is away.
func (w *statusWriter) keepCopy(ctx context.Context, packed []byte) error {
	if packed == nil || w.cfg.cacheSecret == "" {
		return nil
	}
	return saveCopy(ctx, w.direct, w.client, w.cfg.namespace, w.cfg.cacheSecret, packed)
}

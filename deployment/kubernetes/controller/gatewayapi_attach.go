package main

// Which route belongs to which listener. A route names its Gateways (parentRefs), and the
// listeners there say which routes they take: both have to agree.

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"sigs.k8s.io/controller-runtime/pkg/client"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
)

const (
	reasonConflicted = "Conflicted" // an older route of the other kind has the host
	reasonHostTaken  = "HostTaken"  // the hosts belong to another namespace
)

// apiRoute is an HTTPRoute or a GRPCRoute.
type apiRoute struct {
	object    client.Object
	kind      string
	refs      []gwapi.ParentReference
	hosts     []string // "*" for a route without names
	opt       ingressOptions
	temporary bool // answers only for the validation of a certificate

	rules      []ruleRoute
	invalid    verdict // rules that cannot be done as written
	bad        int     // how many of them
	total      int
	unresolved verdict
	policies   []*tlsPolicyState // of the Services it sends to

	parents []*parentState // of our Gateways only
	tried   int            // hosts it wanted
	served  int            // and those it got
}

type parentState struct {
	ref       gwapi.ParentReference
	gateway   *gatewayState
	refused   verdict
	listeners []*listenerState
}

// before: the older route comes first; two of the same age and name differ in their kind.
func (rt *apiRoute) before(other *apiRoute) bool {
	if older(rt.object, other.object) || older(other.object, rt.object) {
		return older(rt.object, other.object)
	}
	return rt.kind > other.kind
}

func (t *translator) attachRoutes(gateways []*gatewayState) []*apiRoute {
	var all []*apiRoute
	for _, r := range t.gateways.http {
		rt := t.newRoute(r, kindHTTP, r.Spec.ParentRefs, r.Spec.Hostnames, r.Annotations)
		rt.total = len(r.Spec.Rules)
		rt.temporary = onlyChallenges(r.Spec.Rules)
		all = append(all, rt)
	}
	for _, r := range t.gateways.grpc {
		rt := t.newRoute(r, kindGRPC, r.Spec.ParentRefs, r.Spec.Hostnames, r.Annotations)
		rt.total = len(r.Spec.Rules)
		all = append(all, rt)
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].before(all[j]) })
	byName := map[string]*gatewayState{}
	for _, gw := range gateways {
		byName[nameOf(gw.object)] = gw
	}
	for _, rt := range all {
		for _, ref := range rt.refs {
			id, ok := parentGateway(ref, rt.object.GetNamespace())
			if gw := byName[id.String()]; ok && gw != nil {
				rt.parents = append(rt.parents, &parentState{ref: ref, gateway: gw})
			}
		}
		if len(rt.parents) == 0 {
			continue // here only because our old entries in its status have to go
		}
		switch r := rt.object.(type) {
		case *gwapi.HTTPRoute:
			t.readHTTPRules(rt, r)
		case *gwapi.GRPCRoute:
			t.readGRPCRules(rt, r)
		}
		for _, p := range rt.parents {
			t.attach(rt, p)
		}
	}
	return all
}

func (t *translator) newRoute(object client.Object, kind string, refs []gwapi.ParentReference, hosts []gwapi.Hostname, annotations map[string]string) *apiRoute {
	rt := &apiRoute{object: object, kind: kind, refs: refs}
	for i := range hosts {
		if host := plainHost(&hosts[i]); !slices.Contains(rt.hosts, host) {
			rt.hosts = append(rt.hosts, host)
		}
	}
	if len(rt.hosts) == 0 {
		rt.hosts = []string{anyHost}
	}
	if t.gateways.ours(object.GetNamespace(), refs) {
		rt.opt = t.routeAnnotations(object, annotations)
	}
	return rt
}

// notForRoutes are annotations of ours that an HTTPRoute or GRPCRoute says in its own words.
var notForRoutes = map[string]string{
	"rewrite-target": "the filter URLRewrite", "replace-prefix": "the filter URLRewrite", "use-regex": "a path match of the type RegularExpression",
	"backend-protocol": "appProtocol of the Service port, or a BackendTLSPolicy", "force-ssl-redirect": "the filter RequestRedirect",
}

// routeAnnotations reads the annotations waf.aerish.com/*. Those of ingress-nginx mean
// nothing on a route of the Gateway API.
func (t *translator) routeAnnotations(object client.Object, annotations map[string]string) ingressOptions {
	own := map[string]string{}
	for key, value := range annotations {
		name, ok := strings.CutPrefix(key, ownPrefix)
		if !ok {
			continue
		}
		if instead := notForRoutes[name]; instead != "" || strings.HasPrefix(name, "canary") {
			if instead == "" {
				instead = "weight in backendRefs"
			}
			t.note(object, "UnsupportedAnnotation", "%s has no effect on a %s. Use %s.", key, kindOf(object), instead)
			continue
		}
		own[key] = value
	}
	return readAnnotations(own, func(reason, format string, args ...any) { t.note(object, reason, format, args...) })
}

// attach finds the listeners of one parentRef that take the route. When none does, the
// check that got furthest gives the reason.
func (t *translator) attach(rt *apiRoute, p *parentState) {
	reached := 0
	fail := func(step int, reason, format string, args ...any) {
		if step > reached {
			reached, p.refused = step, verdict{reason, fmt.Sprintf(format, args...)}
		}
	}
	fail(1, string(gwapi.RouteReasonNoMatchingParent), "The Gateway %s has no listener with this sectionName or port.", nameOf(p.gateway.object))
	for _, l := range p.gateway.listeners {
		if p.ref.SectionName != nil && *p.ref.SectionName != "" && *p.ref.SectionName != l.spec.Name || p.ref.Port != nil && *p.ref.Port != l.spec.Port {
			continue
		}
		if !slices.ContainsFunc(l.kinds, func(k gwapi.RouteGroupKind) bool { return string(k.Kind) == rt.kind }) {
			fail(2, string(gwapi.RouteReasonNotAllowedByListeners), "The listener %s takes no %s.", l.spec.Name, rt.kind)
			continue
		}
		if !t.allowsNamespace(l, rt.object.GetNamespace()) {
			fail(2, string(gwapi.RouteReasonNotAllowedByListeners), "The listener %s takes no routes from the namespace %s.", l.spec.Name, rt.object.GetNamespace())
			continue
		}
		var hosts []string // of the route, as far as the listener has them too
		for _, host := range rt.hosts {
			if _, ok := commonHost(l.host, host); ok {
				hosts = append(hosts, host)
			}
		}
		if len(hosts) == 0 {
			fail(3, string(gwapi.RouteReasonNoMatchingListenerHostname), "None of the hostnames is one of the listener %s (%s).", l.spec.Name, l.host)
			continue
		}
		if other := l.otherKind(rt, hosts); other != "" {
			fail(4, reasonConflicted, "An older route of another kind already has %s on the listener %s. HTTPRoutes and GRPCRoutes cannot share a host.", other, l.spec.Name)
			continue
		}
		p.listeners = append(p.listeners, l)
		if l.refused.bad() || p.gateway.refused.bad() {
			fail(5, string(gwapi.RouteReasonNoMatchingParent), "The listener %s is not accepted itself. See the status of the Gateway.", l.spec.Name)
			continue
		}
		fail(6, "", "")
		for _, host := range hosts {
			if !slices.Contains(l.routes[host], rt) {
				l.routes[host] = append(l.routes[host], rt)
			}
			if !rt.unusable() {
				l.take(rt.kind, host)
			}
		}
	}
	if !p.refused.bad() && rt.unusable() {
		p.refused = rt.invalid
	}
}

// unusable: not one rule can be done as written. The requests are answered with 500 all the
// same, so that they do not end up at another route.
func (rt *apiRoute) unusable() bool { return rt.total > 0 && rt.bad == rt.total }

func (l *listenerState) take(kind, host string) {
	host, _ = commonHost(l.host, host)
	if l.taken[kind] == nil {
		l.taken[kind] = map[string]bool{}
	}
	l.taken[kind][host] = true
}

// otherKind returns a host that a route of the other kind already has on this listener.
func (l *listenerState) otherKind(rt *apiRoute, hosts []string) string {
	for kind, taken := range l.taken {
		if kind == rt.kind {
			continue
		}
		for _, host := range hosts {
			host, _ = commonHost(l.host, host)
			for _, name := range hostChain(host) {
				if taken[name] {
					return host
				}
			}
			if !strings.HasPrefix(host, anyHost) {
				continue
			}
			var below []string
			for name := range taken {
				if hostBelow(name, host) {
					below = append(below, name)
				}
			}
			if len(below) > 0 {
				return slices.Min(below) // the same one on every pod
			}
		}
	}
	return ""
}

// countRoutes fills in attachedRoutes, once it is known which routes are accepted.
func (t *translator) countRoutes() {
	for _, rt := range t.out.gateways.routes {
		if rt.tried > 0 && rt.served == 0 {
			for _, p := range rt.parents {
				if !p.refused.bad() {
					p.refused = verdict{reasonHostTaken, "The hosts of this route belong to another namespace, and this installation does not share hosts (crossNamespaceHosts)."}
				}
			}
		}
		for _, p := range rt.parents {
			if p.refused.bad() {
				continue
			}
			for _, l := range p.listeners {
				l.attached[rt] = true
			}
		}
	}
}

// onlyChallenges: such a route answers for the validation of a certificate and must not
// become the owner of the host.
func onlyChallenges(rules []gwapi.HTTPRouteRule) bool {
	for _, rule := range rules {
		if len(rule.Matches) == 0 {
			return false
		}
		for _, m := range rule.Matches {
			if m.Path == nil || !strings.HasPrefix(or(m.Path.Value, "/"), acmePathPrefix) {
				return false
			}
		}
	}
	return len(rules) > 0
}

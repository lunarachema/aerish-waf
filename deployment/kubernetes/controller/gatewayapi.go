package main

// The Gateway API (gateway.networking.k8s.io): Gateway, HTTPRoute, GRPCRoute, ReferenceGrant
// and BackendTLSPolicy. All Gateways of our class share the pods, ports and addresses of
// this installation; they are only different sets of rules.
//
//	gatewayapi_watch.go      which of these kinds the cluster has
//	gatewayapi_listeners.go  what a Gateway allows, and its certificates
//	gatewayapi_attach.go     which route belongs to which listener and host
//	gatewayapi_routes.go     a rule of a route in the words of the engine
//	gatewayapi_tls.go        HTTPS towards the applications
//	gatewayapi_status.go     the conditions of the objects
//
// What cannot be done as written is never left out silently: the requests of such a rule
// are answered with 500, and the status of the route says why.

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
	gwbeta "sigs.k8s.io/gateway-api/apis/v1beta1"
)

const (
	gwGroup    = gwapi.GroupName
	kindGW     = "Gateway"
	kindHTTP   = "HTTPRoute"
	kindGRPC   = "GRPCRoute"
	kindClass  = "GatewayClass"
	kindGrant  = "ReferenceGrant"
	kindTLS    = "BackendTLSPolicy"
	kindSpaces = "Namespace"
)

// gatewayObjects is what one pass needs of the Gateway API.
type gatewayObjects struct {
	controller string // our name in spec.controllerName
	httpPort   int32  // as visitors see them
	httpsPort  int32

	classes    []*gwapi.GatewayClass // ours
	gateways   []*gwapi.Gateway      // with a class of ours
	http       []*gwapi.HTTPRoute    // that name one of our Gateways, or did once
	grpc       []*gwapi.GRPCRoute
	grants     []*gwapi.ReferenceGrant
	namespaces map[string]labels.Set // nil: this program may not read them
	policies   []*gwapi.BackendTLSPolicy
	bundles    map[types.NamespacedName]*core.ConfigMap // certificates of authorities
	service    types.NamespacedName                     // whose address is ours
	addresses  []gwapi.GatewayStatusAddress             // ours; read only when a Gateway asks for one
	bundle     string                                   // version of the installed definitions
	hasGRPC    bool                                     // the cluster knows GRPCRoutes
	hasTLS     bool                                     // the cluster knows BackendTLSPolicies
}

func addGatewayTypes(s *runtime.Scheme) {
	if err := gwapi.Install(s); err != nil {
		panic(err)
	}
	if err := gwbeta.Install(s); err != nil { // older clusters have ReferenceGrant only there
		panic(err)
	}
}

func gatewayKind(o client.Object) string {
	switch o.(type) {
	case *gwapi.Gateway:
		return kindGW
	case *gwapi.HTTPRoute:
		return kindHTTP
	case *gwapi.GRPCRoute:
		return kindGRPC
	case *gwapi.GatewayClass:
		return kindClass
	case *gwapi.BackendTLSPolicy:
		return kindTLS
	}
	return "object"
}

// fromGatewayAPI reports whether a host that o owns follows the rules of the Gateway API.
func fromGatewayAPI(o client.Object) bool {
	switch o.(type) {
	case *gwapi.Gateway, *gwapi.HTTPRoute, *gwapi.GRPCRoute:
		return true
	}
	return false
}

// targets are the objects a WafPolicy can name: HTTPRoutes, GRPCRoutes and Gateways of ours.
func (o gatewayObjects) targets() []client.Object {
	var out []client.Object
	for _, g := range o.gateways {
		out = append(out, g)
	}
	for _, r := range o.http {
		if o.ours(r.Namespace, r.Spec.ParentRefs) {
			out = append(out, r)
		}
	}
	for _, r := range o.grpc {
		if o.ours(r.Namespace, r.Spec.ParentRefs) {
			out = append(out, r)
		}
	}
	return out
}

func or[T any](p *T, otherwise T) T {
	if p != nil {
		return *p
	}
	return otherwise
}

// parentGateway returns the Gateway a parentRef names, if it names one at all.
func parentGateway(ref gwapi.ParentReference, routeNamespace string) (types.NamespacedName, bool) {
	if or(ref.Group, gwGroup) != gwGroup || or(ref.Kind, kindGW) != kindGW {
		return types.NamespacedName{}, false
	}
	return types.NamespacedName{Namespace: string(or(ref.Namespace, gwapi.Namespace(routeNamespace))), Name: string(ref.Name)}, true
}

func (o gatewayObjects) ours(namespace string, refs []gwapi.ParentReference) bool {
	for _, ref := range refs {
		id, ok := parentGateway(ref, namespace)
		if ok && slices.ContainsFunc(o.gateways, func(g *gwapi.Gateway) bool { return g.Namespace == id.Namespace && g.Name == id.Name }) {
			return true
		}
	}
	return false
}

func (o gatewayObjects) marked(status []gwapi.RouteParentStatus) bool {
	return slices.ContainsFunc(status, func(p gwapi.RouteParentStatus) bool { return string(p.ControllerName) == o.controller })
}

// ---- Reading ------------------------------------------------------------------------------

func (g *gateway) readGateways(ctx context.Context, s *snapshot) error {
	have := g.kinds.Load()
	if have == nil || !have.enough() {
		return nil
	}
	o := &s.gateways
	o.controller, o.httpPort, o.httpsPort = g.cfg.gatewayController, int32(g.cfg.httpPort), int32(g.cfg.httpsPort)
	o.service, o.bundle, o.hasGRPC, o.hasTLS = g.cfg.publishName, have.bundle, have.has[kindGRPC], have.has[kindTLS]

	var classes gwapi.GatewayClassList
	var gateways gwapi.GatewayList
	var http gwapi.HTTPRouteList
	var grpc gwapi.GRPCRouteList
	var grants gwapi.ReferenceGrantList
	var betaGrants gwbeta.ReferenceGrantList
	var policies gwapi.BackendTLSPolicyList
	var spaces core.NamespaceList
	for kind, list := range map[string]client.ObjectList{
		kindClass: &classes, kindGW: &gateways, kindHTTP: &http, kindGRPC: &grpc, kindGrant: &grants,
		kindGrantBeta: &betaGrants, kindTLS: &policies, kindSpaces: &spaces,
	} {
		if !have.has[kind] {
			continue
		}
		if err := g.client.List(ctx, list, client.UnsafeDisableDeepCopy); err != nil {
			return err
		}
	}
	classNames := map[gwapi.ObjectName]bool{}
	for i := range classes.Items {
		if c := &classes.Items[i]; string(c.Spec.ControllerName) == o.controller {
			o.classes = append(o.classes, c)
			classNames[gwapi.ObjectName(c.Name)] = true
		}
	}
	wantsAddress := false
	for i := range gateways.Items {
		if gw := &gateways.Items[i]; gw.DeletionTimestamp == nil && classNames[gw.Spec.GatewayClassName] {
			o.gateways = append(o.gateways, gw)
			wantsAddress = wantsAddress || len(gw.Spec.Addresses) > 0
		}
	}
	for i := range http.Items {
		if r := &http.Items[i]; r.DeletionTimestamp == nil && (o.ours(r.Namespace, r.Spec.ParentRefs) || o.marked(r.Status.Parents)) {
			o.http = append(o.http, r)
		}
	}
	for i := range grpc.Items {
		if r := &grpc.Items[i]; r.DeletionTimestamp == nil && (o.ours(r.Namespace, r.Spec.ParentRefs) || o.marked(r.Status.Parents)) {
			o.grpc = append(o.grpc, r)
		}
	}
	for i := range grants.Items {
		o.grants = append(o.grants, &grants.Items[i])
	}
	for i := range betaGrants.Items {
		o.grants = append(o.grants, (*gwapi.ReferenceGrant)(&betaGrants.Items[i]))
	}
	for i := range policies.Items {
		o.policies = append(o.policies, &policies.Items[i])
	}
	if have.has[kindSpaces] {
		o.namespaces = map[string]labels.Set{}
		for i := range spaces.Items {
			o.namespaces[spaces.Items[i].Name] = labels.Set(spaces.Items[i].Labels)
		}
	}
	g.readBundles(ctx, o)
	if !wantsAddress {
		return nil
	}
	found, err := publishedAddresses(ctx, g.direct, g.cfg)
	if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsForbidden(err) {
		return errors.Join(errors.New("the addresses of this gateway cannot be read"), err)
	}
	o.addresses = gatewayAddresses(found)
	return nil
}

// ---- Hosts ----------------------------------------------------------------------------------

// hostChain lists the names that stand for a host, the closest one first. A wildcard of the
// Gateway API stands for any number of labels: "a.b.test" is below "*.b.test" and "*.test".
func hostChain(host string) []string {
	out := []string{host}
	if host == anyHost {
		return out
	}
	rest := strings.TrimPrefix(host, "*.")
	for {
		_, parent, ok := strings.Cut(rest, ".")
		if !ok {
			return append(out, anyHost)
		}
		out, rest = append(out, "*."+parent), parent
	}
}

func hostBelow(host, parent string) bool { return slices.Contains(hostChain(host), parent) }

// commonHost is what two names have in common: the narrower one, if it is below the other.
func commonHost(a, b string) (string, bool) {
	switch {
	case hostBelow(a, b):
		return a, true
	case hostBelow(b, a):
		return b, true
	}
	return "", false
}

func plainHost[T ~string](p *T) string {
	if p == nil || *p == "" {
		return anyHost
	}
	return strings.TrimSuffix(strings.ToLower(string(*p)), ".")
}

// noPath is an expression no path can match. A host with only this route answers 404.
const noPath = `[^\x00-\x{10FFFF}]`

// hostRoute is a route on one host.
type hostRoute struct {
	route    *apiRoute
	distance int                // how much wider the name in the route is than the host
	via      [2][]*gatewayState // the Gateways that let it in, for plain HTTP and for HTTPS
	tls      []tlsEntry
}

// addGateways adds the routes of the Gateway API to the plans of their hosts.
func (t *translator) addGateways() {
	o := &t.gateways
	result := &t.out.gateways
	result.controller, result.bundle, result.hasGRPC, result.hasTLS = o.controller, o.bundle, o.hasGRPC, o.hasTLS
	result.classes = o.classes
	result.settingsFrom = map[string][]*gwapi.Gateway{}
	sort.SliceStable(o.gateways, func(i, j int) bool { return older(o.gateways[i], o.gateways[j]) })
	for _, gw := range o.gateways {
		result.gateways = append(result.gateways, t.readGateway(gw))
		result.objects = append(result.objects, gw)
	}
	t.defaultCertificate(result.gateways)
	t.checkTLSPolicies()
	result.routes = t.attachRoutes(result.gateways)
	for _, rt := range result.routes {
		if len(rt.parents) > 0 {
			result.objects = append(result.objects, rt.object)
		}
	}
	filled := map[string][]*gatewayState{} // hosts with routes, for the check of the empty ones
	for _, host := range gatewayHosts(result.gateways) {
		routes := routesOf(host, result.gateways)
		for _, hr := range routes {
			t.serveOn(host, hr)
			for _, via := range hr.via {
				filled[host] = append(filled[host], via...)
			}
		}
	}
	t.keepEmptyHosts(result.gateways, filled)
	t.countRoutes()
}

// gatewayHosts lists every name that needs a site of its own.
func gatewayHosts(gateways []*gatewayState) []string {
	names := map[string]bool{}
	for _, gw := range gateways {
		for _, l := range gw.listeners {
			if !l.serves() {
				continue
			}
			for host := range l.routes {
				if both, ok := commonHost(l.host, host); ok {
					names[both] = true
				}
			}
			// A name of a listener takes its visitors away from the wider listeners.
			names[l.host] = true
		}
	}
	out := make([]string, 0, len(names))
	for name := range names {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// routesOf returns the routes for a host in the order they count. Of every Gateway only the
// listener with the closest name gets the visitors of the host, as the API wants it.
func routesOf(host string, gateways []*gatewayState) []*hostRoute {
	chain := hostChain(host)
	found := map[*apiRoute]*hostRoute{}
	var out []*hostRoute
	for _, gw := range gateways {
		for secure, byHost := range gw.byHost {
			var l *listenerState
			for _, name := range chain {
				if l = byHost[name]; l != nil {
					break
				}
			}
			if l == nil || !l.programmed {
				continue
			}
			for distance, name := range chain {
				for _, rt := range l.routes[name] {
					hr := found[rt]
					if hr == nil {
						hr = &hostRoute{route: rt, distance: distance}
						found[rt] = hr
						out = append(out, hr)
					}
					if n := len(hr.via[secure]); n > 0 && hr.via[secure][n-1] == gw {
						continue // the route has several names for this host
					}
					hr.via[secure] = append(hr.via[secure], gw)
					hr.tls = append(hr.tls, l.certificatesFor(host)...)
				}
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.distance != b.distance {
			return a.distance < b.distance
		}
		if a.route.temporary != b.route.temporary {
			return b.route.temporary
		}
		return a.route.before(b.route)
	})
	return out
}

// serveOn adds one route to the plan of a host.
func (t *translator) serveOn(host string, hr *hostRoute) {
	rt := hr.route
	rt.tried++
	if owner := t.owner[host]; hr.distance > 0 && owner != nil && !t.crossNamespace && owner.object.GetNamespace() != rt.object.GetNamespace() {
		return // a route for many hosts leaves out those of other teams; that is no news
	}
	src := &hostSource{object: rt.object, opt: rt.opt, tls: hr.tls, wide: hr.distance > 0}
	plan := t.plan(host, src)
	if plan == nil {
		return
	}
	rt.served++
	if t.owner[host] == src {
		for _, gw := range append(slices.Clone(hr.via[0]), hr.via[1]...) {
			if from := &t.out.gateways.settingsFrom; !slices.Contains((*from)[host], gw.object) {
				(*from)[host] = append((*from)[host], gw.object)
			}
		}
	}
	plain, secure := t.accessOf(hr.via[0]), t.accessOf(hr.via[1])
	for _, rr := range rt.rules {
		add := func(r engineRoute, onlySecure *bool, policies []*WafPolicy) {
			if onlySecure != nil {
				when := or(r.When, engineCondition{})
				when.Secure = onlySecure
				r.When = &when
			}
			r.distance = hr.distance
			if hr.distance > 0 && plan.seen[routeKey(r)] != nil {
				return // a closer route has this path: that is what closer means
			}
			if !t.add(plan, src, r, rr.written) {
				return
			}
			for _, p := range policies {
				t.policyAccess(p, &plan.routes[len(plan.routes)-1])
			}
		}
		a, b := rr.on(false, t.gateways.httpPort), rr.on(true, t.gateways.httpsPort)
		no, yes := false, true
		switch {
		case len(hr.via[0]) == 0:
			add(b, &yes, secure)
		case len(hr.via[1]) == 0:
			add(a, &no, plain)
		case sameJSON(a.Redirect, b.Redirect) && slices.Equal(plain, secure):
			add(a, nil, plain)
		default:
			add(a, &no, plain)
			add(b, &yes, secure)
		}
	}
}

// accessOf lists the policies of these Gateways that ask for a sign-in or for CORS. One
// address serves all Gateways, so a request counts for each of them.
func (t *translator) accessOf(gateways []*gatewayState) []*WafPolicy {
	var out []*WafPolicy
	for _, gw := range gateways {
		for _, p := range t.byObject[gw.object] {
			if (p.Spec.Auth != nil || p.Spec.CORS != nil) && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// keepEmptyHosts makes hosts of listeners that have no route, where a wider host would
// otherwise answer in their place. They answer 404.
func (t *translator) keepEmptyHosts(gateways []*gatewayState, filled map[string][]*gatewayState) {
	for _, gw := range gateways {
		for _, l := range gw.listeners {
			if !l.serves() || t.hosts[l.host] != nil {
				continue
			}
			wider := slices.ContainsFunc(hostChain(l.host)[1:], func(name string) bool { return slices.Contains(filled[name], gw) })
			if !wider {
				continue
			}
			src := &hostSource{object: gw.object}
			if l.programmed {
				src.tls = l.certificatesFor(l.host)
			}
			if plan := t.plan(l.host, src); plan != nil {
				t.add(plan, src, engineRoute{Match: "regex", Path: noPath, Origins: []engineOrigin{}}, "")
			}
		}
	}
}

// gatewaySettings hands over the settings of the policies for the Gateways a host is on.
// They count after those of the routes and before the defaults. Only the Gateways that the
// owner of the host chose have a say: otherwise anybody with a Gateway could change the
// protection of hosts of others.
func (t *translator) gatewaySettings(plan *hostPlan, take func(p *WafPolicy, values map[string]any)) {
	for _, gw := range t.out.gateways.settingsFrom[plan.name] {
		for _, p := range t.byObject[gw] {
			take(p, policySettings(p))
			if !slices.Contains(t.out.byPolicy[plan.name], p) {
				t.out.byPolicy[plan.name] = append(t.out.byPolicy[plan.name], p)
			}
		}
	}
}

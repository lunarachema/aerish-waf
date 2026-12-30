package main

// The conditions of the objects of the Gateway API. Every write starts from the newest known
// state of the object, changes only what is ours, and is left out when nothing is different.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	networking "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	utilversion "k8s.io/apimachinery/pkg/util/version"
	"sigs.k8s.io/controller-runtime/pkg/client"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
)

const (
	messageMax   = 2000
	ancestorsMax = 16 // the API takes no more
	parentsMax   = 32
	addressesMax = 16
	testedMinor  = 6 // Gateway API v1.0 to v1.6
	featuresFrom = 4 // GatewayClass.status.supportedFeatures is in the standard channel from v1.4 on
)

// gatewayResult is what a pass found out about the Gateway API.
type gatewayResult struct {
	controller string
	bundle     string // version of the installed definitions, "" = not known
	hasGRPC    bool
	hasTLS     bool
	objects    []client.Object // Gateways of ours and the routes for them
	classes    []*gwapi.GatewayClass
	gateways   []*gatewayState
	routes     []*apiRoute
	policies   []*tlsPolicyState
	// settingsFrom: host -> the Gateways whose policies count for it
	settingsFrom map[string][]*gwapi.Gateway
}

// features lists what a Gateway of our class can do, by the names of the conformance tests.
// All of them pass, except what no gateway with one address and the ports 80 and 443 can do
// (HTTPRouteMultipleGateways). Left out is what works, but not exactly as those tests want
// it: CORS (no cookies for "*"), timeouts (whole seconds), addresses and parentRefs.port
// (the tests need more ports).
func (r *gatewayResult) features() []gwapi.SupportedFeature {
	names := []gwapi.FeatureName{
		"Gateway", "GatewayHTTPListenerIsolation", "HTTPRoute",
		"HTTPRoute303RedirectStatusCode", "HTTPRoute307RedirectStatusCode", "HTTPRoute308RedirectStatusCode",
		"HTTPRouteBackendProtocolH2C", "HTTPRouteBackendProtocolWebSocket", "HTTPRouteBackendRequestHeaderModification",
		"HTTPRouteHostRewrite", "HTTPRouteMethodMatching", "HTTPRouteNamedRouteRule", "HTTPRoutePathRedirect",
		"HTTPRoutePathRewrite", "HTTPRoutePortRedirect", "HTTPRouteQueryParamMatching", "HTTPRouteResponseHeaderModification",
		"HTTPRouteSchemeRedirect", "ReferenceGrant",
	}
	if r.hasGRPC {
		names = append(names, "GRPCRoute", "GRPCRouteNamedRouteRule")
	}
	if r.hasTLS {
		names = append(names, "BackendTLSPolicy")
	}
	slices.Sort(names)
	out := make([]gwapi.SupportedFeature, 0, len(names))
	for _, name := range names {
		out = append(out, gwapi.SupportedFeature{Name: name})
	}
	return out
}

func condition[T, R ~string](kind T, ok bool, reason R, message string, generation int64) meta.Condition {
	c := meta.Condition{Type: string(kind), Status: meta.ConditionFalse, Reason: string(reason), Message: message, ObservedGeneration: generation}
	if ok {
		c.Status = meta.ConditionTrue
	}
	if len(c.Message) > messageMax {
		c.Message = strings.ToValidUTF8(c.Message[:messageMax], "") + "..."
	}
	return c
}

// judged is a condition that is true with the reason good unless v says otherwise.
func judged[T, R ~string](kind T, v verdict, good R, message string, generation int64) meta.Condition {
	if v.bad() {
		return condition(kind, false, v.reason, v.message, generation)
	}
	return condition(kind, true, good, message, generation)
}

// setConditions leaves conditions alone that others wrote, and removes those of ours in gone.
func setConditions(have *[]meta.Condition, want []meta.Condition, gone ...string) {
	for _, c := range want {
		apimeta.SetStatusCondition(have, c)
	}
	for _, kind := range gone {
		apimeta.RemoveStatusCondition(have, kind)
	}
}

func (w *statusWriter) writeGateways(ctx context.Context, o *outcome, addresses []networking.IngressLoadBalancerIngress) error {
	r := &o.gateways
	var first error
	keep := func(err error) {
		if err != nil && !apierrors.IsNotFound(err) && !apierrors.IsConflict(err) && first == nil {
			first = err
		}
	}
	for _, c := range r.classes {
		keep(updateStatus(ctx, w.client, c, &gwapi.GatewayClass{}, func(cur *gwapi.GatewayClass) any { return &cur.Status }, func(cur *gwapi.GatewayClass) {
			r.classStatus(&cur.Status, cur)
		}))
	}
	ours := gatewayAddresses(addresses)
	for _, gw := range r.gateways {
		keep(updateStatus(ctx, w.client, gw.object, &gwapi.Gateway{}, func(cur *gwapi.Gateway) any { return &cur.Status }, func(cur *gwapi.Gateway) {
			gw.status(&cur.Status, ours)
		}))
	}
	for _, rt := range r.routes {
		switch object := rt.object.(type) {
		case *gwapi.HTTPRoute:
			keep(updateStatus(ctx, w.client, object, &gwapi.HTTPRoute{}, func(cur *gwapi.HTTPRoute) any { return &cur.Status }, func(cur *gwapi.HTTPRoute) {
				cur.Status.Parents = rt.parentStatus(cur.Status.Parents, r.controller)
			}))
		case *gwapi.GRPCRoute:
			keep(updateStatus(ctx, w.client, object, &gwapi.GRPCRoute{}, func(cur *gwapi.GRPCRoute) any { return &cur.Status }, func(cur *gwapi.GRPCRoute) {
				cur.Status.Parents = rt.parentStatus(cur.Status.Parents, r.controller)
			}))
		}
	}
	for _, p := range r.policies {
		keep(updateStatus(ctx, w.client, p.object, &gwapi.BackendTLSPolicy{}, func(cur *gwapi.BackendTLSPolicy) any { return &cur.Status }, func(cur *gwapi.BackendTLSPolicy) {
			cur.Status.Ancestors = p.ancestorStatus(cur.Status.Ancestors, r)
		}))
	}
	return first
}

// updateStatus writes the status of one object when change makes a difference. An object that
// changed since the pass is left alone: the pass for the change is on its way.
func updateStatus[T client.Object](ctx context.Context, c client.Client, seen, cur T, status func(T) any, change func(T)) error {
	if err := c.Get(ctx, client.ObjectKeyFromObject(seen), cur); err != nil {
		return err
	}
	if cur.GetUID() != seen.GetUID() || cur.GetGeneration() != seen.GetGeneration() {
		return nil
	}
	before := cur.DeepCopyObject().(T)
	change(cur)
	if equality.Semantic.DeepEqual(status(before), status(cur)) {
		return nil
	}
	return c.Status().Update(ctx, cur)
}

// ---- GatewayClass ----------------------------------------------------------------------------

func (r *gatewayResult) classStatus(s *gwapi.GatewayClassStatus, c *gwapi.GatewayClass) {
	var v verdict
	if c.Spec.ParametersRef != nil {
		v = verdict{string(gwapi.GatewayClassReasonInvalidParameters), "spec.parametersRef is not supported. The settings are in the Helm chart and in WafPolicies."}
	}
	setConditions(&s.Conditions, []meta.Condition{judged(gwapi.GatewayClassConditionStatusAccepted, v, gwapi.GatewayClassReasonAccepted, "Gateways of this class are served by Aerish WAF.", c.Generation)})
	if r.bundle == "" {
		return
	}
	known, minor := knownBundle(r.bundle)
	var old verdict
	if !known {
		old = verdict{string(gwapi.GatewayClassReasonUnsupportedVersion), fmt.Sprintf("The installed Gateway API is %s. This version was made for v1.0 to v1.%d and does its best.", r.bundle, testedMinor)}
	}
	setConditions(&s.Conditions, []meta.Condition{judged(gwapi.GatewayClassConditionStatusSupportedVersion, old, gwapi.GatewayClassReasonSupportedVersion, "Gateway API "+r.bundle+".", c.Generation)})
	if known && minor >= featuresFrom {
		s.SupportedFeatures = r.features()
	}
}

func knownBundle(bundle string) (known bool, minor uint) {
	v, err := utilversion.ParseSemantic(bundle)
	if err != nil {
		return false, 0
	}
	return v.Major() == 1 && v.Minor() <= testedMinor, v.Minor()
}

// ---- Gateway -----------------------------------------------------------------------------------

func gatewayAddresses(list []networking.IngressLoadBalancerIngress) []gwapi.GatewayStatusAddress {
	var out []gwapi.GatewayStatusAddress
	add := func(kind gwapi.AddressType, value string) {
		if value != "" && len(out) < addressesMax {
			out = append(out, gwapi.GatewayStatusAddress{Type: &kind, Value: value})
		}
	}
	for _, a := range list {
		add(gwapi.IPAddressType, a.IP)
		if a.IP == "" {
			add(gwapi.HostnameAddressType, a.Hostname)
		}
	}
	return out
}

func (gw *gatewayState) status(s *gwapi.GatewayStatus, ours []gwapi.GatewayStatusAddress) {
	generation := gw.object.Generation
	accepted := judged(gwapi.GatewayConditionAccepted, gw.refused, gwapi.GatewayReasonAccepted, "", generation)
	if problems := slices.ContainsFunc(gw.listeners, func(l *listenerState) bool { return l.refused.bad() }); problems && !gw.refused.bad() {
		accepted.Reason, accepted.Message = string(gwapi.GatewayReasonListenersNotValid), gw.listenerProblems()
	}
	programmed := gw.address
	switch {
	case gw.refused.bad():
		programmed = verdict{string(gwapi.GatewayReasonInvalid), "The Gateway is not accepted."}
	case programmed.bad():
	case !slices.ContainsFunc(gw.listeners, func(l *listenerState) bool { return l.programmed }):
		programmed = verdict{string(gwapi.GatewayReasonInvalid), "None of the listeners can be served yet. See their conditions."}
	case len(ours) == 0:
		programmed = verdict{string(gwapi.GatewayReasonAddressNotAssigned), "The Service of this gateway has no address yet."}
	}
	setConditions(&s.Conditions, []meta.Condition{accepted, judged(gwapi.GatewayConditionProgrammed, programmed, gwapi.GatewayReasonProgrammed, "", generation)})
	s.Addresses = nil
	if gw.serves() {
		s.Addresses = gw.addresses(ours)
	}
	have := map[gwapi.SectionName][]meta.Condition{}
	for _, l := range s.Listeners {
		have[l.Name] = l.Conditions
	}
	s.Listeners = make([]gwapi.ListenerStatus, 0, len(gw.listeners))
	for _, l := range gw.listeners {
		s.Listeners = append(s.Listeners, l.status(have[l.spec.Name], generation))
	}
}

// addresses: all of ours, or those the Gateway asked for.
func (gw *gatewayState) addresses(ours []gwapi.GatewayStatusAddress) []gwapi.GatewayStatusAddress {
	wanted := gw.object.Spec.Addresses
	if len(wanted) == 0 {
		return ours
	}
	var out []gwapi.GatewayStatusAddress
	for _, a := range ours {
		if slices.ContainsFunc(wanted, func(w gwapi.GatewaySpecAddress) bool {
			return or(w.Type, gwapi.IPAddressType) == *a.Type && (w.Value == "" || strings.EqualFold(w.Value, a.Value))
		}) {
			out = append(out, a)
		}
	}
	return out
}

func (l *listenerState) status(have []meta.Condition, generation int64) gwapi.ListenerStatus {
	s := gwapi.ListenerStatus{Name: l.spec.Name, SupportedKinds: l.kinds, AttachedRoutes: int32(len(l.attached)), Conditions: slices.Clone(have)}
	var programmed verdict
	switch {
	case l.refused.bad() || l.gateway.refused.bad() || l.gateway.address.bad():
		programmed = verdict{string(gwapi.ListenerReasonInvalid), "The listener or its Gateway is not accepted."}
	case !l.programmed:
		programmed = verdict{string(gwapi.ListenerReasonInvalid), "There is no certificate that can be used, so HTTPS stays closed for these names."}
	}
	conflicted := condition(gwapi.ListenerConditionConflicted, false, gwapi.ListenerReasonNoConflicts, "", generation)
	if l.conflict.bad() {
		conflicted = condition(gwapi.ListenerConditionConflicted, true, l.conflict.reason, l.conflict.message, generation)
	}
	want := []meta.Condition{
		judged(gwapi.ListenerConditionAccepted, l.refused, gwapi.ListenerReasonAccepted, "", generation),
		judged(gwapi.ListenerConditionProgrammed, programmed, gwapi.ListenerReasonProgrammed, "", generation),
		judged(gwapi.ListenerConditionResolvedRefs, l.unresolved, gwapi.ListenerReasonResolvedRefs, "", generation),
		conflicted,
	}
	if l.overlaps {
		want = append(want, condition(gwapi.ListenerConditionOverlappingTLSConfig, true, gwapi.ListenerReasonOverlappingHostnames, "Another HTTPS listener has names in common with this one.", generation))
		setConditions(&s.Conditions, want)
	} else {
		setConditions(&s.Conditions, want, string(gwapi.ListenerConditionOverlappingTLSConfig))
	}
	return s
}

// ---- Routes --------------------------------------------------------------------------------------

// parentStatus changes our entries and leaves those of other controllers as they are. Every
// entry keeps its place: two controllers that sort the list would write against each other.
func (rt *apiRoute) parentStatus(have []gwapi.RouteParentStatus, controller string) []gwapi.RouteParentStatus {
	if have == nil && len(rt.parents) == 0 {
		return nil
	}
	out := []gwapi.RouteParentStatus{} // the API wants a list, even an empty one
	done := map[*parentState]bool{}
	for _, entry := range have {
		if string(entry.ControllerName) != controller {
			out = append(out, entry)
			continue
		}
		for _, p := range rt.parents {
			if !done[p] && equality.Semantic.DeepEqual(entry.ParentRef, p.ref) {
				done[p] = true
				out = append(out, rt.statusFor(p, entry.Conditions, controller))
				break
			}
		}
	}
	for _, p := range rt.parents {
		if !done[p] && len(out) < parentsMax {
			out = append(out, rt.statusFor(p, nil, controller))
		}
	}
	return out
}

func (rt *apiRoute) statusFor(p *parentState, have []meta.Condition, controller string) gwapi.RouteParentStatus {
	generation := rt.object.GetGeneration()
	s := gwapi.RouteParentStatus{ParentRef: p.ref, ControllerName: gwapi.GatewayController(controller), Conditions: slices.Clone(have)}
	want := []meta.Condition{
		judged(gwapi.RouteConditionAccepted, p.refused, gwapi.RouteReasonAccepted, "", generation),
		judged(gwapi.RouteConditionResolvedRefs, rt.unresolved, gwapi.RouteReasonResolvedRefs, "", generation),
	}
	if rt.bad > 0 && !p.refused.bad() {
		want = append(want, condition(gwapi.RouteConditionPartiallyInvalid, true, gwapi.RouteReasonUnsupportedValue, rt.invalid.message, generation))
		setConditions(&s.Conditions, want)
	} else {
		setConditions(&s.Conditions, want, string(gwapi.RouteConditionPartiallyInvalid))
	}
	return s
}

// ---- BackendTLSPolicy ------------------------------------------------------------------------------

// ancestorStatus: the ancestors of a policy are the Gateways whose routes use the Service.
func (p *tlsPolicyState) ancestorStatus(have []gwapi.PolicyAncestorStatus, r *gatewayResult) []gwapi.PolicyAncestorStatus {
	var gateways []*gatewayState
	for _, gw := range r.gateways {
		if slices.ContainsFunc(r.routes, func(rt *apiRoute) bool {
			return p.usedBy(rt) && slices.ContainsFunc(rt.parents, func(parent *parentState) bool { return parent.gateway == gw })
		}) {
			gateways = append(gateways, gw)
		}
	}
	out := []gwapi.PolicyAncestorStatus{}
	done := map[*gatewayState]bool{}
	for _, entry := range have {
		if string(entry.ControllerName) != r.controller {
			out = append(out, entry)
			continue
		}
		for _, gw := range gateways {
			if !done[gw] && string(or(entry.AncestorRef.Namespace, ""))+"/"+string(entry.AncestorRef.Name) == nameOf(gw.object) {
				done[gw] = true
				out = append(out, p.statusFor(gw, entry.Conditions, r.controller))
				break
			}
		}
	}
	for _, gw := range gateways {
		if !done[gw] && len(out) < ancestorsMax {
			out = append(out, p.statusFor(gw, nil, r.controller))
		}
	}
	return out
}

func (p *tlsPolicyState) statusFor(gw *gatewayState, have []meta.Condition, controller string) gwapi.PolicyAncestorStatus {
	refused := p.refused
	if !refused.bad() {
		refused = p.conflict
	}
	group, kind, namespace := gwapi.Group(gwGroup), gwapi.Kind(kindGW), gwapi.Namespace(gw.object.Namespace)
	s := gwapi.PolicyAncestorStatus{
		AncestorRef:    gwapi.ParentReference{Group: &group, Kind: &kind, Namespace: &namespace, Name: gwapi.ObjectName(gw.object.Name)},
		ControllerName: gwapi.GatewayController(controller), Conditions: slices.Clone(have),
	}
	setConditions(&s.Conditions, []meta.Condition{
		judged(gwapi.PolicyConditionAccepted, refused, gwapi.PolicyReasonAccepted, "", p.object.Generation),
		judged(gwapi.BackendTLSPolicyConditionResolvedRefs, p.unresolved, gwapi.BackendTLSPolicyReasonResolvedRefs, "", p.object.Generation),
	})
	return s
}

// usedBy: a policy that lost its target to an older one still tells the Gateways there.
func (p *tlsPolicyState) usedBy(rt *apiRoute) bool {
	if slices.Contains(rt.policies, p) {
		return true
	}
	return p.conflict.bad() && slices.ContainsFunc(rt.policies, func(other *tlsPolicyState) bool {
		return slices.ContainsFunc(tlsTargets(p.object), func(target tlsTarget) bool { return slices.Contains(tlsTargets(other.object), target) })
	})
}

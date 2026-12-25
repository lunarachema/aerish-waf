package main

// What a Gateway asks for, checked: ports, names, certificates and who may attach a route.

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"

	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
)

// verdict is a condition before it gets its type and time. The zero value means all is well.
type verdict struct {
	reason  string
	message string
}

func (v verdict) bad() bool { return v.reason != "" }

// worse keeps the first reason and collects the messages.
func (v *verdict) worse(reason, message string) {
	if v.reason == "" {
		v.reason, v.message = reason, message
	} else if !strings.Contains(v.message, message) {
		v.message += " " + message
	}
}

type gatewayState struct {
	object    *gwapi.Gateway
	refused   verdict // Accepted is false, nothing is served
	address   verdict // the address it asks for is not ours, nothing is served
	listeners []*listenerState
	byHost    [2]map[string]*listenerState // usable ones, for plain HTTP and for HTTPS
}

func (gw *gatewayState) serves() bool { return !gw.refused.bad() && !gw.address.bad() }

type listenerState struct {
	gateway *gatewayState
	spec    *gwapi.Listener
	host    string // "*" = every host
	secure  bool

	refused    verdict // Accepted is false
	conflict   verdict
	unresolved verdict
	overlaps   bool // shares names with another HTTPS listener
	programmed bool
	kinds      []gwapi.RouteGroupKind
	certs      []listenerCert

	routes   map[string][]*apiRoute // by the name in the route, "*" for a route without names
	taken    map[string]map[string]bool
	attached map[*apiRoute]bool
}

type listenerCert struct {
	secret types.NamespacedName
	leaf   *x509.Certificate
	pair   certificate
}

// serves reports whether visitors of its names belong to this listener.
func (l *listenerState) serves() bool { return !l.refused.bad() && l.gateway.serves() }

func (t *translator) readGateway(object *gwapi.Gateway) *gatewayState {
	gw := &gatewayState{object: object, byHost: [2]map[string]*listenerState{{}, {}}}
	for i := range object.Spec.Listeners {
		l := &listenerState{gateway: gw, spec: &object.Spec.Listeners[i], routes: map[string][]*apiRoute{}, taken: map[string]map[string]bool{}, attached: map[*apiRoute]bool{}}
		l.host = plainHost(l.spec.Hostname)
		l.secure = l.spec.Protocol == gwapi.HTTPSProtocolType
		gw.listeners = append(gw.listeners, l)
	}
	gw.findConflicts()
	for _, l := range gw.listeners {
		t.readListener(l)
	}
	t.checkGateway(gw)
	for _, l := range gw.listeners {
		if l.serves() {
			gw.byHost[index(l.secure)][l.host] = l
		}
	}
	return gw
}

func index(secure bool) int {
	if secure {
		return 1
	}
	return 0
}

// findConflicts marks listeners that want the same visitors. None of them wins.
func (gw *gatewayState) findConflicts() {
	withTLS := func(l *listenerState) bool {
		return l.spec.Protocol == gwapi.HTTPSProtocolType || l.spec.Protocol == gwapi.TLSProtocolType
	}
	known := func(l *listenerState) bool { return l.spec.Protocol == gwapi.HTTPProtocolType || withTLS(l) }
	for i, a := range gw.listeners {
		for _, b := range gw.listeners[i+1:] {
			if a.spec.Port != b.spec.Port || !known(a) || !known(b) {
				continue // listeners of other protocols are refused anyway
			}
			var reason gwapi.ListenerConditionReason
			switch {
			case withTLS(a) != withTLS(b):
				reason = gwapi.ListenerReasonProtocolConflict
			case a.host == b.host:
				reason = gwapi.ListenerReasonHostnameConflict
			default:
				if _, both := commonHost(a.host, b.host); both && a.secure && b.secure {
					a.overlaps, b.overlaps = true, true
				}
				continue
			}
			for _, pair := range [][2]*listenerState{{a, b}, {b, a}} {
				pair[0].conflict.worse(string(reason), fmt.Sprintf("The listener %s wants the same port and names.", pair[1].spec.Name))
			}
		}
	}
}

func (t *translator) readListener(l *listenerState) {
	o := &t.gateways
	port := o.httpPort
	if l.secure {
		port = o.httpsPort
	}
	switch {
	case l.conflict.bad():
		l.refused = l.conflict
	case l.spec.Protocol != gwapi.HTTPProtocolType && l.spec.Protocol != gwapi.HTTPSProtocolType:
		l.refused = verdict{string(gwapi.ListenerReasonUnsupportedProtocol), fmt.Sprintf("The protocol %s is not supported, only HTTP and HTTPS.", l.spec.Protocol)}
	case l.spec.Port != port:
		l.refused = verdict{string(gwapi.ListenerReasonPortUnavailable), fmt.Sprintf("%s is served on port %d only.", l.spec.Protocol, port)}
	case l.secure && l.spec.TLS != nil && or(l.spec.TLS.Mode, gwapi.TLSModeTerminate) != gwapi.TLSModeTerminate:
		l.refused = verdict{string(gwapi.ListenerReasonUnsupportedValue), "Only the TLS mode Terminate is supported: traffic that passes through cannot be inspected."}
	case l.secure && asksForClientCertificates(l.gateway.object, l.spec.Port):
		// Serving it without would open what was closed.
		l.refused = verdict{string(gwapi.ListenerReasonUnsupportedValue), "spec.tls.frontend is not supported, so HTTPS stays closed. Remove it and ask for client certificates with settings.mtls of a WafPolicy."}
	}
	if l.spec.TLS != nil && len(l.spec.TLS.Options) > 0 {
		t.note(l.gateway.object, "UnsupportedField", "The listener %s has tls.options, which have no effect. The lowest TLS version is tls_min of a WafPolicy.", l.spec.Name)
	}
	t.readRouteKinds(l)
	if l.secure {
		t.readCertificates(l)
	}
	l.programmed = !l.refused.bad() && (!l.secure || len(l.certs) > 0)
}

func asksForClientCertificates(gw *gwapi.Gateway, port int32) bool {
	if gw.Spec.TLS == nil || gw.Spec.TLS.Frontend == nil {
		return false
	}
	for _, p := range gw.Spec.TLS.Frontend.PerPort {
		if p.Port == port {
			return p.TLS.Validation != nil
		}
	}
	return gw.Spec.TLS.Frontend.Default.Validation != nil
}

// readRouteKinds fills in the kinds of routes this listener takes.
func (t *translator) readRouteKinds(l *listenerState) {
	l.kinds = []gwapi.RouteGroupKind{}
	if l.spec.Protocol != gwapi.HTTPProtocolType && !l.secure {
		return
	}
	possible := []gwapi.Kind{kindHTTP}
	if t.gateways.hasGRPC {
		possible = append(possible, kindGRPC)
	}
	group := gwapi.Group(gwGroup)
	if l.spec.AllowedRoutes == nil || len(l.spec.AllowedRoutes.Kinds) == 0 {
		for _, kind := range possible {
			l.kinds = append(l.kinds, gwapi.RouteGroupKind{Group: &group, Kind: kind})
		}
		return
	}
	for _, k := range l.spec.AllowedRoutes.Kinds {
		if or(k.Group, group) == group && slices.Contains(possible, k.Kind) {
			l.kinds = append(l.kinds, gwapi.RouteGroupKind{Group: &group, Kind: k.Kind})
		} else {
			l.unresolved.worse(string(gwapi.ListenerReasonInvalidRouteKinds), fmt.Sprintf("Routes of the kind %s are not supported here.", k.Kind))
		}
	}
}

func (t *translator) readCertificates(l *listenerState) {
	gw := l.gateway.object
	var refs []gwapi.SecretObjectReference
	if l.spec.TLS != nil {
		refs = l.spec.TLS.CertificateRefs
	}
	if len(refs) == 0 {
		l.unresolved.worse(string(gwapi.ListenerReasonInvalidCertificateRef), "There is no certificate in tls.certificateRefs.")
	}
	for _, ref := range refs {
		id := types.NamespacedName{Namespace: string(or(ref.Namespace, gwapi.Namespace(gw.Namespace))), Name: string(ref.Name)}
		switch {
		case or(ref.Group, core.GroupName) != core.GroupName || or(ref.Kind, "Secret") != "Secret":
			l.unresolved.worse(string(gwapi.ListenerReasonInvalidCertificateRef), fmt.Sprintf("%s %s is not a Secret.", or(ref.Kind, "Secret"), ref.Name))
			continue
		case !t.gateways.permits(kindGW, gw.Namespace, "Secret", id):
			l.unresolved.worse(string(gwapi.ListenerReasonRefNotPermitted), fmt.Sprintf("No ReferenceGrant in the namespace %s allows the Secret %s for a Gateway in %s.", id.Namespace, id.Name, gw.Namespace))
			continue
		}
		t.out.uses[secretKey(id)] = true
		pair, problem := readSecret(t.secrets[id])
		if problem != "" {
			l.unresolved.worse(string(gwapi.ListenerReasonInvalidCertificateRef), fmt.Sprintf("The Secret %s cannot be used: %s.", id, problem))
			continue
		}
		c := listenerCert{secret: id, pair: pair}
		if parsed, err := tls.X509KeyPair(pair.chain, pair.key); err == nil {
			c.leaf = parsed.Leaf
		}
		l.certs = append(l.certs, c)
	}
}

// certificatesFor lists the certificates of the listener for a host, a fitting one first.
// The engine has room for one certificate per host.
func (l *listenerState) certificatesFor(host string) []tlsEntry {
	var fits, others []tlsEntry
	for _, c := range l.certs {
		entry := tlsEntry{hosts: []string{host}, secret: c.secret, about: l.gateway.object}
		if c.leaf != nil && c.leaf.VerifyHostname(strings.Replace(host, "*.", "any.", 1)) == nil {
			fits = append(fits, entry)
		} else {
			others = append(others, entry)
		}
	}
	return append(fits, others...)
}

// defaultCertificate: the certificate of a listener for every name is also for the names
// nobody mentions, unless the installation has one for them.
func (t *translator) defaultCertificate(gateways []*gatewayState) {
	for _, gw := range gateways {
		if l := gw.byHost[1][anyHost]; l != nil && len(l.certs) > 0 {
			t.out.certs[defaultCertFolder] = l.certs[0].pair
			return
		}
	}
}

// checkGateway decides about the Gateway as a whole.
func (t *translator) checkGateway(gw *gatewayState) {
	spec := &gw.object.Spec
	for _, c := range t.gateways.classes {
		if c.Name == string(spec.GatewayClassName) && c.Spec.ParametersRef != nil {
			gw.refused.worse(string(gwapi.GatewayReasonInvalidParameters), "The GatewayClass has a parametersRef, which is not supported.")
		}
	}
	if spec.Infrastructure != nil && spec.Infrastructure.ParametersRef != nil {
		gw.refused.worse(string(gwapi.GatewayReasonInvalidParameters), "spec.infrastructure.parametersRef is not supported.")
	}
	if spec.TLS != nil && spec.TLS.Backend != nil {
		t.note(gw.object, "UnsupportedField", "spec.tls.backend is not supported: applications get no client certificate.")
	}
	if !slices.ContainsFunc(gw.listeners, func(l *listenerState) bool { return !l.refused.bad() }) {
		gw.refused.worse(string(gwapi.GatewayReasonListenersNotValid), "None of the listeners can be used. "+gw.listenerProblems())
	}
	for _, a := range spec.Addresses {
		kind := or(a.Type, gwapi.IPAddressType)
		ours := slices.ContainsFunc(t.gateways.addresses, func(have gwapi.GatewayStatusAddress) bool {
			return *have.Type == kind && (a.Value == "" || strings.EqualFold(a.Value, have.Value))
		})
		switch {
		case kind != gwapi.IPAddressType && kind != gwapi.HostnameAddressType:
			gw.refused.worse(string(gwapi.GatewayReasonUnsupportedAddress), fmt.Sprintf("Addresses of the type %s are not supported.", kind))
		case !ours && a.Value == "":
			gw.address.worse(string(gwapi.GatewayReasonAddressNotAssigned), fmt.Sprintf("This gateway has no address of the type %s.", kind))
		case !ours:
			gw.address.worse(string(gwapi.GatewayReasonAddressNotUsable), fmt.Sprintf("%s is not an address of this gateway. All Gateways share the same ones: leave spec.addresses out, or change the Service of the gateway.", a.Value))
		}
	}
	if len(spec.Addresses) > 0 && t.gateways.service.Name != "" {
		t.out.uses[serviceKey(t.gateways.service)] = true // its address can change
	}
}

// listenerProblems says which listeners are not accepted, and which are.
func (gw *gatewayState) listenerProblems() string {
	var bad, good []string
	for _, l := range gw.listeners {
		if l.refused.bad() {
			bad = append(bad, fmt.Sprintf("%s: %s", l.spec.Name, l.refused.message))
		} else {
			good = append(good, string(l.spec.Name))
		}
	}
	out := strings.Join(bad, " ")
	if len(good) > 0 {
		out += " Accepted: " + strings.Join(good, ", ") + "."
	}
	return out
}

// allowsNamespace reports whether routes of a namespace may attach.
func (t *translator) allowsNamespace(l *listenerState, namespace string) bool {
	from, selector := gwapi.NamespacesFromSame, (*meta.LabelSelector)(nil)
	if l.spec.AllowedRoutes != nil && l.spec.AllowedRoutes.Namespaces != nil {
		from, selector = or(l.spec.AllowedRoutes.Namespaces.From, from), l.spec.AllowedRoutes.Namespaces.Selector
	}
	switch from {
	case gwapi.NamespacesFromAll:
		return true
	case gwapi.NamespacesFromSame:
		return namespace == l.gateway.object.Namespace
	case gwapi.NamespacesFromSelector:
		if t.gateways.namespaces == nil {
			t.note(l.gateway.object, "NamespacesNotReadable", "The listener %s selects namespaces by label, but this installation may not read them. No route is let in that way.", l.spec.Name)
			return false
		}
		match, err := meta.LabelSelectorAsSelector(selector) // without a selector: nothing
		if err != nil {
			t.note(l.gateway.object, "InvalidSelector", "The listener %s: %v. No route is let in.", l.spec.Name, err)
			return false
		}
		have, exists := t.gateways.namespaces[namespace]
		return exists && match.Matches(have)
	}
	return false
}

// permits reports whether an object may point to one in another namespace: only when a
// ReferenceGrant there says so.
func (o *gatewayObjects) permits(fromKind, fromNamespace, toKind string, to types.NamespacedName) bool {
	if fromNamespace == to.Namespace {
		return true
	}
	for _, g := range o.grants {
		if g.Namespace != to.Namespace || g.DeletionTimestamp != nil {
			continue
		}
		from := slices.ContainsFunc(g.Spec.From, func(f gwapi.ReferenceGrantFrom) bool {
			return f.Group == gwGroup && string(f.Kind) == fromKind && string(f.Namespace) == fromNamespace
		})
		if from && slices.ContainsFunc(g.Spec.To, func(d gwapi.ReferenceGrantTo) bool {
			return d.Group == core.GroupName && string(d.Kind) == toKind && (d.Name == nil || *d.Name == "" || string(*d.Name) == to.Name)
		}) {
			return true
		}
	}
	return false
}

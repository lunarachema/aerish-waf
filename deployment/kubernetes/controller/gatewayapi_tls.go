package main

// BackendTLSPolicy: HTTPS from this gateway to the pods of a Service, with the authority and
// the name their certificate must have. A policy that cannot be followed closes the way to
// the Service: plain HTTP, or HTTPS without a check, is not what its owner asked for.

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/log"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
)

const (
	bundleKey = "ca.crt"
	bundleAge = 20 * time.Second // ConfigMaps are read one by one, nobody tells us when they change
)

type tlsPolicyState struct {
	object     *gwapi.BackendTLSPolicy
	refused    verdict // Accepted is false
	conflict   verdict // an older policy has a target of this one; the others are fine
	unresolved verdict
	authority  string // PEM; empty = the public authorities
}

// apply asks the engine to check the certificate of the pods.
func (p *tlsPolicyState) apply(o *engineOriginOptions) {
	yes := true
	o.TLSVerify, o.ServerName = &yes, string(p.object.Spec.Validation.Hostname)
	o.CAPem, o.CAOnly = p.authority, p.authority != ""
}

type tlsTarget struct {
	service types.NamespacedName
	port    string // name of a port; empty = all
}

func tlsTargets(p *gwapi.BackendTLSPolicy) []tlsTarget {
	var out []tlsTarget
	for _, ref := range p.Spec.TargetRefs {
		if ref.Group == core.GroupName && ref.Kind == "Service" {
			out = append(out, tlsTarget{types.NamespacedName{Namespace: p.Namespace, Name: string(ref.Name)}, string(or(ref.SectionName, ""))})
		}
	}
	return out
}

// checkTLSPolicies reads all policies once. The older one wins when two have a target.
func (t *translator) checkTLSPolicies() {
	t.tlsPolicies = map[tlsTarget]*tlsPolicyState{}
	policies := t.gateways.policies
	sort.SliceStable(policies, func(i, j int) bool { return older(policies[i], policies[j]) })
	for _, p := range policies {
		state := &tlsPolicyState{object: p}
		t.checkTLSPolicy(state)
		t.out.gateways.policies = append(t.out.gateways.policies, state)
		for _, target := range tlsTargets(p) {
			if first := t.tlsPolicies[target]; first != nil {
				state.conflict.worse(string(gwapi.PolicyReasonConflicted), fmt.Sprintf("The older BackendTLSPolicy %s already is for the Service %s.", first.object.Name, target.service.Name))
				continue
			}
			t.tlsPolicies[target] = state
		}
	}
}

// tlsPolicyFor returns the policy for a port of a Service, one that names the port first.
func (t *translator) tlsPolicyFor(service types.NamespacedName, port string) *tlsPolicyState {
	if p := t.tlsPolicies[tlsTarget{service, port}]; p != nil {
		return p
	}
	return t.tlsPolicies[tlsTarget{service, ""}]
}

func (t *translator) checkTLSPolicy(p *tlsPolicyState) {
	v := p.object.Spec.Validation
	invalid := string(gwapi.PolicyReasonInvalid)
	known := string(or(v.WellKnownCACertificates, ""))
	switch {
	case known != "" && len(v.CACertificateRefs) > 0:
		p.refused.worse(invalid, "caCertificateRefs and wellKnownCACertificates cannot be used together.")
	case known != "" && known != string(gwapi.WellKnownCACertificatesSystem):
		p.refused.worse(invalid, fmt.Sprintf("wellKnownCACertificates: %s is not supported, only System.", known))
	case known == "" && len(v.CACertificateRefs) == 0:
		p.refused.worse(invalid, "It names no authority: caCertificateRefs or wellKnownCACertificates is needed.")
	}
	if v.Hostname == "" {
		p.refused.worse(invalid, "validation.hostname is missing.")
	}
	// The engine compares one name. The same name again as subjectAltNames changes nothing.
	for _, name := range v.SubjectAltNames {
		if name.Type != gwapi.HostnameSubjectAltNameType || !strings.EqualFold(string(name.Hostname), string(v.Hostname)) {
			p.refused.worse(invalid, "subjectAltNames other than validation.hostname are not supported.")
		}
	}
	if len(p.object.Spec.Options) > 0 {
		t.note(p.object, "UnsupportedField", "spec.options has no effect.")
	}
	for _, ref := range v.CACertificateRefs {
		if ref.Group != core.GroupName || ref.Kind != "ConfigMap" {
			p.unresolved.worse(string(gwapi.BackendTLSPolicyReasonInvalidKind), fmt.Sprintf("%s %s is not a ConfigMap.", ref.Kind, ref.Name))
			continue
		}
		bundle, problem := readBundle(t.gateways.bundles[types.NamespacedName{Namespace: p.object.Namespace, Name: string(ref.Name)}])
		if problem != "" {
			p.unresolved.worse(string(gwapi.BackendTLSPolicyReasonInvalidCACertificateRef), fmt.Sprintf("The ConfigMap %s %s.", ref.Name, problem))
			continue
		}
		p.authority += bundle
	}
	if len(v.CACertificateRefs) > 0 && p.authority == "" {
		p.refused.worse(string(gwapi.BackendTLSPolicyReasonNoValidCACertificate), p.unresolved.message)
	}
}

// readBundle returns the certificates in a ConfigMap, without anything else that is in it.
func readBundle(c *core.ConfigMap) (bundle, problem string) {
	if c == nil {
		return "", "does not exist or cannot be read"
	}
	rest := []byte(c.Data[bundleKey])
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", "has a certificate in " + bundleKey + " that cannot be read"
		}
		bundle += string(pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes}))
	}
	if bundle == "" {
		return "", "has no certificate in " + bundleKey
	}
	return bundle, ""
}

// ---- Reading the ConfigMaps ----------------------------------------------------------------

type heldBundle struct {
	object *core.ConfigMap // nil = it does not exist
	at     time.Time
}

// readBundles reads the authorities of the policies whose Service one of our routes uses.
func (g *gateway) readBundles(ctx context.Context, o *gatewayObjects) {
	used := map[types.NamespacedName]bool{}
	use := func(namespace string, ref gwapi.BackendRef) {
		used[types.NamespacedName{Namespace: string(or(ref.Namespace, gwapi.Namespace(namespace))), Name: string(ref.Name)}] = true
	}
	for _, r := range o.http {
		for _, rule := range r.Spec.Rules {
			for _, b := range rule.BackendRefs {
				use(r.Namespace, b.BackendRef)
			}
		}
	}
	for _, r := range o.grpc {
		for _, rule := range r.Spec.Rules {
			for _, b := range rule.BackendRefs {
				use(r.Namespace, b.BackendRef)
			}
		}
	}
	// Other policies are the business of other gateways.
	o.policies = slices.DeleteFunc(o.policies, func(p *gwapi.BackendTLSPolicy) bool {
		return !slices.ContainsFunc(tlsTargets(p), func(target tlsTarget) bool { return used[target.service] })
	})
	held := map[types.NamespacedName]heldBundle{}
	o.bundles = map[types.NamespacedName]*core.ConfigMap{}
	for _, p := range o.policies {
		for _, ref := range p.Spec.Validation.CACertificateRefs {
			id := types.NamespacedName{Namespace: p.Namespace, Name: string(ref.Name)}
			if _, done := held[id]; done || ref.Kind != "ConfigMap" || ref.Group != core.GroupName {
				continue
			}
			held[id] = g.readBundleObject(ctx, id)
			o.bundles[id] = held[id].object
		}
	}
	g.bundles = held // forgets those nobody uses any more
}

func (g *gateway) readBundleObject(ctx context.Context, id types.NamespacedName) heldBundle {
	old, known := g.bundles[id]
	if known && time.Since(old.at) < bundleAge || g.direct == nil {
		return old
	}
	var c core.ConfigMap
	err := g.direct.Get(ctx, id, &c)
	switch {
	case err == nil:
		return heldBundle{&c, time.Now()}
	case apierrors.IsNotFound(err):
		return heldBundle{nil, time.Now()}
	}
	log.FromContext(ctx).Info("the certificates of an authority could not be read", "configmap", id.String(), "reason", err.Error())
	return heldBundle{old.object, time.Now()} // what was read before stays in use
}

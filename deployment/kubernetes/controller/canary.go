package main

// Canary releases as ingress-nginx knows them: a second Ingress for the same host and path,
// with the annotation canary, that gets a part of the visitors.
//
// The canary brings only its Service and how to talk to it. Sign-in, CORS, address lists and
// rewrites are those of the main Ingress. A canary that asks for a protection the main one
// does not have is not used: its pods would be open without it.

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	networking "k8s.io/api/networking/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	canaryTotal    = 100
	canaryTotalMax = 1000000
)

// canaryNames have the same meaning under both prefixes.
var canaryNames = map[string]bool{
	"canary": true, "canary-weight": true, "canary-weight-total": true, "canary-by-header": true,
	"canary-by-header-value": true, "canary-by-header-pattern": true, "canary-by-cookie": true,
}

// canaryAsk: the header decides first, then the cookie, then chance.
type canaryAsk struct {
	header        string
	value         string // empty = always and never
	pattern       string // when there is no value
	cookie        string
	weight, total int
}

// readCanary returns nil for an Ingress that is no canary.
func readCanary(found map[string]annotation, warn warnFunc) *canaryAsk {
	on, given := found["canary"]
	switch {
	case !given:
		if len(found) > 0 {
			warn("InvalidAnnotation", "The canary annotations count only together with canary: \"true\". This is a normal Ingress.")
		}
		return nil
	case strings.EqualFold(on.value, "false"):
		return nil
	case !strings.EqualFold(on.value, "true"):
		// A normal Ingress would give the new version to everybody.
		warn("InvalidAnnotation", "%s: %q is not true or false. This Ingress gets no visitors.", on.key, on.value)
		return &canaryAsk{total: canaryTotal}
	}
	c := &canaryAsk{total: canaryTotal, value: found["canary-by-header-value"].value, pattern: found["canary-by-header-pattern"].value}
	name := func(which string) string {
		a := found[which]
		if a.value != "" && !headerName.MatchString(a.value) {
			warn("InvalidAnnotation", "%s: %q is not a name. It is not used.", a.key, a.value)
			return ""
		}
		return a.value
	}
	number := func(which string, min, max, otherwise int) int {
		a, given := found[which]
		if !given {
			return otherwise
		}
		n, err := strconv.Atoi(a.value)
		if err != nil || n < min || n > max {
			warn("InvalidAnnotation", "%s: %q is not a whole number from %d to %d. %d is used.", a.key, a.value, min, max, otherwise)
			return otherwise
		}
		return n
	}
	c.header, c.cookie = name("canary-by-header"), name("canary-by-cookie")
	c.total = number("canary-weight-total", canaryTotal, canaryTotalMax, canaryTotal)
	c.weight = number("canary-weight", 0, c.total, 0)
	if c.header == "" && (c.value != "" || c.pattern != "") {
		warn("InvalidAnnotation", "canary-by-header-value and canary-by-header-pattern count only together with canary-by-header.")
	}
	if c.header != "" && c.value == "" && c.pattern != "" {
		if _, err := regexp.Compile(c.pattern); err != nil {
			warn("InvalidAnnotation", "%s: the expression does not work (%v). Look-ahead and back-references are not supported. The header is not used.", found["canary-by-header-pattern"].key, err)
			c.header = ""
		}
	}
	return c
}

// canaryRule sends the requests that fit to the canary, or to the main one.
type canaryRule struct {
	when   engineCondition
	canary bool
}

func (c *canaryAsk) rules() []canaryRule {
	var out []canaryRule
	header := func(m engineMatch, canary bool) {
		m.Name = c.header
		out = append(out, canaryRule{engineCondition{Headers: []engineMatch{m}}, canary})
	}
	switch {
	case c.header == "":
	case c.value != "":
		header(engineMatch{Match: "exact", Value: c.value}, true)
	case c.pattern != "":
		// nginx looks for the expression anywhere in the value, the engine wants all of it.
		header(engineMatch{Match: "regex", Value: ".*(?:" + c.pattern + ").*"}, true)
	default:
		header(engineMatch{Match: "exact", Value: "always"}, true)
		header(engineMatch{Match: "exact", Value: "never"}, false)
	}
	if c.cookie != "" {
		for _, v := range []string{"always", "never"} {
			out = append(out, canaryRule{engineCondition{Cookies: []engineMatch{{Name: c.cookie, Match: "exact", Value: v}}}, v == "always"})
		}
	}
	for c.weight == 0 && len(out) > 0 && !out[len(out)-1].canary {
		out = out[:len(out)-1] // the main route does the same
	}
	return out
}

// addCanaries adds them to the routes of the main Ingresses, which are all known by now.
func (t *translator) addCanaries() {
	taken := map[string]*networking.Ingress{} // host and path -> the canary that has it
	for _, ing := range t.ingresses {
		if t.sources[ing].opt.canary != nil {
			t.addCanary(ing, taken)
			t.tellCanaryPolicies(ing)
		}
	}
}

// writtenPath is a path as its owner wrote it, before a rewrite made an expression of it.
func writtenPath(p networking.HTTPIngressPath) string {
	if p.PathType != nil && *p.PathType == networking.PathTypeExact {
		return "exact " + p.Path
	}
	return "prefix " + strings.TrimRight(p.Path, "/") + "/"
}

func (t *translator) addCanary(ing *networking.Ingress, taken map[string]*networking.Ingress) {
	if t.sources[ing].opt.refuse != "" {
		return // the event of the annotation says why
	}
	if len(ing.Spec.Rules) == 0 {
		t.note(ing, "CanaryNotUsed", "A canary needs rules with the host and path of the main Ingress. A default backend alone cannot be shared.")
	}
	for _, rule := range ing.Spec.Rules {
		if rule.HTTP == nil {
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(rule.Host, "."))
		if host == "" {
			host = anyHost
		}
		for _, p := range rule.HTTP.Paths {
			written := writtenPath(p)
			main := t.mainOf(host, ing.Namespace, written)
			if main == nil {
				t.note(ing, "CanaryWithoutMain", "There is no other Ingress in this namespace with the host %s and the path %s of the same type. This canary gets no visitors there.", host, p.Path)
				continue
			}
			key := host + " " + written
			if first := taken[key]; first != nil {
				if first != ing {
					t.note(ing, "PathTaken", "%s%s already has the canary %s. A path can have only one, so this one is not used.", host, p.Path, first.Name)
				}
				continue
			}
			taken[key] = ing
			t.shareWithCanary(host, main, ing, written, &p.Backend)
		}
	}
}

// mainOf finds the Ingress that serves this path of the host.
func (t *translator) mainOf(host, ns, written string) *networking.Ingress {
	if plan := t.hosts[host]; plan != nil {
		for _, r := range plan.routes {
			if ing, ok := r.from.(*networking.Ingress); ok && r.written == written && ing.Namespace == ns {
				return ing
			}
		}
	}
	return nil
}

func (t *translator) shareWithCanary(host string, main, ing *networking.Ingress, written string, b *networking.IngressBackend) {
	mainOpt, opt := t.sources[main].opt, t.sources[ing].opt
	if mainOpt.refuse != "" {
		t.note(ing, "CanaryNotUsed", "The main Ingress %s is not served, so its canary is not either.", main.Name)
		return
	}
	// How to reach the pods is up to the canary, with the main one as the default.
	how := ingressOptions{
		scheme: opt.scheme, grpc: opt.grpc, verify: opt.verify || mainOpt.verify, serverName: opt.serverName,
		connectTimeout: mainOpt.connectTimeout, timeout: mainOpt.timeout,
	}
	if how.scheme == "" && b.Service != nil {
		if _, _, said := t.appProtocol(ing.Namespace, b.Service); !said {
			how.scheme, how.grpc = mainOpt.scheme, mainOpt.grpc
		}
	}
	if how.serverName == "" {
		how.serverName = mainOpt.serverName
	}
	to := t.route(&hostSource{object: ing, opt: how}, "prefix", "/", b)
	if len(to.Origins) == 0 {
		t.note(ing, "CanaryNotReady", "The canary has no pod that is ready. The main Ingress %s gets all visitors until it has one.", main.Name)
		return
	}
	hosts := []string{host}
	if rules := t.rules(main); len(rules) > 0 && rules[0].host == host {
		for _, alias := range mainOpt.aliases { // they have the paths of the first host
			hosts = append(hosts, strings.ToLower(alias))
		}
	}
	for _, h := range hosts {
		plan := t.hosts[h]
		if plan == nil {
			continue
		}
		i := slices.IndexFunc(plan.routes, func(r engineRoute) bool { return r.from == client.Object(main) && r.written == written })
		if i >= 0 && t.canaryIsProtected(ing, plan.routes[i]) {
			t.splitRoute(plan, i, ing, to)
		}
	}
}

// canaryIsProtected reports whether the main route has every kind of protection that the
// canary asks for. What exactly it says is up to the main one.
func (t *translator) canaryIsProtected(ing *networking.Ingress, main engineRoute) bool {
	opt := t.sources[ing].opt
	signIn := opt.auth != nil || slices.ContainsFunc(t.byObject[ing], func(p *WafPolicy) bool { return p.Spec.Auth != nil })
	missing := ""
	switch {
	case signIn && main.Auth == nil && !challengePath.MatchString(main.Path):
		missing = "a sign-in"
	case len(opt.allowIPs) > 0 && len(main.AllowIPs) == 0:
		missing = "a list of allowed addresses"
	case len(opt.blockIPs) > 0 && len(main.BlockIPs) == 0:
		missing = "a list of blocked addresses"
	default:
		return true
	}
	t.note(ing, "CanaryNotUsed", "This canary asks for %s, but the main Ingress %s has none, and that is the one that counts. Its pods would be open, so it gets no visitors.", missing, main.from.GetName())
	return false
}

// splitRoute puts the rules of the canary before the main route i and shares out the rest.
func (t *translator) splitRoute(plan *hostPlan, i int, ing *networking.Ingress, to engineRoute) {
	c := t.sources[ing].opt.canary
	rules := c.rules()
	for k, rule := range rules {
		r := plan.routes[i] // with all of its protection
		r.When, r.written = bothConditions(r.When, rule.when), ""
		r.first[3] += len(rules) - k
		if rule.canary {
			r.Origins, r.OriginOptions, r.GRPC = to.Origins, to.OriginOptions, to.GRPC // sticky as the main one
		}
		plan.routes = append(plan.routes, r)
	}
	main := &plan.routes[i]
	switch {
	case c.weight == 0:
	case main.GRPC != to.GRPC:
		t.note(ing, "CanaryNotUsed", "canary-weight: %s%s cannot be shared by chance, because only one of the two Ingresses speaks gRPC there. Header and cookie still work.", plan.name, main.Path)
	default:
		main.Backends = []engineBackend{
			{Weight: c.total - c.weight, Origins: main.Origins, OriginOptions: main.OriginOptions},
			{Weight: c.weight, Origins: to.Origins, OriginOptions: to.OriginOptions},
		}
		main.Origins = nil
	}
}

// bothConditions: the main route may have a condition of its own.
func bothConditions(main *engineCondition, more engineCondition) *engineCondition {
	if main == nil {
		return &more
	}
	out := *main
	out.Headers = slices.Concat(main.Headers, more.Headers)
	out.Cookies = slices.Concat(main.Cookies, more.Cookies)
	return &out
}

// tellCanaryPolicies: a policy that is only for canaries would seem to be in use.
func (t *translator) tellCanaryPolicies(ing *networking.Ingress) {
	for _, p := range t.byObject[ing] {
		main := slices.ContainsFunc(p.Spec.TargetRefs, func(ref TargetRef) bool {
			return !slices.ContainsFunc(t.ingresses, func(i *networking.Ingress) bool {
				return ref.Kind == "Ingress" && i.Namespace == p.Namespace && i.Name == ref.Name && t.sources[i].opt.canary != nil
			})
		})
		if !main {
			t.policyProblem(p, "NothingToProtect", fmt.Sprintf("The Ingress %s is a canary, which has the protection of its main Ingress. Name that one in targetRefs.", ing.Name))
		}
	}
}

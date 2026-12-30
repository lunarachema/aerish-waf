package main

// From the objects in the cluster to the list of sites the engine reads. Nothing here
// talks to the cluster: the same snapshot always gives the same result, on every gateway pod.
//
// When two Ingresses want the same thing, the older one gets it, and the younger one is
// told so in an event. Settings for a whole host count only from the namespace that had
// the host first, so nobody can switch the protection of another team's site off.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	discovery "k8s.io/api/discovery/v1"
	networking "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	anyHost         = "*"
	acmePathPrefix  = "/.well-known/acme-challenge/"
	maxSitesPerFile = 10000
)

type snapshot struct {
	ingresses []*networking.Ingress // only those of our class
	policies  []*WafPolicy
	services  map[types.NamespacedName]*core.Service
	slices    map[types.NamespacedName][]*discovery.EndpointSlice // by Service
	secrets   map[types.NamespacedName]*core.Secret
	access    accessObjects  // access.go
	gateways  gatewayObjects // gatewayapi.go
}

type options struct {
	defaults       map[string]any // settings of every host that does not say otherwise
	crossNamespace bool           // several namespaces may share a host
	externalNames  bool           // Services of type ExternalName may be used
	now            time.Time
}

// note is something the owner of an object should know. It becomes a Warning event.
type note struct {
	about   client.Object
	reason  string
	message string
}

type certificate struct{ chain, key []byte }

type translation struct {
	sites    []map[string]any
	certs    map[string]certificate // by folder of the engine
	notes    []note
	policies map[types.NamespacedName]string // problem of a policy, "" = in use
	owners   map[string]client.Object        // host -> the Ingress or route that owns it
	byPolicy map[string][]*WafPolicy         // host -> policies that shape it
	uses     map[string]bool                 // Services and Secrets this depends on
	gateways gatewayResult                   // for the status of the Gateway API objects (gatewayapi.go)
}

func serviceKey(n types.NamespacedName) string { return "service/" + n.String() }
func secretKey(n types.NamespacedName) string  { return "secret/" + n.String() }

// hostSource is an object that says what happens with a host: an Ingress, or a route of the
// Gateway API.
type hostSource struct {
	object client.Object
	wide   bool           // the object names the host only through a wider name
	opt    ingressOptions // from the annotations
	tls    []tlsEntry
}

type tlsEntry struct {
	hosts  []string // empty = every host of the source
	secret types.NamespacedName
	about  client.Object // who hears about a problem; nil = the source
}

type hostPlan struct {
	name    string
	routes  []engineRoute
	seen    map[string]*hostSource // by routeKey
	sources []*hostSource          // oldest first; the Ingresses before the Gateway API
	backup  *engineRoute           // spec.defaultBackend
}

type translator struct {
	snapshot
	options
	out      translation
	sources  map[*networking.Ingress]*hostSource
	hosts    map[string]*hostPlan
	owner    map[string]*hostSource         // by host
	byObject map[client.Object][]*WafPolicy // the policies of an Ingress, route or Gateway
	noted    map[string]bool
	signIns  map[client.Object]*engineAuth // of an Ingress or a policy (access.go)

	tlsPolicies map[tlsTarget]*tlsPolicyState // gatewayapi_tls.go
}

func translate(s snapshot, o options) translation {
	t := &translator{
		snapshot: s, options: o, noted: map[string]bool{}, signIns: map[client.Object]*engineAuth{},
		sources: map[*networking.Ingress]*hostSource{}, hosts: map[string]*hostPlan{}, owner: map[string]*hostSource{},
		out: translation{
			certs: map[string]certificate{}, policies: map[types.NamespacedName]string{}, owners: map[string]client.Object{},
			byPolicy: map[string][]*WafPolicy{}, uses: map[string]bool{},
		},
	}
	sort.SliceStable(t.ingresses, func(i, j int) bool { return older(t.ingresses[i], t.ingresses[j]) })
	sort.SliceStable(t.snapshot.policies, func(i, j int) bool { return older(t.snapshot.policies[i], t.snapshot.policies[j]) })
	for _, ing := range t.ingresses {
		opt := readAnnotations(ing.Annotations, func(reason, format string, args ...any) { t.note(ing, reason, format, args...) })
		src := &hostSource{object: ing, opt: opt}
		for _, entry := range ing.Spec.TLS {
			src.tls = append(src.tls, tlsEntry{hosts: entry.Hosts, secret: types.NamespacedName{Namespace: ing.Namespace, Name: entry.SecretName}})
		}
		t.sources[ing] = src
	}
	t.byObject = t.findPolicies()
	t.findOwners()
	for _, ing := range t.ingresses {
		t.addIngress(ing)
	}
	t.addCanaries()
	t.addGateways()
	names := make([]string, 0, len(t.hosts))
	for name := range t.hosts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if len(t.out.sites) == maxSitesPerFile {
			t.note(t.out.owners[name], "TooManyHosts", "There are more than %d hosts. %s is not served.", maxSitesPerFile, name)
			continue
		}
		t.out.sites = append(t.out.sites, t.site(t.hosts[name]))
	}
	return t.out
}

func older(a, b client.Object) bool {
	x, y := a.GetCreationTimestamp(), b.GetCreationTimestamp()
	if !x.Equal(&y) {
		return x.Before(&y)
	}
	if a.GetNamespace() != b.GetNamespace() {
		return a.GetNamespace() < b.GetNamespace()
	}
	return a.GetName() < b.GetName()
}

// kindOf: objects from the cache do not know their own kind.
func kindOf(o client.Object) string {
	switch o.(type) {
	case *networking.Ingress:
		return "Ingress"
	case *WafPolicy:
		return "WafPolicy"
	}
	return gatewayKind(o)
}

func nameOf(o client.Object) string { return o.GetNamespace() + "/" + o.GetName() }

func (t *translator) note(about client.Object, reason, format string, args ...any) {
	message := fmt.Sprintf(format, args...)
	if key := fmt.Sprintf("%T|%s|%s", about, nameOf(about), message); !t.noted[key] {
		t.noted[key] = true
		t.out.notes = append(t.out.notes, note{about, reason, message})
	}
}

// ---- Hosts and paths ---------------------------------------------------------------------

type hostRule struct {
	host  string
	paths []networking.HTTPIngressPath
}

// rules lists the hosts of an Ingress with their paths, aliases included. An Ingress with
// only a default backend is a rule for every host.
func (t *translator) rules(ing *networking.Ingress) []hostRule {
	opt := t.sources[ing].opt
	if opt.canary != nil {
		return nil
	}
	var out []hostRule
	named := false
	for _, r := range ing.Spec.Rules {
		rule := hostRule{host: strings.ToLower(strings.TrimSuffix(r.Host, "."))}
		if rule.host == "" {
			rule.host = anyHost
		}
		if r.HTTP != nil {
			rule.paths = r.HTTP.Paths
		}
		named = named || rule.host != anyHost
		out = append(out, rule)
	}
	if len(out) == 0 && ing.Spec.DefaultBackend != nil {
		return []hostRule{{host: anyHost}}
	}
	if named {
		for _, alias := range opt.aliases {
			alias = strings.ToLower(alias)
			if strings.ContainsAny(alias, "*~:/") {
				t.note(ing, "InvalidAnnotation", "server-alias: %q is not a host name. It is not used.", alias)
				continue
			}
			first := out[0]
			out = append(out, hostRule{alias, first.paths})
		}
	}
	return out
}

func onlyACME(paths []networking.HTTPIngressPath) bool {
	for _, p := range paths {
		if !strings.HasPrefix(p.Path, acmePathPrefix) {
			return false
		}
	}
	return len(paths) > 0
}

// findOwners: the oldest Ingress of a host owns it. The short-lived ones that cert-manager
// makes for a validation do not count.
func (t *translator) findOwners() {
	for _, temporary := range []bool{false, true} {
		for _, ing := range t.ingresses {
			for _, rule := range t.rules(ing) {
				if onlyACME(rule.paths) == temporary {
					t.own(rule.host, t.sources[ing])
				}
			}
		}
	}
}

// own makes src the owner of a host that has none yet.
func (t *translator) own(host string, src *hostSource) {
	if t.owner[host] == nil {
		t.owner[host], t.out.owners[host] = src, src.object
	}
}

// plan returns the plan of a host for one of its sources. nil: the host belongs to another
// namespace and is not shared; the owner of src has been told.
func (t *translator) plan(host string, src *hostSource) *hostPlan {
	t.own(host, src)
	if owner := t.owner[host].object; !t.crossNamespace && owner.GetNamespace() != src.object.GetNamespace() {
		t.note(src.object, "HostTaken", "%s belongs to the %s %s in another namespace. Nothing of it is used here.", host, kindOf(owner), nameOf(owner))
		return nil
	}
	plan := t.hosts[host]
	if plan == nil {
		plan = &hostPlan{name: host, seen: map[string]*hostSource{}}
		t.hosts[host] = plan
	}
	if len(plan.sources) == 0 || plan.sources[len(plan.sources)-1] != src {
		plan.sources = append(plan.sources, src)
	}
	return plan
}

// add puts a route into the plan, unless the same requests already have one.
func (t *translator) add(plan *hostPlan, src *hostSource, r engineRoute, written string) bool {
	key := routeKey(r)
	if first := plan.seen[key]; first != nil {
		if first != src {
			t.note(src.object, "PathTaken", "%s%s is already served by the %s %s. This one is not used.", plan.name, written, kindOf(first.object), nameOf(first.object))
		}
		return false
	}
	plan.seen[key] = src
	r.from, r.seq = src.object, len(plan.routes)
	t.protect(src, &r)
	plan.routes = append(plan.routes, r)
	return true
}

// routeKey is the same for two routes that match the same requests.
func routeKey(r engineRoute) string {
	key := r.Match + " " + r.Path
	if r.When != nil {
		when, _ := json.Marshal(r.When)
		key += " " + string(when)
	}
	return key
}

func (t *translator) addIngress(ing *networking.Ingress) {
	src := t.sources[ing]
	for _, rule := range t.rules(ing) {
		plan := t.plan(rule.host, src)
		if plan == nil {
			continue
		}
		for _, p := range rule.paths {
			t.addPath(plan, src, p)
		}
		if b := ing.Spec.DefaultBackend; b != nil && plan.backup == nil {
			r := t.route(src, "prefix", "/", b)
			t.protect(src, &r)
			plan.backup = &r
		}
	}
}

var regexSigns = regexp.MustCompile(`[\\^$*+?()\[\]{}|]`)

func (t *translator) addPath(plan *hostPlan, src *hostSource, p networking.HTTPIngressPath) {
	ing, opt := src.object, src.opt
	p.Path = strings.TrimSpace(p.Path) // as the engine does, so that both read the same expression
	kind := "prefix"
	if p.PathType != nil && *p.PathType == networking.PathTypeExact {
		kind = "exact"
	}
	path := p.Path
	if path == "" {
		path = "/"
	}
	if kind == "prefix" {
		if path = strings.TrimRight(path, "/"); path == "" {
			path = "/"
		}
	}
	rank := len(path)
	rewrite := opt.rewrite
	switch {
	case kind == "exact" && rewrite != "":
		// Only one path matches, so the rewrite has nothing to refer to but the groups of nobody.
		kind, path = "regex", regexp.QuoteMeta(path)+"$"
	case kind == "prefix" && (opt.regex || rewrite != ""):
		if opt.regex || regexSigns.MatchString(path) {
			// As in ingress-nginx: from the start of the path, upper and lower case are the same.
			kind, path = "regex", "(?i)"+p.Path
			if _, err := regexp.Compile(path); err != nil {
				result := "The path is not served."
				start := literalStart(p.Path)
				if len(start) > 1 {
					// A wider path would get its visitors otherwise, maybe one without a sign-in.
					result = "Paths that begin with " + start + " are answered with 503."
					r := engineRoute{Match: "regex", Path: "(?i)" + regexp.QuoteMeta(start), Origins: []engineOrigin{}, AllowIPs: opt.allowIPs, BlockIPs: opt.blockIPs, rank: len(start)}
					r.OriginOptions = engineOriginOptions{HostHeader: "site"}
					t.add(plan, src, r, p.Path)
				}
				t.note(ing, "InvalidPath", "The expression %s does not work (%v). Look-ahead and back-references are not supported. %s", p.Path, err, result)
				return
			}
		} else {
			kind, path = "regex", strings.TrimSuffix(regexp.QuoteMeta(path), "/")+"(?:/|$)"
		}
	}
	r := t.route(src, kind, path, &p.Backend)
	r.rank, r.written = rank, writtenPath(p)
	if kind == "regex" {
		r.Rewrite = rewrite
	}
	if opt.replacePrefix != nil {
		if kind == "prefix" {
			r.ReplacePrefix = opt.replacePrefix
		} else {
			t.note(ing, "InvalidAnnotation", "%sreplace-prefix works only for paths of the type Prefix. %s is sent unchanged.", ownPrefix, p.Path)
		}
	}
	t.add(plan, src, r, p.Path)
}

func (t *translator) route(src *hostSource, kind, path string, b *networking.IngressBackend) engineRoute {
	ing, opt := src.object, src.opt
	r := engineRoute{Match: kind, Path: path, Origins: []engineOrigin{}, AllowIPs: opt.allowIPs, BlockIPs: opt.blockIPs, from: ing}
	r.OriginOptions = engineOriginOptions{HostHeader: "site", ConnectTimeout: opt.connectTimeout, ResponseTimeout: opt.timeout}
	if opt.refuse != "" {
		return r // 503; the reason is in the event of the annotation
	}
	if b.Service == nil {
		t.note(ing, "InvalidBackend", "Only a Service can be the backend of %s.", path)
		return r
	}
	scheme, grpc := opt.scheme, opt.grpc
	if scheme == "" {
		scheme, grpc, _ = t.appProtocol(ing.GetNamespace(), b.Service)
	}
	r.GRPC, r.Sticky = grpc, opt.sticky
	r.Origins, _ = t.origins(ing, types.NamespacedName{Namespace: ing.GetNamespace(), Name: b.Service.Name}, b.Service.Port, scheme)
	if scheme == "https" || scheme == "h2" {
		verify := opt.verify
		r.OriginOptions.TLSVerify = &verify
		r.OriginOptions.ServerName = opt.serverName
		if r.OriginOptions.ServerName == "" {
			r.OriginOptions.ServerName = b.Service.Name + "." + ing.GetNamespace() + ".svc"
		}
	}
	return r
}

// ---- Services ----------------------------------------------------------------------------

// appProtocol is how the pods want to be spoken to, as far as the Service says so.
func (t *translator) appProtocol(ns string, b *networking.IngressServiceBackend) (scheme string, grpc, said bool) {
	svc := t.services[types.NamespacedName{Namespace: ns, Name: b.Name}]
	if svc == nil {
		return "http", false, false
	}
	for _, p := range svc.Spec.Ports {
		if p.AppProtocol == nil || b.Port.Name != "" && p.Name != b.Port.Name || b.Port.Name == "" && p.Port != b.Port.Number {
			continue
		}
		switch strings.ToLower(*p.AppProtocol) {
		case "https", "kubernetes.io/wss":
			return "https", false, true
		case "h2c", "kubernetes.io/h2c":
			return "h2c", false, true
		case "grpc":
			return "h2c", true, true
		case "grpcs":
			return "h2", true, true
		case "http", "kubernetes.io/ws":
			return "http", false, true
		}
	}
	return "http", false, false
}

// origins are the pods behind a port of a Service. known: the Service and the port exist,
// and may be used; there can still be no pod that is ready.
func (t *translator) origins(ing client.Object, id types.NamespacedName, wantedPort networking.ServiceBackendPort, scheme string) (list []engineOrigin, known bool) {
	none := []engineOrigin{}
	t.out.uses[serviceKey(id)] = true
	svc := t.services[id]
	if svc == nil {
		t.note(ing, "ServiceNotFound", "The Service %s does not exist.", id.Name)
		return none, false
	}
	wanted := wantedPort.Name
	if wanted == "" {
		wanted = strconv.Itoa(int(wantedPort.Number))
	}
	if svc.Spec.Type == core.ServiceTypeExternalName {
		return t.externalName(ing, svc, wantedPort, scheme)
	}
	var port *core.ServicePort
	for i, p := range svc.Spec.Ports {
		if wantedPort.Name != "" && p.Name == wantedPort.Name || wantedPort.Name == "" && p.Port == wantedPort.Number {
			port = &svc.Spec.Ports[i]
			break
		}
	}
	if port == nil {
		t.note(ing, "ServicePortNotFound", "The Service %s has no port %s.", id.Name, wanted)
		return none, false
	}
	ready, leaving := map[engineOrigin]bool{}, map[engineOrigin]bool{}
	for _, slice := range t.slices[id] {
		if slice.AddressType == discovery.AddressTypeFQDN {
			continue
		}
		number := slicePort(slice, port.Name)
		if number == 0 {
			continue
		}
		for _, e := range slice.Endpoints {
			c := e.Conditions
			for _, addr := range e.Addresses {
				o := engineOrigin{scheme, addr, strconv.Itoa(int(number))}
				switch {
				case c.Ready == nil || *c.Ready:
					ready[o] = true
				case c.Serving != nil && *c.Serving && c.Terminating != nil && *c.Terminating:
					leaving[o] = true
				}
			}
		}
	}
	if len(ready) == 0 {
		ready = leaving // better a pod that is shutting down than nobody
	}
	out := make([]engineOrigin, 0, len(ready))
	for o := range ready {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host+" "+out[i].Port < out[j].Host+" "+out[j].Port })
	return out, true
}

func slicePort(slice *discovery.EndpointSlice, name string) int32 {
	for _, p := range slice.Ports {
		if p.Port != nil && (p.Name == nil && name == "" || p.Name != nil && *p.Name == name) {
			return *p.Port
		}
	}
	return 0
}

// externalName: whoever may create a Service could point it at the gateway itself, whose
// control port trusts its own machine.
func (t *translator) externalName(ing client.Object, svc *core.Service, wantedPort networking.ServiceBackendPort, scheme string) ([]engineOrigin, bool) {
	host := strings.ToLower(strings.TrimSuffix(svc.Spec.ExternalName, "."))
	ip := net.ParseIP(host)
	port := wantedPort.Number
	for _, p := range svc.Spec.Ports {
		if p.Name != "" && p.Name == wantedPort.Name {
			port = p.Port
		}
	}
	switch {
	case !t.externalNames:
		t.note(ing, "ExternalNameNotAllowed", "The Service %s is of the type ExternalName, which this installation does not allow (allowExternalName).", svc.Name)
	case host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || ip != nil && (ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()):
		t.note(ing, "ExternalNameNotAllowed", "The Service %s points to %q, which is not allowed.", svc.Name, svc.Spec.ExternalName)
	case port == 0:
		t.note(ing, "ServicePortNotFound", "The Service %s has no port %s.", svc.Name, wantedPort.Name)
	default:
		return []engineOrigin{{scheme, host, strconv.Itoa(int(port))}}, true
	}
	return []engineOrigin{}, false
}

// ---- One host ------------------------------------------------------------------------------

// structural fields of a site come from the Ingress, never from settings.
var structural = []string{"id", "domain", "aliases", "origins", "origin_options", "routes", "tls", "wildcard_deep"}

// withoutStructural takes them out of settings and says which there were. Whether a pod is ready
// is the business of Kubernetes, so health_check has only what to do with one that answers with errors.
func withoutStructural(settings map[string]any) (dropped []string) {
	for _, key := range structural {
		if _, given := settings[key]; given {
			delete(settings, key)
			dropped = append(dropped, key)
		}
	}
	value, given := settings["health_check"]
	if !given {
		return dropped
	}
	delete(settings, "health_check")
	check, readable := value.(map[string]any)
	if !readable {
		return append(dropped, "health_check")
	}
	if eject, given := check["eject_errors"]; given {
		settings["health_check"] = map[string]any{"eject_errors": eject}
		delete(check, "eject_errors")
	}
	for _, key := range slices.Sorted(maps.Keys(check)) {
		dropped = append(dropped, "health_check."+key)
	}
	return dropped
}

func (t *translator) site(plan *hostPlan) map[string]any {
	owner := t.owner[plan.name].object
	settings, setBy := map[string]any{}, map[string]string{}
	take := func(from map[string]any, by string, late func(key, first string)) {
		for key, value := range from {
			if first, taken := setBy[key]; taken {
				if late != nil && first != by && !sameJSON(settings[key], value) {
					late(key, first)
				}
				continue
			}
			settings[key], setBy[key] = value, by
		}
	}
	var redirect *bool
	for _, src := range plan.sources {
		ing, opt := src.object, src.opt
		if ing.GetNamespace() != owner.GetNamespace() {
			if !src.wide && (len(opt.settings) > 0 || len(t.byObject[ing]) > 0) {
				t.note(ing, "SettingsNotUsed", "%s belongs to the %s %s in another namespace. Only paths are taken from this one, not its protection settings.", plan.name, kindOf(owner), nameOf(owner))
			}
			continue
		}
		for _, p := range t.byObject[ing] {
			take(policySettings(p), "the WafPolicy "+p.Name, func(key, first string) {
				if src.wide {
					return // made for many hosts, so a closer one may well say otherwise
				}
				t.note(p, "SettingTaken", "%s: %s already sets %s. The value here is not used.", plan.name, first, key)
			})
			t.out.byPolicy[plan.name] = append(t.out.byPolicy[plan.name], p)
		}
		take(opt.settings, "the "+kindOf(ing)+" "+ing.GetName(), func(key, first string) {
			if src.wide {
				return
			}
			t.note(ing, "SettingTaken", "%s: %s already sets %s. The annotation here is not used.", plan.name, first, key)
		})
		if redirect == nil {
			if redirect = opt.redirect; opt.forceTLS {
				yes := true
				redirect = &yes
			}
		}
	}
	t.gatewaySettings(plan, func(p *WafPolicy, values map[string]any) {
		take(values, "the WafPolicy "+p.Name, nil)
	})
	take(t.defaults, "the defaults", nil)
	hasCert := t.certificate(plan, owner)
	if redirect == nil {
		// The Gateway API has a filter for it, and listeners that are for plain HTTP only.
		on := hasCert && !fromGatewayAPI(owner)
		redirect = &on
	}
	take(map[string]any{"mode": "monitor", "policy": "standard", "redirect": *redirect}, "the defaults", nil)

	if plan.backup != nil && plan.seen["prefix /"] == nil {
		plan.routes = append(plan.routes, *plan.backup)
	}
	if len(plan.routes) == 0 {
		// The engine refuses a host that leads nowhere and goes on with the paths from before.
		plan.routes = []engineRoute{{Match: "regex", Path: noPath, Origins: []engineOrigin{}}}
	}
	sortRoutes(plan.routes)
	t.checkAuthHost(plan)
	settings["domain"] = plan.name
	settings["tls"] = map[bool]string{true: "custom", false: "off"}[hasCert]
	settings["routes"] = plan.routes
	if strings.HasPrefix(plan.name, "*.") && fromGatewayAPI(owner) {
		settings["wildcard_deep"] = true // "*.a.test" is also for "x.y.a.test"
	}
	return settings
}

// sortRoutes puts the most specific one first, because the engine takes the first match.
func sortRoutes(routes []engineRoute) {
	kinds := map[string]int{"exact": 0, "prefix": 1, "regex": 1}
	sort.SliceStable(routes, func(i, j int) bool {
		a, b := routes[i], routes[j]
		if a.distance != b.distance {
			return a.distance < b.distance
		}
		if kinds[a.Match] != kinds[b.Match] {
			return kinds[a.Match] < kinds[b.Match]
		}
		if a.rank != b.rank {
			return a.rank > b.rank
		}
		if x, y := a.Match+a.Path, b.Match+b.Path; x != y {
			return x < y
		}
		if a.first != b.first {
			return slices.Compare(a.first[:], b.first[:]) > 0
		}
		return a.seq < b.seq
	})
}

// policySettings returns the settings of a policy that can be read; findPolicies tells about
// the others.
func policySettings(p *WafPolicy) map[string]any {
	values := map[string]any{}
	if len(p.Spec.Settings.Raw) > 0 {
		_ = json.Unmarshal(p.Spec.Settings.Raw, &values)
	}
	withoutStructural(values)
	return values
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func (t *translator) findPolicies() map[client.Object][]*WafPolicy {
	targets := t.policyTargets()
	out := map[client.Object][]*WafPolicy{}
	for _, p := range t.snapshot.policies {
		id := client.ObjectKeyFromObject(p)
		var values map[string]any
		unreadable := ""
		if raw := p.Spec.Settings.Raw; len(raw) > 0 {
			if err := json.Unmarshal(raw, &values); err != nil {
				unreadable = "The settings cannot be read: " + err.Error() // but its sign-in counts
			}
			if dropped := withoutStructural(values); len(dropped) > 0 {
				t.note(p, "UnsupportedField", "These settings have no effect in a WafPolicy, because the Ingress or route decides them: %s.", strings.Join(dropped, ", "))
			}
		}
		var missing []string
		found := 0
		for _, ref := range p.Spec.TargetRefs {
			ing := ref.target(p, targets)
			if ing == nil {
				missing = append(missing, ref.Kind+" "+ref.Name)
				continue
			}
			out[ing] = append(out[ing], p)
			found++
		}
		switch {
		case unreadable != "":
			t.out.policies[id] = unreadable
		case len(p.Spec.TargetRefs) == 0:
			t.out.policies[id] = "There is no targetRefs, so this policy is for nothing."
		case len(missing) > 0:
			t.out.policies[id] = "Not found in this namespace, not of our class, or of another group: " + strings.Join(missing, ", ")
		default:
			t.out.policies[id] = ""
		}
	}
	return out
}

// ---- Certificates ---------------------------------------------------------------------------

// certFolder is where the engine looks for the certificate of a host.
func certFolder(host string) string {
	if rest, ok := strings.CutPrefix(host, "*."); ok {
		return "_." + rest
	}
	return host
}

func covers(pattern, host string) bool {
	if pattern = strings.ToLower(pattern); pattern == host {
		return true
	}
	parent, ok := strings.CutPrefix(pattern, "*.")
	_, rest, dot := strings.Cut(host, ".")
	return ok && dot && rest == parent
}

// certificate finds the certificate of a host and reports whether the host is meant to
// have HTTPS. Entries of the owner's namespace come first.
func (t *translator) certificate(plan *hostPlan, owner client.Object) bool {
	wanted := false
	for _, own := range []bool{true, false} {
		for _, src := range plan.sources {
			if (src.object.GetNamespace() == owner.GetNamespace()) != own {
				continue
			}
			for _, entry := range src.tls {
				ing := src.object
				if entry.about != nil {
					ing = entry.about
				}
				match := len(entry.hosts) == 0
				for _, h := range entry.hosts {
					match = match || covers(h, plan.name)
				}
				if !match {
					continue
				}
				wanted = true
				if entry.secret.Name == "" || plan.name == anyHost {
					continue // the default certificate
				}
				t.out.uses[secretKey(entry.secret)] = true
				cert, problem := readSecret(t.secrets[entry.secret])
				if problem != "" {
					t.note(ing, "CertificateNotUsable", "The certificate for %s in the Secret %s cannot be used: %s. Visitors get the default certificate.", plan.name, entry.secret.Name, problem)
					continue
				}
				if problem := certProblem(cert, plan.name, t.now); problem != "" {
					t.note(ing, "CertificateProblem", "The certificate for %s in the Secret %s %s. Browsers will warn visitors.", plan.name, entry.secret.Name, problem)
				}
				t.out.certs[certFolder(plan.name)] = cert
				return true
			}
		}
	}
	return wanted
}

func readSecret(s *core.Secret) (certificate, string) {
	if s == nil {
		return certificate{}, "it does not exist or is not of the type kubernetes.io/tls"
	}
	c := certificate{s.Data[core.TLSCertKey], s.Data[core.TLSPrivateKeyKey]}
	if len(c.chain) == 0 || len(c.key) == 0 {
		return c, "tls.crt or tls.key is empty"
	}
	if _, err := tls.X509KeyPair(c.chain, c.key); err != nil {
		return c, strings.TrimPrefix(err.Error(), "tls: ")
	}
	return c, ""
}

func certProblem(c certificate, host string, now time.Time) string {
	pair, err := tls.X509KeyPair(c.chain, c.key)
	if err != nil {
		return ""
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return ""
	}
	name := strings.Replace(host, "*.", "any.", 1)
	switch {
	case now.After(leaf.NotAfter):
		return "expired on " + leaf.NotAfter.UTC().Format("2006-01-02")
	case leaf.VerifyHostname(name) != nil:
		return "is not for this name"
	}
	return ""
}

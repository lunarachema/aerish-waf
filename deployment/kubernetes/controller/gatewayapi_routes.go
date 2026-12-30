package main

// The rules of HTTPRoutes and GRPCRoutes in the words of the engine.
//
// A rule that cannot be done exactly as written answers 500 for its requests: leaving out a
// filter could open what it was meant to close, and leaving out the rule would hand its
// requests to a wider one.

import (
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/types"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
)

// ruleRoute is one match of one rule.
type ruleRoute struct {
	engineRoute
	ownPort bool   // a redirect to the port the visitor came to
	written string // the path as in the object, for messages
}

// on returns the route for plain HTTP or for HTTPS. Only a redirect knows the difference:
// its port follows from the listener, and the usual port of a scheme is not written.
func (rr ruleRoute) on(secure bool, listenerPort int32) engineRoute {
	r := rr.engineRoute
	if r.Redirect == nil {
		return r
	}
	d := *r.Redirect
	if rr.ownPort {
		d.Port = int(listenerPort)
	}
	scheme := d.Scheme
	if scheme == "" {
		scheme = map[bool]string{true: "https", false: "http"}[secure]
	}
	// With no port and no scheme the engine keeps the port the visitor used, for example that
	// of a NodePort. So a port that the owner wrote always stays.
	if (rr.ownPort || d.Scheme != "") && d.Port == map[string]int{"http": 80, "https": 443}[scheme] {
		d.Port = 0
	}
	r.Redirect = &d
	return r
}

// apiRule is a rule of either kind of route while it is being read.
type apiRule struct {
	name    string // for messages
	base    engineRoute
	ownPort bool
	prefix  bool // a filter replaces the matched prefix
	full    *string
	problem verdict
}

func ruleName(i int, name *gwapi.SectionName) string {
	if name != nil && *name != "" {
		return fmt.Sprintf("%d (%s)", i+1, *name)
	}
	return fmt.Sprint(i + 1)
}

func (t *translator) baseRoute(rt *apiRoute) engineRoute {
	r := engineRoute{AllowIPs: rt.opt.allowIPs, BlockIPs: rt.opt.blockIPs, Sticky: rt.opt.sticky, from: rt.object}
	r.OriginOptions = engineOriginOptions{HostHeader: "site"}
	return r
}

// close makes the route answer with a status of its own.
func (r *engineRoute) close(status int) {
	r.Redirect, r.CORS, r.RequestHeaders, r.ResponseHeaders, r.ReplacePrefix, r.RewritePath = nil, nil, nil, nil, nil, nil
	r.Rewrite, r.RewriteHost = "", ""
	r.Backends = []engineBackend{{Weight: 1, Origins: []engineOrigin{}, OriginOptions: engineOriginOptions{HostHeader: "site"}, FailStatus: status}}
}

// finish adds a rule with its matches to the route.
func (t *translator) finish(rt *apiRoute, rule *apiRule, matches []ruleRoute) {
	matches = slices.DeleteFunc(matches, func(m ruleRoute) bool {
		if problem := engineProblem(&m.engineRoute); problem != "" {
			rule.unsupported("%s", problem)
		}
		problem := conditionProblem(m.When)
		if problem != "" {
			rule.unsupported("%s", problem)
		}
		return problem != ""
	})
	if rule.problem.bad() {
		rt.bad++
		result := "Its requests are answered with 500."
		if len(matches) == 0 {
			result = "It is left out." // nobody can say which requests it meant
		}
		rt.invalid.worse(rule.problem.reason, fmt.Sprintf("Dropped Rule %s: %s %s", rule.name, rule.problem.message, result))
		t.note(rt.object, "RuleNotServed", "Rule %s: %s %s", rule.name, rule.problem.message, result)
	}
	for _, m := range matches {
		switch {
		case rt.opt.refuse != "":
			m.close(http.StatusServiceUnavailable) // the reason is in the event of the annotation
		case rule.problem.bad():
			m.close(http.StatusInternalServerError)
		}
		rt.rules = append(rt.rules, m)
	}
}

// readPersistence keeps a visitor with one pod. Only a cookie can do that here, and it is
// always the same one.
func (t *translator) readPersistence(rt *apiRoute, rule *apiRule, want *gwapi.SessionPersistence) {
	if want == nil {
		return
	}
	if want.Type != nil && *want.Type != gwapi.CookieBasedSessionPersistence {
		t.note(rt.object, "UnsupportedField", "Rule %s: sessionPersistence of the type %s has no effect, visitors are spread over all pods. The type Cookie works.", rule.name, *want.Type)
		return
	}
	rule.base.Sticky = &engineSticky{Mode: "cookie"}
	var without []string
	if want.SessionName != nil {
		without = append(without, "sessionName")
	}
	if want.AbsoluteTimeout != nil {
		without = append(without, "absoluteTimeout")
	}
	if c := want.CookieConfig; c != nil && c.LifetimeType != nil && *c.LifetimeType != gwapi.SessionCookieLifetimeType {
		without = append(without, "cookieConfig.lifetimeType")
	}
	if len(without) > 0 {
		t.note(rt.object, "UnsupportedField", "Rule %s: a visitor stays with one pod, but %s of sessionPersistence has no effect. The cookie is always __aerish_srv and lasts until the browser is closed.", rule.name, strings.Join(without, ", "))
	}
}

// ---- HTTPRoute ----------------------------------------------------------------------------

func (t *translator) readHTTPRules(rt *apiRoute, route *gwapi.HTTPRoute) {
	for i := range route.Spec.Rules {
		spec := &route.Spec.Rules[i]
		rule := &apiRule{name: ruleName(i, spec.Name), base: t.baseRoute(rt)}
		rule.base.OriginOptions.ConnectTimeout, rule.base.OriginOptions.ResponseTimeout = rt.opt.connectTimeout, rt.opt.timeout
		t.readTimeouts(rt, rule, spec.Timeouts)
		if spec.Retry != nil {
			t.note(rt.object, "UnsupportedField", "Rule %s: retry has no effect. The gateway tries another pod by itself when a request can be repeated safely.", rule.name)
		}
		t.readPersistence(rt, rule, spec.SessionPersistence)
		filters := make([]ruleFilter, 0, len(spec.Filters))
		for _, f := range spec.Filters {
			filters = append(filters, httpFilter(f))
		}
		rule.addFilters(filters)
		if c := rule.base.CORS; c != nil && c.Credentials && slices.Contains(c.Origins, "*") {
			// Every site in the world could read what a signed-in visitor sees.
			c.Credentials = false
			t.note(rt.object, "CredentialsNotAllowed", "Rule %s: every site may call this one, but without cookies and passwords. Name the sites in allowOrigins to allow those too.", rule.name)
		}
		if rule.base.Redirect == nil {
			var refs []ruleBackend
			for _, b := range spec.BackendRefs {
				ref := ruleBackend{BackendRef: b.BackendRef}
				for _, f := range b.Filters {
					ref.filters = append(ref.filters, httpFilter(f))
				}
				refs = append(refs, ref)
			}
			t.addBackends(rt, rule, refs)
		}
		matches := spec.Matches
		if len(matches) == 0 {
			matches = []gwapi.HTTPRouteMatch{{}}
		}
		var out []ruleRoute
		for _, m := range matches {
			rr, problem := httpMatch(rule, m)
			if problem != "" {
				rule.problem.worse(string(gwapi.RouteReasonUnsupportedValue), problem)
			}
			if rr.Path != "" {
				out = append(out, rr)
			}
		}
		t.finish(rt, rule, out)
	}
}

var httpMethods = []string{"GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"}

// httpMatch turns a match into a route. For an expression that does not work, the route is
// for everything that begins like it. When even that is not known the path stays empty: then
// nobody can say which requests were meant.
func httpMatch(rule *apiRule, m gwapi.HTTPRouteMatch) (ruleRoute, string) {
	kind, value := gwapi.PathMatchPathPrefix, "/"
	if m.Path != nil {
		kind, value = or(m.Path.Type, kind), or(m.Path.Value, value)
	}
	rr := ruleRoute{engineRoute: rule.base, ownPort: rule.ownPort, written: value}
	when := &engineCondition{}
	problem := ""
	switch kind {
	case gwapi.PathMatchExact:
		rr.Match, rr.Path, rr.rank = "exact", value, len(value)
	case gwapi.PathMatchPathPrefix:
		if value = strings.TrimRight(value, "/"); value == "" {
			value = "/"
		}
		rr.Match, rr.Path, rr.rank = "prefix", value, len(value)
	case gwapi.PathMatchRegularExpression:
		// The whole path has to match, as with most other gateways.
		rr.Match, rr.Path, rr.rank = "regex", "(?:"+value+")$", len(value)
		if _, err := regexp.Compile(value); err != nil {
			problem = fmt.Sprintf("The path expression %s does not work: %v.", value, err)
			start := literalStart(value)
			if len(start) < 2 {
				rr.Path = ""
				return rr, problem
			}
			rr.Path, rr.rank = regexp.QuoteMeta(start), len(start)
		}
	default:
		return rr, fmt.Sprintf("The path match %s is not supported.", kind)
	}
	if kind != gwapi.PathMatchPathPrefix && rule.prefix && problem == "" {
		problem = "ReplacePrefixMatch needs a path match of the type PathPrefix."
	}
	rr.setFullPath(rule.full)
	if m.Method != nil {
		if !slices.Contains(httpMethods, string(*m.Method)) {
			problem = fmt.Sprintf("The method %s is not supported.", *m.Method)
		}
		when.Methods = []string{string(*m.Method)}
		rr.first[0] = 1
	}
	seen := map[string]bool{}
	for _, h := range m.Headers {
		if key := strings.ToLower(string(h.Name)); !seen[key] { // only the first entry of a name counts
			seen[key] = true
			problem = when.addHeader(string(h.Name), string(or(h.Type, gwapi.HeaderMatchExact)), h.Value, problem)
		}
	}
	seen = map[string]bool{}
	for _, q := range m.QueryParams {
		if !seen[string(q.Name)] {
			seen[string(q.Name)] = true
			var match engineMatch
			match, problem = valueMatch("query parameter", string(q.Name), string(or(q.Type, gwapi.QueryParamMatchExact)), q.Value, problem)
			when.Query = append(when.Query, match)
		}
	}
	rr.first[1], rr.first[2] = len(when.Headers), len(when.Query)
	rr.setCondition(when)
	return rr, problem
}

func (rr *ruleRoute) setCondition(when *engineCondition) {
	if len(when.Methods)+len(when.Headers)+len(when.Query) > 0 {
		rr.When = when
	}
}

func (c *engineCondition) addHeader(name, kind, value, problem string) string {
	match, problem := valueMatch("header", name, kind, value, problem)
	c.Headers = append(c.Headers, match)
	return problem
}

// valueMatch keeps an earlier problem, if there is one. A value nobody can compare with stands
// for every value: the rule is closed, and so are all requests it can have meant.
func valueMatch(what, name, kind, value, problem string) (engineMatch, string) {
	m := engineMatch{Name: name, Match: "exact", Value: value}
	switch kind {
	case "Exact":
	case "RegularExpression":
		m.Match = "regex"
		if _, err := regexp.Compile(value); err != nil {
			m.Value = "(?s).*"
			if problem == "" {
				problem = fmt.Sprintf("The expression for the %s %s does not work: %v.", what, name, err)
			}
		}
	default:
		m.Match, m.Value = "regex", "(?s).*"
		if problem == "" {
			problem = fmt.Sprintf("The match %s of the %s %s is not supported.", kind, what, name)
		}
	}
	return m, problem
}

// setFullPath replaces the whole path. A regex route of the engine has another field for it,
// where "$" has a meaning.
func (rr *ruleRoute) setFullPath(path *string) {
	switch {
	case path == nil:
	case rr.Match == "regex":
		rr.Rewrite = strings.ReplaceAll(*path, "$", "$$")
	default:
		rr.RewritePath = path
	}
}

// readTimeouts: the engine knows one limit, the time until the application begins to answer.
func (t *translator) readTimeouts(rt *apiRoute, rule *apiRule, spec *gwapi.HTTPRouteTimeouts) {
	if spec == nil {
		return
	}
	shortest, given := time.Duration(math.MaxInt64), false
	for i, value := range []*gwapi.Duration{spec.Request, spec.BackendRequest} {
		if value == nil {
			continue
		}
		name := []string{"request", "backendRequest"}[i]
		d, err := time.ParseDuration(string(*value))
		if err != nil || d < 0 {
			rule.problem.worse(string(gwapi.RouteReasonUnsupportedValue), fmt.Sprintf("timeouts.%s: %s is not a duration.", name, *value))
			continue
		}
		if given = true; d > 0 { // 0 = no limit
			shortest = min(shortest, d)
		}
	}
	if !given {
		return
	}
	seconds := 0
	if shortest < math.MaxInt64 {
		seconds = int(math.Ceil(shortest.Seconds()))
		if shortest%time.Second != 0 {
			t.note(rt.object, "TimeoutRounded", "Rule %s: the timeout %s becomes %d s, only whole seconds are possible.", rule.name, shortest, seconds)
		}
	}
	rule.base.OriginOptions.ResponseTimeout = &seconds
}

// ---- Filters --------------------------------------------------------------------------------

// ruleFilter is a filter of either kind of route.
type ruleFilter struct {
	kind     string
	headers  *gwapi.HTTPHeaderFilter // for both header modifiers
	redirect *gwapi.HTTPRequestRedirectFilter
	rewrite  *gwapi.HTTPURLRewriteFilter
	cors     *gwapi.HTTPCORSFilter
}

func httpFilter(f gwapi.HTTPRouteFilter) ruleFilter {
	out := ruleFilter{kind: string(f.Type), redirect: f.RequestRedirect, rewrite: f.URLRewrite, cors: f.CORS, headers: f.RequestHeaderModifier}
	if f.Type == gwapi.HTTPRouteFilterResponseHeaderModifier {
		out.headers = f.ResponseHeaderModifier
	}
	return out
}

func grpcFilter(f gwapi.GRPCRouteFilter) ruleFilter {
	out := ruleFilter{kind: string(f.Type), headers: f.RequestHeaderModifier}
	if f.Type == gwapi.GRPCRouteFilterResponseHeaderModifier {
		out.headers = f.ResponseHeaderModifier
	}
	return out
}

func (rule *apiRule) unsupported(format string, args ...any) {
	rule.problem.worse(string(gwapi.RouteReasonUnsupportedValue), fmt.Sprintf(format, args...))
}

// addFilters puts the filters of the rule into its base. Their order in the list does not
// matter: the engine always redirects first, then does CORS, the path and the headers.
func (rule *apiRule) addFilters(filters []ruleFilter) {
	seen := map[string]bool{}
	for _, f := range filters {
		if seen[f.kind] {
			rule.problem.worse(string(gwapi.RouteReasonIncompatibleFilters), fmt.Sprintf("The filter %s is there twice.", f.kind))
			continue
		}
		seen[f.kind] = true
		switch {
		case f.kind == "RequestHeaderModifier" && f.headers != nil:
			rule.base.RequestHeaders = rule.headers(f.headers)
			rule.hostHeader(f.headers)
		case f.kind == "ResponseHeaderModifier" && f.headers != nil:
			rule.base.ResponseHeaders = rule.headers(f.headers)
		case f.kind == "RequestRedirect" && f.redirect != nil:
			rule.redirect(f.redirect)
		case f.kind == "URLRewrite" && f.rewrite != nil:
			rule.base.RewriteHost = string(or(f.rewrite.Hostname, ""))
			if f.rewrite.Path != nil {
				rule.base.ReplacePrefix, rule.full = rule.newPath(f.rewrite.Path)
			}
		case f.kind == "CORS" && f.cors != nil:
			rule.base.CORS = corsOf(f.cors)
		default:
			rule.unsupported("The filter %s is not supported.", f.kind)
		}
	}
	if seen["RequestRedirect"] && seen["URLRewrite"] {
		rule.problem.worse(string(gwapi.RouteReasonIncompatibleFilters), "RequestRedirect and URLRewrite cannot be used together.")
	}
}

// headers: a name may appear in one action only. Within one list the first entry counts.
func (rule *apiRule) headers(f *gwapi.HTTPHeaderFilter) *engineHeaders {
	out := &engineHeaders{}
	action := map[string]string{}
	use := func(what, name string) bool {
		key := strings.ToLower(name)
		if before := action[key]; before != "" {
			if before != what {
				rule.unsupported("The header %s is in %s and in %s.", name, before, what)
			}
			return false
		}
		action[key] = what
		return true
	}
	for _, h := range f.Set {
		if use("set", string(h.Name)) {
			out.Set = append(out.Set, engineHeader{string(h.Name), h.Value})
		}
	}
	for _, h := range f.Add {
		if use("add", string(h.Name)) {
			out.Add = append(out.Add, engineHeader{string(h.Name), h.Value})
		}
	}
	for _, name := range f.Remove {
		if use("remove", name) {
			out.Remove = append(out.Remove, name)
		}
	}
	return out
}

// hostHeader: the name of the host is not a header for the engine but a field of its own.
func (rule *apiRule) hostHeader(f *gwapi.HTTPHeaderFilter) {
	isHost := func(name string) bool { return strings.EqualFold(name, "Host") }
	h := rule.base.RequestHeaders
	h.Set = slices.DeleteFunc(h.Set, func(e engineHeader) bool {
		if isHost(e.Name) && rule.base.RewriteHost == "" {
			rule.base.RewriteHost = e.Value
		}
		return isHost(e.Name)
	})
	if slices.ContainsFunc(f.Add, func(e gwapi.HTTPHeader) bool { return isHost(string(e.Name)) }) || slices.ContainsFunc(f.Remove, isHost) {
		rule.unsupported("The header Host can only be set.")
	}
}

func (rule *apiRule) redirect(f *gwapi.HTTPRequestRedirectFilter) {
	d := &engineRedirect{Scheme: strings.ToLower(or(f.Scheme, "")), Host: string(or(f.Hostname, "")), Port: int(or(f.Port, 0)), Status: or(f.StatusCode, http.StatusFound)}
	if d.Scheme != "" && d.Scheme != "http" && d.Scheme != "https" {
		rule.unsupported("A redirect to the scheme %s is not supported.", d.Scheme)
	}
	if !slices.Contains([]int{301, 302, 303, 307, 308}, d.Status) {
		rule.unsupported("The status %d is not one of a redirect.", d.Status)
	}
	rule.ownPort = d.Scheme == "" && d.Port == 0
	if f.Path != nil {
		d.ReplacePrefix, d.Path = rule.newPath(f.Path)
	}
	rule.base.Redirect = d
}

// newPath returns the new prefix or the new whole path.
func (rule *apiRule) newPath(p *gwapi.HTTPPathModifier) (prefix, full *string) {
	path := func(value *string) *string {
		v := or(value, "")
		if !strings.HasPrefix(v, "/") {
			v = "/" + v
		}
		return &v
	}
	switch p.Type {
	case gwapi.FullPathHTTPPathModifier:
		return nil, path(p.ReplaceFullPath)
	case gwapi.PrefixMatchHTTPPathModifier:
		rule.prefix = true
		return path(p.ReplacePrefixMatch), nil
	}
	rule.unsupported("The path change %s is not supported.", p.Type)
	return nil, nil
}

// What a browser may always send to another site. Lists that are left out mean these, but the
// engine would take the much longer defaults of ingress-nginx.
var (
	alwaysMethods = []string{"GET", "HEAD", "POST"}
	alwaysHeaders = []string{"Accept", "Accept-Language", "Content-Language"}
)

func corsOf(f *gwapi.HTTPCORSFilter) *engineCORS {
	age := int(f.MaxAge)
	if age == 0 {
		age = 5 // the default of the API
	}
	c := &engineCORS{Origins: []string{}, Credentials: or(f.AllowCredentials, false), MaxAge: &age}
	for _, o := range f.AllowOrigins {
		// "*." is any number of names here, which the engine writes as "**.".
		c.Origins = append(c.Origins, strings.Replace(string(o), "://*.", "://**.", 1))
	}
	for _, m := range f.AllowMethods {
		c.Methods = append(c.Methods, string(m))
	}
	for _, h := range f.AllowHeaders {
		c.Headers = append(c.Headers, string(h))
	}
	for _, h := range f.ExposeHeaders {
		c.Expose = append(c.Expose, string(h))
	}
	if len(c.Methods) == 0 {
		c.Methods = slices.Clone(alwaysMethods)
	}
	if len(c.Headers) == 0 {
		c.Headers = slices.Clone(alwaysHeaders)
	}
	return c
}

// ---- Applications ------------------------------------------------------------------------------

type ruleBackend struct {
	gwapi.BackendRef
	filters []ruleFilter
}

// leadsNowhere is what the API asks for a reference that is not valid: 500, but UNAVAILABLE
// for a call, which the engine makes of 503.
func leadsNowhere(kind string) int {
	if kind == kindGRPC {
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

func (t *translator) addBackends(rt *apiRoute, rule *apiRule, refs []ruleBackend) {
	for _, ref := range refs {
		b := engineBackend{Weight: int(or(ref.Weight, 1)), Origins: []engineOrigin{}, OriginOptions: rule.base.OriginOptions}
		// The filters of one application: the same reading as for a rule, but only headers.
		own := &apiRule{name: rule.name}
		for _, f := range ref.filters {
			if f.kind != "RequestHeaderModifier" && f.kind != "ResponseHeaderModifier" {
				own.unsupported("The filter %s is not supported in backendRefs.", f.kind)
			}
		}
		if !own.problem.bad() {
			own.addFilters(ref.filters)
			b.RequestHeaders, b.ResponseHeaders = own.base.RequestHeaders, own.base.ResponseHeaders
			if own.base.RewriteHost != "" {
				own.unsupported("The header Host cannot be changed in backendRefs.")
			}
		}
		if own.problem.bad() {
			rule.problem.worse(own.problem.reason, own.problem.message)
		}
		if problem := t.backendOf(rt, rule, ref.BackendRef, &b); problem.bad() {
			rt.unresolved.worse(problem.reason, fmt.Sprintf("Rule %s: %s", rule.name, problem.message))
			b.Origins, b.FailStatus = []engineOrigin{}, leadsNowhere(rt.kind)
		}
		rule.base.Backends = append(rule.base.Backends, b)
	}
	if len(refs) == 0 {
		rule.base.close(leadsNowhere(rt.kind))
	}
}

// protocols: what appProtocol of a Service port means for the way to its pods.
var protocols = map[string]string{
	"kubernetes.io/h2c": "h2c", "grpc": "h2c",
	"http": "http", "kubernetes.io/ws": "http",
	"https": "https", "tls": "https", "kubernetes.io/wss": "https",
}

// backendOf fills in the pods behind a backendRef. A verdict means that the reference is
// invalid; no pod that is ready is not a problem of the reference.
func (t *translator) backendOf(rt *apiRoute, rule *apiRule, ref gwapi.BackendRef, b *engineBackend) verdict {
	id := types.NamespacedName{Namespace: string(or(ref.Namespace, gwapi.Namespace(rt.object.GetNamespace()))), Name: string(ref.Name)}
	switch {
	case or(ref.Group, core.GroupName) != core.GroupName || or(ref.Kind, "Service") != "Service":
		return verdict{string(gwapi.RouteReasonInvalidKind), fmt.Sprintf("%s %s is not a Service.", or(ref.Kind, "Service"), ref.Name)}
	case !t.gateways.permits(rt.kind, rt.object.GetNamespace(), "Service", id):
		return verdict{string(gwapi.RouteReasonRefNotPermitted), fmt.Sprintf("No ReferenceGrant in the namespace %s allows the Service %s for a %s in %s.", id.Namespace, id.Name, rt.kind, rt.object.GetNamespace())}
	case ref.Port == nil:
		return verdict{string(gwapi.RouteReasonBackendNotFound), fmt.Sprintf("The port of the Service %s is missing.", id.Name)}
	}
	scheme := "http"
	if rt.kind == kindGRPC {
		scheme = "h2c"
	}
	portName := ""
	if svc := t.services[id]; svc != nil {
		for _, p := range svc.Spec.Ports {
			if p.Port != *ref.Port {
				continue
			}
			portName = p.Name
			protocol := strings.ToLower(or(p.AppProtocol, ""))
			known := protocols[protocol]
			switch {
			case protocol == "":
			case known == "":
				t.note(rt.object, "UnknownProtocol", "Rule %s: the appProtocol %s of the Service %s is not known. Its pods are asked with %s.", rule.name, protocol, id.Name, scheme)
			case rt.kind == kindGRPC && (known == "http" || protocol == "kubernetes.io/wss"):
				return verdict{string(gwapi.RouteReasonUnsupportedProtocol), fmt.Sprintf("The appProtocol %s of the Service %s cannot carry gRPC.", protocol, id.Name)}
			default:
				scheme = known
			}
			break
		}
	}
	if policy := t.tlsPolicyFor(id, portName); policy != nil {
		if !slices.Contains(rt.policies, policy) {
			rt.policies = append(rt.policies, policy)
		}
		if policy.refused.bad() {
			return verdict{string(gwapi.RouteReasonUnsupportedProtocol), fmt.Sprintf("The BackendTLSPolicy %s for the Service %s cannot be used: %s", policy.object.Name, id.Name, policy.refused.message)}
		}
		scheme = "https"
		policy.apply(&b.OriginOptions)
	} else if scheme == "https" {
		verify := rt.opt.verify
		b.OriginOptions.TLSVerify = &verify
		if b.OriginOptions.ServerName = rt.opt.serverName; b.OriginOptions.ServerName == "" {
			b.OriginOptions.ServerName = id.Name + "." + id.Namespace + ".svc"
		}
	}
	origins, known := t.origins(rt.object, id, networking.ServiceBackendPort{Number: *ref.Port}, scheme)
	if !known {
		return verdict{string(gwapi.RouteReasonBackendNotFound), fmt.Sprintf("The Service %s with the port %d does not exist or may not be used.", id, *ref.Port)}
	}
	b.Origins = origins
	return verdict{}
}

// ---- GRPCRoute -------------------------------------------------------------------------------------

func (t *translator) readGRPCRules(rt *apiRoute, route *gwapi.GRPCRoute) {
	for i := range route.Spec.Rules {
		spec := &route.Spec.Rules[i]
		rule := &apiRule{name: ruleName(i, spec.Name), base: t.baseRoute(rt)}
		rule.base.GRPC = true
		rule.base.OriginOptions.ConnectTimeout, rule.base.OriginOptions.ResponseTimeout = rt.opt.connectTimeout, rt.opt.timeout
		t.readPersistence(rt, rule, spec.SessionPersistence)
		var filters []ruleFilter
		for _, f := range spec.Filters {
			filters = append(filters, grpcFilter(f))
		}
		rule.addFilters(filters)
		var refs []ruleBackend
		for _, b := range spec.BackendRefs {
			ref := ruleBackend{BackendRef: b.BackendRef}
			for _, f := range b.Filters {
				ref.filters = append(ref.filters, grpcFilter(f))
			}
			refs = append(refs, ref)
		}
		t.addBackends(rt, rule, refs)
		matches := spec.Matches
		if len(matches) == 0 {
			matches = []gwapi.GRPCRouteMatch{{}}
		}
		var out []ruleRoute
		for _, m := range matches {
			rr, problem := grpcMatch(rule, m)
			if problem != "" {
				rule.unsupported("%s", problem)
			}
			if rr.Path != "" {
				out = append(out, rr)
			}
		}
		t.finish(rt, rule, out)
	}
}

// grpcService weighs a service against a method: the longer service always goes first.
const grpcService = 10000

// grpcMatch: a call of the method "Get" of the service "shop.Cart" is a POST to
// "/shop.Cart/Get".
func grpcMatch(rule *apiRule, m gwapi.GRPCRouteMatch) (ruleRoute, string) {
	rr := ruleRoute{engineRoute: rule.base}
	service, method, kind := "", "", gwapi.GRPCMethodMatchExact
	if m.Method != nil {
		service, method, kind = or(m.Method.Service, ""), or(m.Method.Method, ""), or(m.Method.Type, kind)
	}
	rr.written = "/" + service + "/" + method
	rr.rank = 1 + len(service)*grpcService + len(method)
	switch {
	case kind != gwapi.GRPCMethodMatchExact && kind != gwapi.GRPCMethodMatchRegularExpression:
		return rr, fmt.Sprintf("The method match %s is not supported.", kind)
	case service == "" && method == "":
		rr.Match, rr.Path, rr.written = "prefix", "/", "/"
	case kind == gwapi.GRPCMethodMatchRegularExpression:
		part := func(expression string) string {
			if expression == "" {
				return "[^/]+"
			}
			return "(?:" + expression + ")"
		}
		if _, err := regexp.Compile(service); err != nil {
			if start := literalStart(service); start != "" {
				rr.Match, rr.Path, rr.rank = "regex", "/"+regexp.QuoteMeta(start), 1+len(start)*grpcService
			}
			return rr, fmt.Sprintf("The expression %s does not work: %v.", service, err)
		}
		if _, err := regexp.Compile(method); err != nil { // so nobody calls any method of the service
			rr.Match, rr.Path = "regex", "/"+part(service)+"/"
			return rr, fmt.Sprintf("The expression %s does not work: %v.", method, err)
		}
		rr.Match, rr.Path = "regex", "/"+part(service)+"/"+part(method)+"$"
	case strings.Contains(service+method, "/"):
		return rr, "A service or method cannot contain a slash."
	case method == "":
		rr.Match, rr.Path = "prefix", "/"+service
	case service == "":
		rr.Match, rr.Path = "regex", "/[^/]+/"+regexp.QuoteMeta(method)+"$"
	default:
		rr.Match, rr.Path = "exact", "/"+service+"/"+method
	}
	when, problem := &engineCondition{}, ""
	seen := map[string]bool{}
	for _, h := range m.Headers {
		if key := strings.ToLower(string(h.Name)); !seen[key] {
			seen[key] = true
			problem = when.addHeader(string(h.Name), string(or(h.Type, gwapi.GRPCHeaderMatchExact)), h.Value, problem)
		}
	}
	rr.first[1] = len(when.Headers)
	rr.setCondition(when)
	return rr, problem
}

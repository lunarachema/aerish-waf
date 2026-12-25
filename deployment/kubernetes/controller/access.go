package main

// Who may open a path, and which other sites may call it: sign-in (basic, external) and
// CORS, from the annotations of an Ingress or from spec.auth and spec.cors of a WafPolicy.
//
// Whoever asks for a sign-in gets one or a closed path, never an open one: a typing mistake,
// a Secret that is not there or a password form the engine does not know all close it.

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	core "k8s.io/api/core/v1"
	networking "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	authFile = "auth-file" // one htpasswd file in the key "auth"
	authMap  = "auth-map"  // every key is a user, its value the hash
	fileKey  = "auth"

	passwordsAge   = 30 * time.Second // so a new password counts within a minute
	passwordsRetry = 5 * time.Second
	passwordsTime  = 10 * time.Second // for all reads of one pass
)

// ---- What an Ingress or a WafPolicy asks for -------------------------------------------------

type authAsk struct {
	basic    *basicAsk
	external *engineExternalAuth
	any      bool
	mistakes []string // not empty: nobody gets in
}

type basicAsk struct {
	secret string // name, or namespace/name with the namespace of the object itself
	kind   string // authFile | authMap
	realm  string
}

type PolicyAuth struct {
	Basic    *PolicyBasic    `json:"basic,omitempty"`
	External *PolicyExternal `json:"external,omitempty"`
	Satisfy  string          `json:"satisfy,omitempty"` // all | any
}

type PolicyBasic struct {
	SecretName string `json:"secretName"`
	SecretType string `json:"secretType,omitempty"`
	Realm      string `json:"realm,omitempty"`
}

type PolicyExternal struct {
	URL                 string   `json:"url"`
	Signin              string   `json:"signin,omitempty"`
	SigninRedirectParam string   `json:"signinRedirectParam,omitempty"`
	Method              string   `json:"method,omitempty"`
	RequestHeaders      []string `json:"requestHeaders,omitempty"`
	ResponseHeaders     []string `json:"responseHeaders,omitempty"`
	AlwaysSetCookie     bool     `json:"alwaysSetCookie,omitempty"`
	TimeoutSeconds      int      `json:"timeoutSeconds,omitempty"`
	TLSVerify           *bool    `json:"tlsVerify,omitempty"`
}

type PolicyCORS struct {
	AllowOrigins     []string `json:"allowOrigins"`
	AllowMethods     []string `json:"allowMethods,omitempty"`
	AllowHeaders     []string `json:"allowHeaders,omitempty"`
	ExposeHeaders    []string `json:"exposeHeaders,omitempty"`
	AllowCredentials bool     `json:"allowCredentials,omitempty"`
	MaxAge           *int     `json:"maxAge,omitempty"`
}

func (a *PolicyAuth) deepCopy() *PolicyAuth {
	if a == nil {
		return nil
	}
	out := *a
	if a.Basic != nil {
		basic := *a.Basic
		out.Basic = &basic
	}
	if a.External != nil {
		e := *a.External
		e.RequestHeaders, e.ResponseHeaders = slices.Clone(e.RequestHeaders), slices.Clone(e.ResponseHeaders)
		if e.TLSVerify != nil {
			verify := *e.TLSVerify
			e.TLSVerify = &verify
		}
		out.External = &e
	}
	return &out
}

func (c *PolicyCORS) deepCopy() *PolicyCORS {
	if c == nil {
		return nil
	}
	out := *c
	out.AllowOrigins, out.AllowMethods = slices.Clone(c.AllowOrigins), slices.Clone(c.AllowMethods)
	out.AllowHeaders, out.ExposeHeaders = slices.Clone(c.AllowHeaders), slices.Clone(c.ExposeHeaders)
	if c.MaxAge != nil {
		age := *c.MaxAge
		out.MaxAge = &age
	}
	return &out
}

func (a *PolicyAuth) ask(warn warnFunc) *authAsk {
	ask := &authAsk{}
	if a.Basic != nil {
		ask.basic = &basicAsk{a.Basic.SecretName, a.Basic.SecretType, a.Basic.Realm}
	}
	if e := a.External; e != nil {
		ask.external = &engineExternalAuth{
			URL: e.URL, Signin: e.Signin, SigninParam: e.SigninRedirectParam, Method: e.Method, RequestHeaders: e.RequestHeaders,
			ResponseHeaders: e.ResponseHeaders, AlwaysSetCookie: e.AlwaysSetCookie, Timeout: e.TimeoutSeconds, TLSVerify: e.TLSVerify,
		}
	}
	if ask.basic == nil && ask.external == nil {
		ask.mistake("spec.auth names no sign-in (basic or external)")
	}
	ask.satisfy(a.Satisfy)
	ask.check(warn)
	return ask
}

func (c *PolicyCORS) ask(warn warnFunc) *engineCORS {
	out := &engineCORS{
		Origins: slices.Clone(c.AllowOrigins), Methods: slices.Clone(c.AllowMethods), Headers: slices.Clone(c.AllowHeaders),
		Expose: slices.Clone(c.ExposeHeaders), Credentials: c.AllowCredentials, MaxAge: c.MaxAge,
	}
	checkCORS(out, warn)
	return out
}

// ---- Annotations -------------------------------------------------------------------------------

type annotation struct{ key, value string }

// accessNames have the same meaning under both prefixes. They are collected first, because
// what one of them means depends on the others.
var accessNames = map[string]bool{
	"auth-type": true, "auth-secret": true, "auth-secret-type": true, "auth-realm": true,
	"auth-url": true, "auth-signin": true, "auth-signin-redirect-param": true, "auth-method": true,
	"auth-response-headers": true, "auth-always-set-cookie": true, "satisfy": true,
	"enable-cors": true, "cors-allow-origin": true, "cors-allow-methods": true, "cors-allow-headers": true,
	"cors-expose-headers": true, "cors-allow-credentials": true, "cors-max-age": true,
}

// verifyAuthURL is ours alone: ingress-nginx never checks the certificate of auth-url.
const verifyAuthURL = "auth-url-tls-verify"

// readAuth returns what the annotations ask for, nil = no sign-in, and what is not supported.
func readAuth(found map[string]annotation, warn warnFunc) (ask *authAsk, unsupported []string) {
	first := func(names ...string) *annotation {
		for _, name := range names {
			if a, ok := found[name]; ok {
				return &a
			}
		}
		return nil
	}
	basic := first("auth-type", "auth-secret", "auth-secret-type", "auth-realm")
	external := first("auth-url", "auth-signin", "auth-signin-redirect-param", "auth-method", "auth-response-headers", "auth-always-set-cookie", verifyAuthURL)
	ask = &authAsk{}
	if basic != nil {
		kind, given := found["auth-type"]
		switch {
		case !given:
			ask.mistake("%s is set, but auth-type is not", basic.key)
		case strings.EqualFold(kind.value, "digest"):
			unsupported = append(unsupported, kind.key+": digest is not supported, only basic")
		case strings.EqualFold(kind.value, "basic"):
			ask.basic = &basicAsk{found["auth-secret"].value, found["auth-secret-type"].value, found["auth-realm"].value}
		default:
			ask.mistake("%s: %q is not basic", kind.key, kind.value)
		}
	}
	if external != nil {
		if where, given := found["auth-url"]; given {
			ask.external = &engineExternalAuth{
				URL: where.value, Signin: found["auth-signin"].value, SigninParam: found["auth-signin-redirect-param"].value,
				Method: found["auth-method"].value, ResponseHeaders: splitComma(found["auth-response-headers"].value),
				AlwaysSetCookie: truth(found["auth-always-set-cookie"], false, warn),
			}
			if verify, given := found[verifyAuthURL]; given {
				v := truth(verify, true, warn)
				ask.external.TLSVerify = &v
			}
		} else {
			ask.mistake("%s is set, but auth-url is not", external.key)
		}
	}
	ask.satisfy(found["satisfy"].value)
	ask.check(warn)
	if ask.basic == nil && ask.external == nil && len(ask.mistakes) == 0 {
		return nil, unsupported
	}
	return ask, unsupported
}

// truth reads "true" or "false"; anything else is reported and means otherwise.
func truth(a annotation, otherwise bool, warn warnFunc) bool {
	switch strings.ToLower(a.value) {
	case "true":
		return true
	case "false":
		return false
	case "":
	default:
		warn("InvalidAnnotation", "%s: %q is not true or false. It counts as %v.", a.key, a.value, otherwise)
	}
	return otherwise
}

func splitComma(s string) []string {
	var out []string
	for _, item := range strings.Split(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func (a *authAsk) mistake(format string, args ...any) {
	a.mistakes = append(a.mistakes, fmt.Sprintf(format, args...))
}

func (a *authAsk) satisfy(value string) {
	switch strings.ToLower(value) {
	case "", "all":
	case "any":
		a.any = true
	default:
		a.mistake("satisfy: %q is not all or any", value)
	}
}

var (
	headerName  = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
	paramName   = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	realmText   = regexp.MustCompile(`^[ !#-\[\]-~]*$`) // printable, without " and \
	authMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	numericHost = regexp.MustCompile(`^(?i)(.*\.)?(\d+|0x[0-9a-f]*)$`)
)

// reservedHeader: the engine takes these from nobody, and a route that asks for them stays
// closed (neverIdentity there).
var reservedHeader = regexp.MustCompile(`(?i)^(host|content-length|transfer-encoding|connection|upgrade|te|trailer|keep-alive|expect|proxy|proxy-.*|x-aerish-.*|x-client-cert-.*)$`)

// check brings the words into the form of the engine and collects what cannot be used.
func (a *authAsk) check(warn warnFunc) {
	if b := a.basic; b != nil {
		b.kind = strings.ToLower(b.kind)
		switch b.kind {
		case "":
			b.kind = authFile
		case authFile, authMap:
		default:
			a.mistake("the type of the Secret, %q, is not %s or %s", b.kind, authFile, authMap)
		}
		if b.secret == "" {
			a.mistake("no Secret with the passwords is named (auth-secret, or secretName in a WafPolicy)")
		}
		if !realmText.MatchString(b.realm) {
			warn("InvalidAnnotation", "The realm has characters that a browser cannot show. It is not used.")
			b.realm = ""
		}
	}
	e := a.external
	if e == nil {
		return
	}
	if problem := authURLProblem(e.URL); problem != "" {
		a.mistake("the address of the sign-in service %q %s", e.URL, problem)
	}
	e.Method = strings.ToUpper(e.Method)
	if e.Method != "" && !slices.Contains(authMethods, e.Method) {
		a.mistake("the method of the sign-in service, %q, is not one of %s", e.Method, strings.Join(authMethods, ", "))
	}
	for _, name := range slices.Concat(e.ResponseHeaders, e.RequestHeaders) {
		if !headerName.MatchString(name) {
			a.mistake("%q is not the name of a header", name)
		}
	}
	for _, name := range e.ResponseHeaders {
		if reservedHeader.MatchString(strings.ReplaceAll(name, "_", "-")) {
			a.mistake("the header %s cannot be taken from the answer of the sign-in service", name)
		}
	}
	// The rest decides only what a visitor sees who is not signed in.
	if e.Signin != "" {
		if _, problem := exampleAddress(e.Signin, true); problem != "" {
			warn("InvalidAnnotation", "The sign-in page %q %s. It is not used: visitors who are not signed in get 401.", e.Signin, problem)
			e.Signin = ""
		}
	}
	if e.SigninParam != "" && !paramName.MatchString(e.SigninParam) {
		warn("InvalidAnnotation", "%q is not the name of a parameter. rd is used for the address the visitor wanted.", e.SigninParam)
		e.SigninParam = ""
	}
}

// authURLProblem: the engine asks this address by itself, for every visitor. So it must not
// lead back to the machine of the engine, whose control port trusts its own machine.
func authURLProblem(raw string) string {
	u, problem := exampleAddress(raw, false)
	if problem != "" {
		return problem
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	ip := net.ParseIP(host)
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || ip == nil && numericHost.MatchString(host) ||
		ip != nil && (ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast()) {
		return "leads to the gateway itself or to its node, which is not allowed"
	}
	return ""
}

var addressVariable = regexp.MustCompile(`\$(?:([A-Za-z0-9_]+)|\{([A-Za-z0-9_]+)\})`)

// exampleAddress fills in the variables of nginx that the engine knows (route_auth_url.go
// there). An address the engine cannot use closes the route, so the owner has to hear of it.
func exampleAddress(raw string, signin bool) (*url.URL, string) {
	const inServer, inPath, inQuery = 1, 2, 3
	var out strings.Builder
	for rest := raw; rest != ""; {
		at := addressVariable.FindStringSubmatchIndex(rest)
		if at == nil {
			out.WriteString(rest)
			break
		}
		out.WriteString(rest[:at[0]])
		name := strings.Trim(rest[at[0]:at[1]], "${}")
		rest = rest[at[1]:]
		place := 0 // before "://"
		if _, server, ok := strings.Cut(out.String(), "://"); ok {
			place = inServer
			if strings.Contains(server, "/") {
				place = inPath
			}
		} else if signin && strings.HasPrefix(raw, "/") {
			place = inPath
		}
		if place > 0 && strings.ContainsAny(out.String(), "?#") {
			place = inQuery
		}
		value, good := "x", false
		switch name {
		case "scheme", "pass_access_scheme":
			value, good = "https", place > inServer || place == 0 && out.Len() == 0
		case "host":
			value, good = "host.invalid", place > 0
		case "http_host":
			value, good = "host.invalid", place > inServer || place == inServer && signin
		case "request_uri":
			value, good = "/x", place == inQuery || place > 0 && rest == ""
		case "escaped_request_uri":
			good = place > inServer
		case "request_method", "remote_addr":
			good = place == inQuery
		}
		if !good {
			return nil, "has the variable $" + name + ", which is not supported there"
		}
		out.WriteString(value)
	}
	text := out.String()
	u, err := url.Parse(text)
	switch {
	case err != nil || strings.ContainsAny(text, "$\\ \t\r\n"):
		return nil, "is not a web address"
	case signin && strings.HasPrefix(text, "/") && !strings.HasPrefix(text, "//"):
		return u, ""
	case u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "":
		return nil, "is not a web address with http:// or https:// and a server name"
	case u.User != nil:
		return nil, "has a user name in it, which is not supported"
	case !signin && strings.Contains(text, "#"):
		return nil, "has a #, which is never sent to a server"
	}
	return u, ""
}

// ---- CORS ----------------------------------------------------------------------------------------

var (
	corsMethods = []string{"GET", "PUT", "POST", "DELETE", "PATCH", "OPTIONS"}
	corsHeaders = []string{"DNT", "Keep-Alive", "User-Agent", "X-Requested-With", "If-Modified-Since", "Cache-Control", "Content-Type", "Range", "Authorization"}
	corsOrigin  = regexp.MustCompile(`^(?i)([a-z][a-z0-9+.-]*://(\*\*?\.)?[a-z0-9_-]+(\.[a-z0-9_-]+)*(:([1-9]\d{0,3}|[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d\d|655[0-2]\d|6553[0-5]))?|null|\*)$`)
)

const corsMaxAge = 1728000 // the default of ingress-nginx

func readCORS(found map[string]annotation, warn warnFunc) *engineCORS {
	enable, given := found["enable-cors"]
	if !truth(enable, false, warn) {
		for _, name := range []string{"cors-allow-origin", "cors-allow-methods", "cors-allow-headers", "cors-expose-headers", "cors-allow-credentials", "cors-max-age"} {
			if a, set := found[name]; set && !given {
				warn("InvalidAnnotation", "%s counts only together with enable-cors: \"true\".", a.key)
			}
		}
		return nil
	}
	c := &engineCORS{
		Origins: []string{"*"}, Methods: splitComma(found["cors-allow-methods"].value), Headers: splitComma(found["cors-allow-headers"].value),
		Expose: splitComma(found["cors-expose-headers"].value), Credentials: true,
	}
	if a, set := found["cors-allow-origin"]; set && a.value != "" {
		c.Origins = splitComma(a.value)
	}
	if a, set := found["cors-allow-credentials"]; set {
		c.Credentials = truth(a, false, warn)
	}
	if a, set := found["cors-max-age"]; set {
		if n, err := strconv.Atoi(a.value); err == nil {
			c.MaxAge = &n
		} else {
			warn("InvalidAnnotation", "%s: %q is not a number of seconds. It is not used.", a.key, a.value)
		}
	}
	checkCORS(c, warn)
	return c
}

// checkCORS keeps what can be used and fills in the defaults of ingress-nginx.
func checkCORS(c *engineCORS, warn warnFunc) {
	keep := func(list []string, what string, good func(string) bool) []string {
		out := []string{}
		for _, item := range list {
			if item = strings.TrimSpace(item); good(item) {
				out = append(out, item)
			} else {
				warn("InvalidCORS", "CORS: %q is not %s. It is not allowed.", item, what)
			}
		}
		return out
	}
	c.Origins = keep(c.Origins, "an origin such as https://app.example.com or https://*.example.com", corsOrigin.MatchString)
	for list, otherwise := range map[*[]string][]string{&c.Methods: corsMethods, &c.Headers: corsHeaders} {
		if len(*list) == 0 {
			*list = slices.Clone(otherwise)
		}
	}
	name := func(s string) bool { return headerName.MatchString(s) }
	c.Methods = keep(c.Methods, "a method", name)
	for i, m := range c.Methods {
		c.Methods[i] = strings.ToUpper(m)
	}
	c.Headers = keep(c.Headers, "the name of a header", name)
	c.Expose = keep(c.Expose, "the name of a header", name)
	if len(c.Expose) == 0 {
		c.Expose = nil
	}
	if c.MaxAge == nil || *c.MaxAge < 0 {
		age := corsMaxAge
		if c.MaxAge != nil {
			age = 0 // -1 stands for "do not remember" in ingress-nginx
		}
		c.MaxAge = &age
	}
	// ingress-nginx repeats whatever site asks. With cookies that lets every site in the
	// world read what a signed-in visitor sees, so the engine gives them only to sites that
	// are named. When there are none, say so.
	if c.Credentials && !slices.ContainsFunc(c.Origins, func(s string) bool { return s != "*" && s != "null" }) && len(c.Origins) > 0 {
		c.Credentials = false
		warn("CredentialsNotAllowed", "CORS: every site may call this one, but without cookies and passwords. Name the sites (cors-allow-origin, or allowOrigins in a WafPolicy) to allow those too, or set the credentials to false.")
	}
}

// ---- Routes --------------------------------------------------------------------------------------

// challengePath is a route that serves only the answers for a certificate, whatever form
// addPath gave it. The one who issues the certificate has no password.
var challengePath = regexp.MustCompile(`^(\(\?i\))?/\\?\.well-known/acme-challenge(/[A-Za-z0-9_-]*)?(\$|\(\?:/\|\$\))?$`)

// protect adds sign-in and CORS to a route of src: those of its WafPolicies first, then those
// of its annotations. What cannot be read closes the route.
func (t *translator) protect(src *hostSource, r *engineRoute) {
	var auth, cors *WafPolicy
	for _, p := range t.byObject[src.object] {
		taken := func(first **WafPolicy, field string, set bool) {
			if set && *first == nil {
				*first = p
			} else if set {
				t.note(p, "SettingTaken", "%s %s: the WafPolicy %s already sets %s. The value here is not used.", kindOf(src.object), src.object.GetName(), (*first).Name, field)
			}
		}
		taken(&auth, "spec.auth", p.Spec.Auth != nil)
		taken(&cors, "spec.cors", p.Spec.CORS != nil)
		t.policyAccess(p, r)
	}
	if r.Auth == nil && src.opt.auth != nil && !challengePath.MatchString(r.Path) {
		r.Auth = t.signIn(src.object, src.opt.auth)
	}
	if r.CORS == nil {
		r.CORS = src.opt.cors
	}
}

// policyAccess adds sign-in and CORS of a policy, as far as the route has none yet. It is
// also for the policies of the Gateways, which come after those of the route itself.
func (t *translator) policyAccess(p *WafPolicy, r *engineRoute) {
	warn := func(reason, format string, args ...any) { t.note(p, reason, format, args...) }
	if p.Spec.Auth != nil && r.Auth == nil && !challengePath.MatchString(r.Path) {
		if t.signIns[p] == nil {
			ask := p.Spec.Auth.ask(warn)
			if len(ask.mistakes) > 0 {
				t.policyProblem(p, "SignInClosed", strings.Join(ask.mistakes, "; ")+". Nobody can open the paths of this policy.")
			}
			t.signIn(p, ask)
		}
		r.Auth = t.signIns[p]
	}
	if p.Spec.CORS != nil && r.CORS == nil {
		r.CORS = p.Spec.CORS.ask(warn)
	}
}

// policyProblem goes into the status of the policy and becomes an event.
func (t *translator) policyProblem(p *WafPolicy, reason, message string) {
	t.note(p, reason, "%s", message)
	id := client.ObjectKeyFromObject(p)
	if old := t.out.policies[id]; old == "" {
		t.out.policies[id] = message
	} else if !strings.Contains(old, message) {
		t.out.policies[id] = old + " " + message
	}
}

// signIn is what the engine checks for all routes of one object. The result is shared by
// them and must not be changed.
func (t *translator) signIn(about client.Object, ask *authAsk) *engineAuth {
	if auth := t.signIns[about]; auth != nil {
		return auth
	}
	auth := &engineAuth{External: ask.external, Any: ask.any && ask.basic != nil && ask.external != nil}
	t.signIns[about] = auth
	if len(ask.mistakes) > 0 {
		*auth = engineAuth{Closed: strings.Join(ask.mistakes, "; ")}
		return auth
	}
	if ask.basic == nil {
		return auth
	}
	users, skipped, problem := t.passwords(about.GetNamespace(), ask.basic)
	if problem != "" {
		*auth = engineAuth{Closed: problem}
		problem += ". Nobody can open the paths that need it."
		if p, ok := about.(*WafPolicy); ok {
			t.policyProblem(p, "SignInClosed", problem)
		} else {
			t.note(about, "SignInClosed", "%s", problem)
		}
		return auth
	}
	if skipped > 0 {
		t.note(about, "PasswordNotUsable", "%d of the entries in the Secret %s cannot be used: not user:hash, or a form of hash that is not supported. Make them with htpasswd -B.", skipped, ask.basic.secret)
	}
	auth.Basic = &engineBasic{Realm: ask.basic.realm, Users: users}
	return auth
}

// checkAuthHost tells the owner when $host cannot name the sign-in service. The engine then
// lets nobody in: below a wildcard the visitor could name a server of their own.
func (t *translator) checkAuthHost(plan *hostPlan) {
	if !strings.HasPrefix(plan.name, anyHost) {
		return
	}
	for _, r := range plan.routes {
		if r.Auth == nil || r.Auth.External == nil {
			continue
		}
		_, server, _ := strings.Cut(r.Auth.External.URL, "://")
		server, _, _ = strings.Cut(server, "/")
		if strings.Contains(server, "$") {
			t.note(r.from, "SignInClosed", "%s: $host as the server of the sign-in service needs a host without a wildcard. Write the name of the service. Nobody can open the paths that need it.", plan.name)
		}
	}
}

// ---- Passwords --------------------------------------------------------------------------------------

// accessObjects are Secrets with passwords. They are read one by one, only when something
// refers to them: the cache of this program holds no Secrets but certificates.
type accessObjects struct {
	secrets map[types.NamespacedName]*core.Secret
	unread  map[types.NamespacedName]bool // the API did not answer, and never did
}

// secretID reads the name of a Secret in the namespace ns. Passwords of another namespace
// belong to somebody else.
func secretID(ns, name string) (types.NamespacedName, bool) {
	if own, rest, ok := strings.Cut(name, "/"); ok {
		if own != ns {
			return types.NamespacedName{}, false
		}
		name = rest
	}
	return types.NamespacedName{Namespace: ns, Name: name}, name != "" && !strings.Contains(name, "/")
}

// passwords returns the users of a Secret. Its content never gets into a message.
func (t *translator) passwords(ns string, ask *basicAsk) (users []engineUser, skipped int, problem string) {
	id, ok := secretID(ns, ask.secret)
	if !ok {
		return nil, 0, fmt.Sprintf("The Secret %q must be one in the namespace %s", ask.secret, ns)
	}
	s := t.access.secrets[id]
	switch {
	case s == nil && t.access.unread[id]:
		return nil, 0, fmt.Sprintf("The Secret %s could not be read yet", id.Name)
	case s == nil:
		return nil, 0, fmt.Sprintf("The Secret %s does not exist", id.Name)
	case ask.kind == authFile && len(s.Data[fileKey]) == 0:
		return nil, 0, fmt.Sprintf("The Secret %s has nothing in the key %s, where the htpasswd file belongs (auth-secret-type is %s)", id.Name, fileKey, authFile)
	}
	seen := map[string]bool{}
	add := func(name, hash string) {
		if name == "" || strings.ContainsAny(name, ":\r\n") || !usableHash(hash) {
			skipped++
		} else if !seen[name] { // the first one counts, as in nginx
			seen[name] = true
			users = append(users, engineUser{name, hash})
		}
	}
	if ask.kind == authMap {
		for _, name := range sortedKeys(s.Data) {
			add(name, strings.TrimSpace(string(s.Data[name])))
		}
	} else {
		for _, line := range strings.Split(string(s.Data[fileKey]), "\n") {
			if line = strings.TrimSpace(line); line == "" || line[0] == '#' {
				continue
			}
			name, hash, _ := strings.Cut(line, ":")
			hash, _, _ = strings.Cut(hash, ":") // a comment may follow
			add(name, hash)
		}
	}
	if len(users) == 0 {
		return nil, 0, fmt.Sprintf("The Secret %s has no password that can be used. Make one with htpasswd -nB <user>", id.Name)
	}
	return users, skipped, ""
}

func sortedKeys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// hashForms are those the engine can check (route_auth_hash.go there), with its limits for
// how long one check may take.
var hashForms = regexp.MustCompile(`^(\$2[aby]\$(0[4-9]|1[0-4])\$[./A-Za-z0-9]{53}|\{SHA\}[A-Za-z0-9+/]{27}=|\{SSHA\}[A-Za-z0-9+/]{28,}={0,2}|` +
	`\$(1|apr1)\$[^$]{0,8}\$[./A-Za-z0-9]{22}|\$5\$(rounds=(\d{1,6}|1000000)\$)?[^$]{0,16}\$[./A-Za-z0-9]{43}|\$6\$(rounds=(\d{1,6}|1000000)\$)?[^$]{0,16}\$[./A-Za-z0-9]{86})$`)

func usableHash(hash string) bool { return hashForms.MatchString(hash) }

// passwordSecrets keeps what was read, so that a pass does not ask the API for every Secret
// again, and so that an API that does not answer changes nothing.
type passwordSecrets struct {
	now  func() time.Time // nil = time.Now
	held map[types.NamespacedName]*heldSecret
}

type heldSecret struct {
	secret *core.Secret // nil = there is none
	known  bool         // the API has answered at least once
	failed bool         // the last time it did not
	at     time.Time    // of the last try
}

func (h *heldSecret) due() time.Time {
	if h.failed {
		return h.at.Add(passwordsRetry)
	}
	return h.at.Add(passwordsAge)
}

func (p *passwordSecrets) time() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// next is how long the next pass may wait, at most otherwise.
func (p *passwordSecrets) next(otherwise time.Duration) time.Duration {
	for _, h := range p.held {
		otherwise = min(otherwise, max(h.due().Sub(p.time()), time.Second))
	}
	return otherwise
}

// policyTargets are the objects of ours that a WafPolicy can name, by kind and name.
func (s *snapshot) policyTargets() map[string]client.Object {
	out := map[string]client.Object{}
	for _, ing := range s.ingresses {
		out["Ingress "+nameOf(ing)] = ing
	}
	for _, o := range s.gateways.targets() {
		out[kindOf(o)+" "+nameOf(o)] = o
	}
	return out
}

// target finds the object a policy names. nil: not in this namespace, not of our class, or
// the group is not that of the kind.
func (r TargetRef) target(p *WafPolicy, targets map[string]client.Object) client.Object {
	group := "gateway.networking.k8s.io"
	if r.Kind == "Ingress" {
		group = networking.GroupName
	}
	if r.Group != "" && r.Group != group {
		return nil
	}
	return targets[r.Kind+" "+p.Namespace+"/"+r.Name]
}

// passwordNames lists the Secrets that something of ours refers to.
func (s *snapshot) passwordNames() map[types.NamespacedName]bool {
	out := map[types.NamespacedName]bool{}
	add := func(ns, name string) {
		if id, ok := secretID(ns, strings.TrimSpace(name)); ok {
			out[id] = true
		}
	}
	targets := s.policyTargets()
	for _, o := range targets {
		_, ingress := o.(*networking.Ingress)
		if name, ok := o.GetAnnotations()[ownPrefix+"auth-secret"]; ok {
			add(o.GetNamespace(), name)
		} else if ingress { // the names of ingress-nginx mean nothing on an HTTPRoute
			add(o.GetNamespace(), o.GetAnnotations()[nginxPrefix+"auth-secret"])
		}
	}
	for _, p := range s.policies {
		if p.Spec.Auth == nil || p.Spec.Auth.Basic == nil {
			continue
		}
		if slices.ContainsFunc(p.Spec.TargetRefs, func(r TargetRef) bool { return r.target(p, targets) != nil }) {
			add(p.Namespace, p.Spec.Auth.Basic.SecretName)
		}
	}
	return out
}

// readAccess fetches the Secrets with passwords that are new or were read a while ago.
func (g *gateway) readAccess(ctx context.Context, s *snapshot) error {
	p := &g.passwords
	if p.held == nil {
		p.held = map[types.NamespacedName]*heldSecret{}
	}
	wanted := s.passwordNames()
	for id := range p.held {
		if !wanted[id] {
			delete(p.held, id)
		}
	}
	var due []types.NamespacedName
	for id := range wanted {
		if p.held[id] == nil {
			p.held[id] = &heldSecret{}
		}
		if !p.held[id].due().After(p.time()) {
			due = append(due, id)
		}
	}
	// The one that has waited longest goes first: when the time is not enough for all, the
	// next pass goes on with the others.
	sort.Slice(due, func(i, j int) bool {
		a, b := p.held[due[i]], p.held[due[j]]
		if !a.at.Equal(b.at) {
			return a.at.Before(b.at)
		}
		return due[i].String() < due[j].String()
	})
	limited, cancel := context.WithTimeout(ctx, passwordsTime)
	defer cancel()
	for _, id := range due {
		if limited.Err() != nil {
			break
		}
		g.readPasswords(limited, id, p.held[id])
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	s.access = accessObjects{secrets: map[types.NamespacedName]*core.Secret{}, unread: map[types.NamespacedName]bool{}}
	for id := range wanted {
		if h := p.held[id]; h.secret != nil {
			s.access.secrets[id] = h.secret
		} else if !h.known {
			s.access.unread[id] = true
		}
	}
	return nil
}

func (g *gateway) readPasswords(ctx context.Context, id types.NamespacedName, h *heldSecret) {
	err := fmt.Errorf("there is no client for the API")
	secret := &core.Secret{}
	if g.direct != nil {
		err = g.direct.Get(ctx, id, secret)
	}
	h.at = g.passwords.time()
	switch {
	case err == nil:
		h.secret, h.known, h.failed = secret, true, false
	case apierrors.IsNotFound(err):
		h.secret, h.known, h.failed = nil, true, false
	default:
		if !h.failed {
			log.FromContext(ctx).Info("a Secret with passwords could not be read, what was read before stays in use", "secret", id.String(), "reason", err.Error())
		}
		h.failed = true
	}
}

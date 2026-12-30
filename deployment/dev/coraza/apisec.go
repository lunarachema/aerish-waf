package main

// api_security: what an API accepts. Unlike the attack inspection these are the owner's
// own rules, so they refuse in every mode of the site.
//
//   - require_auth: the header must be there. Whether it is valid is for the application.
//   - allowed_methods: everything else is refused.
//   - json_only: POST, PUT and PATCH with a body must send JSON.
//   - openapi: only the pages and methods of the owner's OpenAPI file exist. The Console
//     turns the file into expressions for the path. "check" also compares parameters and
//     JSON bodies with the file, and can watch before it refuses (apicontract.go).
//   - graphql: how much one GraphQL request may ask for (graphql.go).
//   - jwt: only with a valid token (jwt.go).
//
// A browser asks before a request to another site ("preflight", OPTIONS without login
// data). It passes when the request it announces would be allowed.

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
)

type apiSecurityCfg struct {
	Enabled     bool `json:"enabled"` // written by the Console, true when one of the rules is on
	RequireAuth struct {
		Enabled bool   `json:"enabled"`
		Header  string `json:"header"` // default Authorization
	} `json:"require_auth"`
	AllowedMethods []string      `json:"allowed_methods"`
	JSONOnly       bool          `json:"json_only"`
	OpenAPI        apiOpenAPICfg `json:"openapi"`
	GraphQL        graphqlCfg    `json:"graphql"`
	JWT            jwtCfg        `json:"jwt"`
}

type apiOpenAPICfg struct {
	Enabled    bool                       `json:"enabled"` // refuse other pages
	Rules      []apiOpenAPIRule           `json:"rules"`
	SpecName   string                     `json:"spec_name"`
	Check      string                     `json:"check"`       // parameters and JSON bodies: off | monitor | block
	OnlyListed bool                       `json:"only_listed"` // with check: also refuse names that the file does not list
	Schemas    map[string]json.RawMessage `json:"schemas"`     // shared schemas, see apischema.go
}

type apiOpenAPIRule struct {
	Method    string `json:"method"`
	PathRegex string `json:"pathRegex"` // ^/users/([^/]+)/?(\?.*)?$

	Params    []apiParamCfg `json:"params"`
	Body      *apiBodyCfg   `json:"body"`
	OpenQuery bool          `json:"open_query"` // the file allows any name in the query string
}

type apiRules struct {
	authHeader string          // "" = not needed
	methods    map[string]bool // nil = every method
	jsonOnly   bool
	pages      map[string][]pathPattern // by method; nil = every page
	contracts  *apiContracts            // nil = parameters and bodies are not compared
	graphql    *graphqlRules            // nil = GraphQL is not limited
	jwt        *jwtRules                // nil = tokens are not checked
}

// compileAPISecurity returns nil when the site has no such rule.
func compileAPISecurity(cfg apiSecurityCfg, report reportFunc) *apiRules {
	a := &apiRules{methods: methodSet(cfg.AllowedMethods), jsonOnly: cfg.JSONOnly}
	if cfg.RequireAuth.Enabled {
		if a.authHeader = strings.TrimSpace(cfg.RequireAuth.Header); a.authHeader == "" {
			a.authHeader = "Authorization"
		}
	}
	if cfg.OpenAPI.Enabled && len(cfg.OpenAPI.Rules) > 0 {
		a.pages = map[string][]pathPattern{}
		for i, rule := range cfg.OpenAPI.Rules {
			re, err := regexp.Compile(rule.PathRegex)
			method := strings.ToUpper(strings.TrimSpace(rule.Method))
			if err != nil || rule.PathRegex == "" || method == "" {
				report.at("api_security.openapi.rules", i, "pathRegex")("This entry does not work, so its page is refused.")
				continue
			}
			a.pages[method] = append(a.pages[method], pathPattern{fixedStart(rule.PathRegex), re})
		}
		if len(a.pages) == 0 {
			report("api_security.openapi.rules", "No entry works, so every request is refused.")
		}
	}
	a.contracts = compileContracts(cfg.OpenAPI, report)
	a.graphql = compileGraphQL(cfg.GraphQL, report)
	a.jwt = compileJWT(cfg.JWT, report)
	if a.authHeader == "" && a.methods == nil && !a.jsonOnly && a.pages == nil && a.contracts == nil && a.graphql == nil && a.jwt == nil {
		return nil
	}
	return a
}

func (a *apiRules) check(r *http.Request) *refusal {
	if a == nil || strings.HasPrefix(r.URL.Path, acmeChallengePrefix) {
		return nil
	}
	methods, preflight := methodReadings(r), isPreflight(r)
	if preflight {
		methods = []string{strings.ToUpper(strings.TrimSpace(r.Header.Get("Access-Control-Request-Method")))}
	}
	if a.authHeader != "" && !preflight && strings.TrimSpace(r.Header.Get(a.authHeader)) == "" {
		return refuse("api_security", "the header "+a.authHeader+" is missing")
	}
	for _, m := range methods {
		if a.methods != nil && !a.methods[m] && !(m == http.MethodHead && a.methods[http.MethodGet]) {
			return refuse("api_security", "the method "+m+" is not allowed")
		}
		if a.pages != nil && !a.knowsPage(r, m) {
			return refuse("api_security", "not in the OpenAPI file: "+m+" "+r.URL.Path)
		}
	}
	if a.jsonOnly && !sendsJSON(r) {
		return refuse("api_security", r.Method+" without JSON")
	}
	return nil
}

func isPreflight(r *http.Request) bool {
	return r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" && r.Header.Get("Origin") != ""
}

// pathPattern is the expression for one page. A document can have thousands of them, so the
// letters every fitting path begins with are compared first.
type pathPattern struct {
	start string
	re    *regexp.Regexp
}

// match returns the path and what the brackets of the expression found; nil = another page.
func (p pathPattern) match(path string) []string {
	if !strings.HasPrefix(path, p.start) {
		return nil
	}
	return p.re.FindStringSubmatch(path)
}

// fixedStart reads the letters after "^" up to the first one with a meaning.
func fixedStart(expression string) string {
	rest, ok := strings.CutPrefix(expression, "^")
	if !ok || strings.Contains(rest, "|") {
		return ""
	}
	var start []byte
	for i := 0; i < len(rest); i++ {
		c, before := rest[i], len(start)
		switch {
		case strings.IndexByte(`*+?{`, c) >= 0: // about the letter before
			return string(start[:max(0, before-1)])
		case c == '\\' && i+1 < len(rest) && strings.IndexByte(`/-.+*?()[]{}^$ `, rest[i+1]) >= 0:
			i++
			start = append(start, rest[i])
		case c >= 0x80 || strings.IndexByte(`\.()[]^$`, c) >= 0:
			return string(start)
		default:
			start = append(start, c)
		}
	}
	return string(start)
}

// knowsPage: every way an origin may read the path must be in the list. Otherwise
// /users/..%2fadmin would pass as a page below /users/.
func (a *apiRules) knowsPage(r *http.Request, method string) bool {
	rules := a.pages[method]
	if method == http.MethodHead {
		rules = append(rules[:len(rules):len(rules)], a.pages[http.MethodGet]...)
	}
	for _, path := range pathReadings(r) {
		known := false
		for _, p := range rules {
			if known = p.match(path) != nil; known {
				break
			}
		}
		if !known {
			return false
		}
	}
	return true
}

// sendsJSON: a request with several Content-Type headers is read in different ways, so
// all of them have to say JSON.
func sendsJSON(r *http.Request) bool {
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
	default:
		return true
	}
	if r.ContentLength == 0 {
		return true
	}
	values := r.Header.Values("Content-Type")
	for _, value := range values {
		mediaType, _, _ := strings.Cut(strings.ToLower(value), ";")
		mediaType = strings.TrimSpace(mediaType)
		if strings.ContainsAny(mediaType, ", ") || mediaType != "application/json" && !strings.HasSuffix(mediaType, "+json") {
			return false
		}
	}
	return len(values) > 0
}

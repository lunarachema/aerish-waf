package main

// Does a request fit what the owner's OpenAPI file says about its page? The Console turns
// the file into rules (api_security.openapi.rules): the parameters in path, query and
// headers, and what a body may contain.
//
// Files are often older than the application they describe. So "check" can be "monitor":
// what does not fit is recorded, and the request goes on.
//
// Limits: a JSON body is read completely before the origin hears of the request, so it may
// have at most jsonCheckMax. A larger one, and one that takes too long to check
// (jsoncheck.go), does not fit. Forms and files are only compared by their type.

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const jsonCheckMax = mostHeld

type apiParamCfg struct {
	In       string          `json:"in"` // path | query | header
	Name     string          `json:"name"`
	Group    int             `json:"group"` // path: which bracket of pathRegex holds it, from 1
	Required bool            `json:"required"`
	Style    string          `json:"style"` // how a list or object is written: "" | comma | space | pipe | deep | json
	Schema   json.RawMessage `json:"schema"`
}

type apiBodyCfg struct {
	Required bool                       `json:"required"`
	Types    map[string]json.RawMessage `json:"types"` // by media type; {} = only the type is compared
}

type apiContracts struct {
	pages      map[string][]*apiPage // by method, the page with the fewest variable parts first
	monitor    bool
	onlyListed bool
}

type apiPage struct {
	path      pathPattern
	params    []apiParam
	openQuery bool
	body      *apiBody
}

type apiParam struct {
	apiParamCfg
	schema *apiSchema
	list   bool
	label  string
}

type apiBody struct {
	required bool
	types    map[string]*apiSchema
}

const oldDescription = "The stored API description only has addresses. Upload it again to compare parameters and content."

func compileContracts(cfg apiOpenAPICfg, report reportFunc) *apiContracts {
	mode := strings.ToLower(strings.TrimSpace(cfg.Check))
	if mode != "monitor" && mode != "block" {
		if mode != "" && mode != "off" {
			report("api_security.openapi.check", "Unknown value, so parameters and content are not compared.")
		}
		return nil
	}
	if cfg.Schemas == nil {
		report("api_security.openapi.check", oldDescription)
		return nil
	}
	told := map[string]bool{}
	schemas := newSchemaCompiler(cfg.Schemas, func(message string) {
		if !told[message] && len(told) < 50 {
			told[message] = true
			report("api_security.openapi.schemas", message)
		}
	})
	c := &apiContracts{pages: map[string][]*apiPage{}, monitor: mode == "monitor", onlyListed: cfg.OnlyListed}
	for i, rule := range cfg.Rules {
		re, err := regexp.Compile(rule.PathRegex)
		method := strings.ToUpper(strings.TrimSpace(rule.Method))
		if err != nil || rule.PathRegex == "" || method == "" {
			if !cfg.Enabled { // else compileAPISecurity has said so
				report.at("api_security.openapi.rules", i, "pathRegex")("This entry does not work, so its page is not compared.")
			}
			continue
		}
		page := &apiPage{path: pathPattern{fixedStart(rule.PathRegex), re}, openQuery: rule.OpenQuery}
		where := method + " " + rule.PathRegex
		for n, p := range rule.Params {
			at := report.at("api_security.openapi.rules", i, "params["+itoa(n)+"]")
			in := strings.ToLower(p.In)
			if p.Name == "" || in != "path" && in != "query" && in != "header" || in == "path" && (p.Group < 1 || p.Group > re.NumSubexp()) {
				at("This parameter does not work, so it is not compared.")
				continue
			}
			p.In = in
			page.params = append(page.params, apiParam{apiParamCfg: p, schema: schemas.compile(p.Schema, where+" "+p.Name), label: in + " " + safeName(p.Name)})
		}
		if rule.Body != nil {
			page.body = &apiBody{required: rule.Body.Required, types: map[string]*apiSchema{}}
			for kind, text := range rule.Body.Types {
				page.body.types[strings.ToLower(strings.TrimSpace(kind))] = schemas.compile(text, where)
			}
		}
		c.pages[method] = append(c.pages[method], page)
	}
	schemas.finish()
	for _, pages := range c.pages {
		// /siswa/baru is its own page, although /siswa/{id} fits as well.
		slices.SortStableFunc(pages, func(a, b *apiPage) int { return cmp.Compare(a.path.re.NumSubexp(), b.path.re.NumSubexp()) })
		for _, page := range pages {
			for i := range page.params {
				page.params[i].list = page.params[i].schema.takesList()
			}
		}
	}
	return c
}

// compare runs the checks that cost more or may have to read the body: the token first, then
// what the body holds. The first thing that is only observed is the one that is recorded.
func (a *apiRules) compare(r *http.Request, grpc bool) (refused, observed *refusal) {
	if a == nil || isPreflight(r) || strings.HasPrefix(r.URL.Path, acmeChallengePrefix) {
		return nil, nil
	}
	if refused, observed = a.jwt.check(r); refused != nil || grpc {
		return refused, observed
	}
	refused, more := a.contracts.check(r)
	if observed == nil {
		observed = more
	}
	if refused != nil {
		return refused, nil
	}
	refused, more = a.graphql.check(r)
	if observed == nil {
		observed = more
	}
	return refused, observed
}

// check returns what does not fit: refused, or observed when the site only watches.
func (c *apiContracts) check(r *http.Request) (refused, observed *refusal) {
	if c == nil {
		return nil, nil
	}
	no := c.mismatch(r)
	if no == nil {
		return nil, nil
	}
	if no.unread != nil {
		busy := errNoHeavyTurn // also for a visitor who left, and reads no answer
		_ = errors.As(no.unread, &busy)
		return &refusal{status: http.StatusServiceUnavailable, threat: overloadThreat, busy: busy}, nil
	}
	refused = refuse("api_security", "against the API description: "+no.String())
	if c.monitor {
		return nil, refused
	}
	return refused, nil
}

func (c *apiContracts) mismatch(r *http.Request) *mismatch {
	var compared []*apiPage
	for _, method := range methodReadings(r) {
		for _, path := range pathReadings(r) {
			page, groups := c.find(method, path)
			if page == nil {
				continue // unknown pages are for "enabled"
			}
			if no := page.checkPath(groups); no != nil {
				return no
			}
			if slices.Contains(compared, page) {
				continue
			}
			compared = append(compared, page)
			if no := page.checkQuery(r.URL.RawQuery, c.onlyListed); no != nil {
				return no
			}
			if no := page.checkHeaders(r.Header); no != nil {
				return no
			}
			if no := page.checkBody(r, method, c.onlyListed); no != nil {
				return no
			}
		}
	}
	return nil
}

func (c *apiContracts) find(method, path string) (*apiPage, []string) {
	for _, page := range c.pages[method] {
		if groups := page.path.match(path); groups != nil {
			return page, groups
		}
	}
	if method == http.MethodHead {
		return c.find(http.MethodGet, path)
	}
	return nil, nil
}

// ---- Parameters ------------------------------------------------------------------------------

func (page *apiPage) checkPath(groups []string) *mismatch {
	for i := range page.params {
		if p := &page.params[i]; p.In == "path" {
			if no := p.check([]string{groups[p.Group]}); no != nil {
				return no
			}
		}
	}
	return nil
}

func (page *apiPage) checkHeaders(h http.Header) *mismatch {
	for i := range page.params {
		if p := &page.params[i]; p.In == "header" {
			if no := p.check(h.Values(p.Name)); no != nil {
				return no
			}
		}
	}
	return nil
}

type queryPair struct{ name, value string }

func (page *apiPage) checkQuery(raw string, onlyListed bool) *mismatch {
	var pairs []queryPair
	for _, part := range strings.Split(raw, "&") {
		if name, value, _ := strings.Cut(part, "="); part != "" {
			pairs = append(pairs, queryPair{decodePercent(name, true), decodePercent(value, true)})
		}
	}
	for i := range page.params {
		p := &page.params[i]
		if p.In != "query" {
			continue
		}
		var no *mismatch
		if p.Style == "deep" {
			no = p.checkDeep(pairs)
		} else {
			var values []string
			for _, pair := range pairs {
				if pair.name == p.Name {
					values = append(values, pair.value)
				}
			}
			no = p.check(values)
		}
		if no != nil {
			return no
		}
	}
	if !onlyListed || page.openQuery {
		return nil
	}
	for _, pair := range pairs {
		if !slices.ContainsFunc(page.params, func(p apiParam) bool {
			return p.In == "query" && (p.Name == pair.name || p.Style == "deep" && strings.HasPrefix(pair.name, p.Name+"["))
		}) {
			return problemAt("query "+safeName(pair.name), notListed)
		}
	}
	return nil
}

func (p *apiParam) check(values []string) *mismatch {
	if len(values) == 0 {
		if p.Required {
			return problemAt(p.label, "is missing")
		}
		return nil
	}
	if p.schema == nil || p.schema.anything {
		return nil
	}
	if !p.list || p.Style == "json" {
		for _, value := range values { // whichever of several the application uses
			if no := p.checkOne(value); no != nil {
				return no
			}
		}
		return nil
	}
	if by := map[string]string{"comma": ",", "space": " ", "pipe": "|"}[p.Style]; by != "" {
		var all []string
		for _, value := range values {
			all = append(all, strings.Split(value, by)...)
		}
		values = all
	}
	entries := p.schema.entries()
	list := []byte{'['}
	for i, value := range values {
		if i > 0 {
			list = append(list, ',')
		}
		list = append(list, asJSON(entries, value)...)
	}
	return newSchemaRun(append(list, ']'), false).matches(p.schema, p.label)
}

func (p *apiParam) checkOne(value string) *mismatch {
	if p.Style == "json" {
		if !json.Valid([]byte(value)) {
			return problemAt(p.label, "is not valid JSON")
		}
		return newSchemaRun([]byte(value), false).matches(p.schema, p.label)
	}
	return newSchemaRun(asJSON(p.schema, value), false).matches(p.schema, p.label)
}

// checkDeep: filter[status]=aktif&filter[kelas]=7 is an object.
func (p *apiParam) checkDeep(pairs []queryPair) *mismatch {
	var fields [][]byte
	for _, pair := range pairs {
		name, ok := strings.CutPrefix(pair.name, p.Name+"[")
		if !ok || !strings.HasSuffix(name, "]") {
			continue
		}
		name = strings.TrimSuffix(name, "]")
		var field *apiSchema
		if p.schema != nil {
			field = p.schema.fields[name]
		}
		quoted, _ := json.Marshal(name)
		fields = append(fields, slices.Concat(quoted, []byte{':'}, asJSON(field, pair.value)))
	}
	if len(fields) == 0 {
		return p.check(nil)
	}
	return newSchemaRun(slices.Concat([]byte{'{'}, bytes.Join(fields, []byte{','}), []byte{'}'}), false).matches(p.schema, p.label)
}

var jsonLiteral = regexp.MustCompile(`^(?:-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)$`)

// asJSON writes the text of a parameter as the JSON value that the schema means by it: 5 is
// a number for one page and the name of a class for another.
func asJSON(s *apiSchema, value string) []byte {
	text, _ := json.Marshal(value)
	if s == nil {
		return text
	}
	literal := []byte(value)
	if value == "" {
		literal = []byte("null")
	} else if len(value) > 400 || !jsonLiteral.MatchString(value) {
		return text
	}
	bad := newSchemaRun(text, false).matches(s, "")
	if bad == nil {
		return text
	}
	if no := newSchemaRun(literal, false).matches(s, ""); no == nil || bad.kind && !no.kind {
		return literal
	}
	return text
}

// ---- Bodies ----------------------------------------------------------------------------------

func bodyProblem(problem string) *mismatch { return problemAt("body", problem) }

func (page *apiPage) checkBody(r *http.Request, method string, onlyListed bool) *mismatch {
	body := page.body
	empty := r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0
	switch {
	case method == http.MethodHead, empty && (body == nil || !body.required), body == nil && !onlyListed:
		return nil
	case empty:
		return bodyProblem("is missing")
	case body == nil:
		if r.ContentLength < 0 {
			if text, _ := readBody(r, 1); len(text) == 0 {
				return nil
			}
		}
		return bodyProblem(notListed)
	}
	types := r.Header.Values("Content-Type")
	media, _ := mediaType(r.Header.Get("Content-Type"))
	for _, other := range types[min(1, len(types)):] {
		if kind, _ := mediaType(other); kind != media {
			return bodyProblem("has contradicting types")
		}
	}
	schema, known := body.schemaFor(media)
	isJSON := strings.Contains(media, "json") && !strings.Contains(media, "jsonl") && !strings.Contains(media, "ndjson") && !strings.Contains(media, "json-seq")
	if known && (schema == nil || schema.anything || !isJSON) {
		return nil
	}
	most := jsonCheckMax
	if !known {
		most = 1 // enough to see whether anything was sent
	}
	text, whole := readBody(r, most)
	if busy := bodyRefusal(r); busy != nil {
		return &mismatch{at: &place{label: "body"}, problem: "was not read", unread: busy}
	}
	switch {
	case len(text) == 0:
		if whole && body.required {
			return bodyProblem("is missing")
		}
		return nil // nothing was sent, or it broke off: whoever reads it next sees that
	case !known && media == "":
		return bodyProblem("has no type")
	case !known:
		return bodyProblem("has a type that is not in the description: " + safeName(media))
	case len(text) > jsonCheckMax:
		return bodyProblem("is larger than 4 MB and cannot be checked")
	case !whole:
		return nil
	}
	if coding := strings.TrimSpace(r.Header.Get("Content-Encoding")); coding != "" && !strings.EqualFold(coding, "identity") {
		return bodyProblem("is compressed and cannot be checked")
	}
	text = bytes.TrimPrefix(text, utf8BOM)
	var no *mismatch
	err := inTurn(r, turn{heavy: heavy(len(text), 0)}, func() {
		if !utf8.Valid(text) || !json.Valid(text) {
			no = bodyProblem("is not valid JSON")
			return
		}
		no = newSchemaRun(text, onlyListed).matches(schema, "body")
	})
	if err != nil {
		return &mismatch{at: &place{label: "body"}, problem: "was not checked", unread: err}
	}
	return no
}

func (b *apiBody) schemaFor(media string) (*apiSchema, bool) {
	group, _, _ := strings.Cut(media, "/")
	for _, kind := range []string{media, group + "/*", "*/*"} {
		if s, ok := b.types[kind]; ok && media != "" {
			return s, true
		}
	}
	return nil, false
}

// readBody reads up to most bytes, and one more that shows that there is more. All of it is
// put back for the inspection and the origin. whole: the body ended properly.
func readBody(r *http.Request, most int) (text []byte, whole bool) {
	text, err := io.ReadAll(io.LimitReader(countedBody(r), int64(most)+1))
	rest := io.Reader(r.Body)
	if err != nil {
		rest = failedReader{err}
	}
	r.Body = &peekedBody{io.MultiReader(bytes.NewReader(text), rest), r.Body, text[:min(len(text), maxFieldBody)]}
	return text, err == nil && len(text) <= most
}

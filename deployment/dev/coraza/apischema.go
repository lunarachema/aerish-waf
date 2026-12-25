package main

// The schemas of the owner's OpenAPI file, ready to check JSON with (jsoncheck.go).
//
// They come from the Console (lib/openapi-read.js), which turns OpenAPI 3.0 and 3.1 into
// one form: JSON Schema 2020-12 without anchors, where "$ref" is the name of a shared
// schema, and with "nullable" as the only addition. A keyword that is not known here is
// reported, because it would be a check that the owner expects and does not get.

import (
	"bytes"
	"encoding/json"
	"maps"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// jsonKind is a set of JSON types.
type jsonKind uint8

const (
	kindNull jsonKind = 1 << iota
	kindBool
	kindInteger // a number without a fraction, also 5.0
	kindNumber  // a number with one
	kindString
	kindArray
	kindObject
)

var kindsByName = map[string]jsonKind{
	"null": kindNull, "boolean": kindBool, "integer": kindInteger, "number": kindInteger | kindNumber,
	"string": kindString, "array": kindArray, "object": kindObject,
}

// apiSchema: every part is optional, and nil or -1 means "not limited".
type apiSchema struct {
	anything, never, nullable bool

	kinds  jsonKind
	wanted string // the types as the file names them
	enum   map[string]bool

	least, most, above, below, step *jsonNumber
	minLength, maxLength            int
	pattern                         *regexp.Regexp
	format                          *textFormat

	prefix                   []*apiSchema
	items, contains          *apiSchema
	minItems, maxItems       int
	minContains, maxContains int
	unique                   bool

	fields               map[string]*apiSchema
	patterns             []patternFields
	extra                *apiSchema // additionalProperties
	closed, open         bool       // unevaluatedProperties: false, true
	fieldNames           *apiSchema
	required             map[string]int // number of each name
	requiredNames        []string
	needs                map[string][]string // dependentRequired
	needsForm            map[string]*apiSchema
	minFields, maxFields int

	all, any, one          []*apiSchema
	ref                    *apiSchema // beside other keywords; alone it is replaced by its target
	not, when, then, other *apiSchema

	listedOnce sync.Once
	listed     *listedNames
}

type patternFields struct {
	name   *regexp.Regexp
	schema *apiSchema
}

type textFormat struct {
	name string
	fits func(string) bool
}

var textFormats = map[string]func(string) bool{
	"date":      func(s string) bool { _, err := time.Parse(time.DateOnly, s); return err == nil },
	"date-time": func(s string) bool { _, err := time.Parse(time.RFC3339, strings.ToUpper(s)); return err == nil },
	"uuid":      regexp.MustCompile(`^(?i)[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`).MatchString,
	"email":     regexp.MustCompile(`^.+@[^\s@]+$`).MatchString,
	"ipv4":      func(s string) bool { a, err := netip.ParseAddr(s); return err == nil && a.Is4() },
	"ipv6":      func(s string) bool { a, err := netip.ParseAddr(s); return err == nil && a.Is6() && a.Zone() == "" },
}

// ---- Numbers -------------------------------------------------------------------------------

// jsonNumber keeps whole numbers exactly: a float64 mixes up long account numbers.
type jsonNumber struct {
	exact bool // whole holds the value
	whole int64
	near  float64
}

func parseNumber(s string) jsonNumber {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return jsonNumber{true, n, float64(n)}
	}
	f, _ := strconv.ParseFloat(s, 64) // 1e999 becomes infinite, which is what a limit needs
	if f == math.Trunc(f) && math.Abs(f) < 1<<63 {
		return jsonNumber{true, int64(f), f}
	}
	return jsonNumber{near: f}
}

func (n jsonNumber) kind() jsonKind {
	if n.near == math.Trunc(n.near) {
		return kindInteger
	}
	return kindNumber
}

func (n jsonNumber) less(o jsonNumber) bool {
	if n.exact && o.exact {
		return n.whole < o.whole
	}
	return n.near < o.near
}

func (n jsonNumber) multipleOf(step jsonNumber) bool {
	if n.exact && step.exact {
		return n.whole%step.whole == 0
	}
	q := n.near / step.near
	return math.Abs(q) >= 1<<53 || math.Abs(q-math.Round(q)) <= 1e-9*max(1, math.Abs(q))
}

func (n jsonNumber) String() string {
	if n.exact {
		return strconv.FormatInt(n.whole, 10)
	}
	return strconv.FormatFloat(n.near, 'g', -1, 64)
}

// ---- Compiling -----------------------------------------------------------------------------

type schemaCompiler struct {
	named  map[string]json.RawMessage
	done   map[string]*apiSchema
	every  []*apiSchema
	report func(message string)
}

func newSchemaCompiler(named map[string]json.RawMessage, report func(string)) *schemaCompiler {
	return &schemaCompiler{named: named, done: map[string]*apiSchema{}, report: report}
}

func (c *schemaCompiler) blank() *apiSchema {
	s := &apiSchema{minLength: -1, maxLength: -1, minItems: -1, maxItems: -1, minContains: -1, maxContains: -1, minFields: -1, maxFields: -1}
	c.every = append(c.every, s)
	return s
}

func (c *schemaCompiler) byName(name string) *apiSchema {
	if s := c.done[name]; s != nil {
		return s
	}
	s := c.blank()
	c.done[name] = s // before it is read, because a schema may contain itself
	if text, ok := c.named[name]; ok {
		c.read(s, text, name)
	} else {
		c.report("The schema " + clip(name, 80) + " is missing, so nothing is checked where it is used.")
		s.anything = true
	}
	return s
}

// compile returns nil for a missing schema, which means that anything fits.
func (c *schemaCompiler) compile(text json.RawMessage, where string) *apiSchema {
	if len(text) == 0 || string(text) == "null" {
		return nil
	}
	var only struct {
		Ref string `json:"$ref"`
	}
	if bytes.Contains(text, []byte(`"$ref"`)) && bytes.Count(text, []byte(`:`)) == 1 && json.Unmarshal(text, &only) == nil && only.Ref != "" {
		return c.byName(only.Ref)
	}
	s := c.blank()
	c.read(s, text, where)
	return s
}

func (c *schemaCompiler) read(s *apiSchema, text json.RawMessage, where string) {
	switch strings.TrimSpace(string(text)) {
	case "true":
		s.anything = true
		return
	case "false":
		s.never = true
		return
	}
	var words map[string]json.RawMessage
	if err := json.Unmarshal(text, &words); err != nil {
		c.report("The schema at " + clip(where, 120) + " cannot be read, so nothing is checked there.")
		s.anything = true
		return
	}
	s.anything = len(words) == 0
	for _, word := range slices.Sorted(maps.Keys(words)) {
		if problem := c.word(s, word, words[word], where+"/"+word); problem != "" {
			c.report(problem + " (" + clip(where, 120) + ")")
		}
	}
}

func (c *schemaCompiler) word(s *apiSchema, word string, v json.RawMessage, where string) (problem string) {
	into := func(to any) {
		if json.Unmarshal(v, to) != nil {
			problem = "The value of " + word + " cannot be read, so it is not checked."
		}
	}
	number := func(to **jsonNumber) {
		var n json.Number
		if into(&n); problem == "" && n != "" {
			parsed := parseNumber(n.String())
			*to = &parsed
		}
	}
	count := func(to *int) {
		var n float64
		if into(&n); problem == "" && n >= 0 && n < 1<<40 {
			*to = int(n)
		}
	}
	list := func(to *[]*apiSchema) {
		var all []json.RawMessage
		into(&all)
		for i, x := range all {
			*to = append(*to, c.sub(x, where+"/"+strconv.Itoa(i)))
		}
	}
	byName := func(to *map[string]*apiSchema) {
		var all map[string]json.RawMessage
		into(&all)
		*to = make(map[string]*apiSchema, len(all))
		for name, x := range all {
			(*to)[name] = c.sub(x, where+"/"+name)
		}
	}
	switch word {
	case "$ref":
		var name string
		if into(&name); problem == "" {
			s.ref = c.byName(name)
		}
	case "type":
		var names []string
		if json.Unmarshal(v, &names) != nil {
			names = []string{""}
			into(&names[0])
		}
		for _, name := range names {
			if kindsByName[name] == 0 {
				s.kinds, s.wanted = 0, ""
				return "The type " + clip(name, 40) + " is not known, so the type is not checked."
			}
			s.kinds |= kindsByName[name]
		}
		s.wanted = strings.Join(names, " or ")
	case "nullable":
		into(&s.nullable)
	case "enum":
		var all []json.RawMessage
		into(&all)
		s.enum = make(map[string]bool, len(all))
		for _, x := range all {
			run := newSchemaRun(x, false)
			text, _ := run.plain(run.space(0), 0)
			s.enum[text] = true
		}
	case "minimum":
		number(&s.least)
	case "maximum":
		number(&s.most)
	case "exclusiveMinimum":
		number(&s.above)
	case "exclusiveMaximum":
		number(&s.below)
	case "multipleOf":
		if number(&s.step); s.step != nil && s.step.near <= 0 {
			s.step, problem = nil, "multipleOf must be larger than 0, so it is not checked."
		}
	case "minLength":
		count(&s.minLength)
	case "maxLength":
		count(&s.maxLength)
	case "pattern":
		var text string
		into(&text)
		re, err := regexp.Compile(text)
		if err != nil {
			return "This pattern cannot be used here, so it is not checked: " + clip(text, 80)
		}
		s.pattern = re
	case "format":
		var name string
		into(&name)
		fits := textFormats[name]
		if fits == nil && name != "int32" && name != "int64" {
			return "The format " + clip(name, 40) + " is not checked."
		}
		s.format = &textFormat{name, fits}
	case "prefixItems":
		list(&s.prefix)
	case "items":
		s.items = c.sub(v, where)
	case "contains":
		s.contains = c.sub(v, where)
	case "minItems":
		count(&s.minItems)
	case "maxItems":
		count(&s.maxItems)
	case "minContains":
		count(&s.minContains)
	case "maxContains":
		count(&s.maxContains)
	case "uniqueItems":
		into(&s.unique)
	case "properties":
		byName(&s.fields)
	case "patternProperties":
		var all map[string]*apiSchema
		byName(&all)
		for text, x := range all {
			re, err := regexp.Compile(text)
			if err != nil {
				// Fields it is meant for would otherwise look unknown.
				s.extra = &apiSchema{anything: true}
				problem = "This pattern cannot be used here, so it is not checked: " + clip(text, 80)
				continue
			}
			s.patterns = append(s.patterns, patternFields{re, x})
		}
	case "additionalProperties":
		if s.extra == nil {
			s.extra = c.sub(v, where)
		}
	case "unevaluatedProperties":
		var allowed bool
		if json.Unmarshal(v, &allowed) != nil {
			allowed, problem = true, "unevaluatedProperties is only checked when it is false."
		}
		s.closed, s.open = !allowed, allowed
	case "propertyNames":
		s.fieldNames = c.sub(v, where)
	case "required":
		into(&s.requiredNames)
		slices.Sort(s.requiredNames)
		s.requiredNames = slices.Compact(s.requiredNames)
		s.required = make(map[string]int, len(s.requiredNames))
		for i, name := range s.requiredNames {
			s.required[name] = i
		}
	case "dependentRequired":
		into(&s.needs)
	case "dependentSchemas":
		byName(&s.needsForm)
	case "minProperties":
		count(&s.minFields)
	case "maxProperties":
		count(&s.maxFields)
	case "allOf":
		list(&s.all)
	case "anyOf":
		list(&s.any)
	case "oneOf":
		list(&s.one)
	case "not":
		s.not = c.sub(v, where)
	case "if":
		s.when = c.sub(v, where)
	case "then":
		s.then = c.sub(v, where)
	case "else":
		s.other = c.sub(v, where)
	default:
		return clip(word, 40) + " is not checked."
	}
	return problem
}

// sub is compile for a place where a schema has to stand.
func (c *schemaCompiler) sub(text json.RawMessage, where string) *apiSchema {
	if s := c.compile(text, where); s != nil {
		return s
	}
	return &apiSchema{anything: true}
}

// beside calls do for every schema that s applies to the very same value.
func (s *apiSchema) beside(do func(at **apiSchema)) {
	for _, list := range [][]*apiSchema{s.all, s.any, s.one} {
		for i := range list {
			do(&list[i])
		}
	}
	for name, x := range s.needsForm {
		do(&x)
		s.needsForm[name] = x
	}
	for _, at := range []**apiSchema{&s.ref, &s.not, &s.when, &s.then, &s.other} {
		if *at != nil {
			do(at)
		}
	}
}

// finish takes out references of a schema to itself for the same value ("A is A or B"):
// they add nothing, and following them would never end.
func (c *schemaCompiler) finish() {
	const open, closed = 1, 2
	state := map[*apiSchema]int{}
	var visit func(s *apiSchema)
	visit = func(s *apiSchema) {
		state[s] = open
		s.beside(func(at **apiSchema) {
			switch state[*at] {
			case open:
				c.report("A schema that refers to itself without a field in between is not checked.")
				*at = &apiSchema{anything: true}
			case 0:
				visit(*at)
			}
		})
		state[s] = closed
	}
	for _, s := range c.every {
		if state[s] == 0 {
			visit(s)
		}
	}
}

// ---- Names that the file lists ---------------------------------------------------------------

type listedNames struct {
	names    map[string]bool
	patterns []*regexp.Regexp
	open     bool // additionalProperties allows others
}

func (l *listedNames) none() bool { return len(l.names)+len(l.patterns) == 0 }

func (l *listedNames) has(name string) bool {
	return l.names[name] || slices.ContainsFunc(l.patterns, func(re *regexp.Regexp) bool { return re.MatchString(name) })
}

// names lists the fields an object may have by any part of the schema, also by a form
// (anyOf, oneOf, if) that did not fit: such a field is at least known to the file.
func (s *apiSchema) names() *listedNames {
	s.listedOnce.Do(func() {
		l := &listedNames{names: map[string]bool{}}
		s.collect(l)
		s.listed = l
	})
	return s.listed
}

func (s *apiSchema) collect(l *listedNames) {
	s.together(func(part *apiSchema) bool {
		for name := range part.fields {
			l.names[name] = true
		}
		for _, p := range part.patterns {
			l.patterns = append(l.patterns, p.name)
		}
		l.open = l.open || part.open || part.extra != nil && !part.extra.never
		return true
	})
}

// together calls do for s and for every schema that can apply to the same value, except
// what is under "not". Each one is visited once: in a document whose schemas refer to each
// other in many layers there are more ways through than anybody can go. do returns false
// when the schemas below are of no interest.
func (s *apiSchema) together(do func(part *apiSchema) bool) {
	seen := map[*apiSchema]bool{}
	var visit func(part *apiSchema)
	visit = func(part *apiSchema) {
		if seen[part] {
			return
		}
		if seen[part] = true; do(part) {
			not := part.not
			part.beside(func(at **apiSchema) {
				if *at != not {
					visit(*at)
				}
			})
		}
	}
	visit(s)
}

// plainObject: the whole schema of an object is in one place, so its fields can be
// compared with the list while they are read.
func (s *apiSchema) plainObject() bool {
	return s.ref == nil && len(s.all)+len(s.any)+len(s.one)+len(s.needsForm) == 0 && s.when == nil
}

// takesList: the schema names "array" as a possible type.
func (s *apiSchema) takesList() (yes bool) {
	if s == nil {
		return false
	}
	s.together(func(part *apiSchema) bool {
		yes = yes || part.kinds&kindArray != 0
		return part.kinds == 0
	})
	return yes
}

// entries is the schema for the entries of a list; nil = anything.
func (s *apiSchema) entries() (found *apiSchema) {
	s.together(func(part *apiSchema) bool {
		if found == nil {
			found = part.items
		}
		return found == nil
	})
	return found
}

func clip(s string, most int) string {
	if r := []rune(s); len(r) > most {
		return string(r[:most]) + "..."
	}
	return s
}

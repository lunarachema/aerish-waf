package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"mime/multipart"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"
)

// apiRulesFrom compiles the api_security of a site as the Console writes it.
func apiRulesFrom(t testing.TB, text string) (a *apiRules, problems []string) {
	t.Helper()
	var cfg apiSecurityCfg
	if err := json.Unmarshal([]byte(text), &cfg); err != nil {
		t.Fatal(err)
	}
	a = compileAPISecurity(cfg, func(field, message string) { problems = append(problems, field+": "+message) })
	return a, problems
}

func aliases(n int, field string) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "a%d: %s ", i, field)
	}
	return b.String()
}

func nested(n int) string { return strings.Repeat("{a", n) + strings.Repeat("}", n) }

// schemaQuestion is what GraphiQL and code generators ask, with the fragments they use.
var schemaQuestion = `query IntrospectionQuery { __schema { queryType { name } types { ...FullType } directives { name args { ...InputValue } } } }
fragment FullType on __Type { kind name fields(includeDeprecated: true) { name args { ...InputValue } type { ...TypeRef } } inputFields { ...InputValue } }
fragment InputValue on __InputValue { name type { ...TypeRef } defaultValue }
fragment TypeRef on __Type { kind name ` + strings.Repeat("ofType { kind name ", 9) + strings.Repeat("}", 9) + ` }`

func TestGraphQLCounts(t *testing.T) {
	const unfinished, stranger = graphqlUnfinished, graphqlStranger
	for name, c := range map[string]struct {
		text                  string
		depth, aliases, roots int
		schema                bool
		problem               string
	}{
		"short":               {text: `{ a }`, depth: 1, roots: 1},
		"three levels":        {text: `query Q($id: ID! = 5) @x(a: {b: 1}) { a(id: $id) { b c { d } } e }`, depth: 3, roots: 2},
		"no spaces":           {text: `{a{b{c}}d}`, depth: 3, roots: 2},
		"aliases":             {text: `mutation { a: login(u: "x") { t } b: login(u: "y") { t: token } }`, depth: 2, aliases: 3, roots: 2},
		"alias far away":      {text: "{ a , # : \n , : login }", depth: 1, aliases: 1, roots: 1},
		"names in values":     {text: `{ a(x: {b: {c: [{d: e}]}}, y: f) @include(if: $g) { h } }`, depth: 2, roots: 1},
		"brackets in texts":   {text: `{ a(x: "}{{{ \" {{", y: """ {{ \""" {{ " "" """) { b } }`, depth: 2, roots: 1},
		"empty texts":         {text: `{ a(x: "", y: """""") { b } }`, depth: 2, roots: 1},
		"backslash at end":    {text: `{ a(x: "\\") { b } c(y: """\\""" ) { d } """ ) { e } }`, depth: 2, roots: 2},
		"comment":             {text: "{ a # { { {\n { b } }", depth: 2, roots: 1},
		"byte order mark":     {text: "\ufeff{ a \ufeff{ b } }", depth: 2, roots: 1},
		"unicode":             {text: `{ a(x: "\u{1F600} \u00e9 é", y: "\uD83D\uDE00") { b } }`, depth: 2, roots: 1},
		"described":           {text: `"What it does" query Q("the {number}" $n: Int) { a } """More {""" fragment F on T { b { c } }`, depth: 1, roots: 1},
		"not null":            {text: `{ a! { b[!]! c? } }`, depth: 2, roots: 1},
		"inline fragments":    {text: `{ ... on Query { a { ... { b } ... @include(if: true) { c { d } } } } ... @skip(if: false) { e } }`, depth: 3, roots: 2},
		"fragment":            {text: `{ a { ...F } } fragment F on T { x: b { c } }`, depth: 3, aliases: 1, roots: 1},
		"fragment first":      {text: `fragment F on Query { x: b { c } y } query { ...F z }`, depth: 2, aliases: 1, roots: 3},
		"fragment twice":      {text: `{ a { ...F } b { ...F ...F } } fragment F on T { x: b y: c }`, depth: 2, aliases: 6, roots: 2},
		"fragment, values":    {text: `{ ...F(n: 5) } fragment F($n: Int = 3) on Query { a(first: $n) { b } }`, depth: 2, roots: 1},
		"fragment not used":   {text: `{ a } fragment F on T { b { c { d { x: e } } } }`, depth: 1, roots: 1},
		"fragment unknown":    {text: `{ a { ...F } }`, depth: 2, roots: 1},
		"fragment two times":  {text: `{ ...F } fragment F on Q { a } fragment F on Q { b { c { d } } }`, depth: 3, roots: 2},
		"several operations":  {text: `query A { a: x b: x } query B { c { d } } mutation C { e f g }`, depth: 2, aliases: 2, roots: 3},
		"own fragment, flat":  {text: `{ ...F } fragment F on Q { a ...F }`, depth: 1, roots: 1},
		"own fragment, deep":  {text: `{ ...F } fragment F on Q { a { ...G } } fragment G on Q { ...F }`, depth: graphqlNoEnd, roots: 1},
		"too deep to go on":   {text: nested(graphqlNesting + 50), depth: graphqlNesting + 1, roots: graphqlNesting},
		"just not too deep":   {text: nested(graphqlNesting), depth: graphqlNesting, roots: 1},
		"nested inline":       {text: "{" + strings.Repeat("...{", 300) + "a" + strings.Repeat("}", 301), depth: graphqlNesting + 1},
		"nested value":        {text: "{a(x:" + strings.Repeat("[", 300) + strings.Repeat("]", 300) + ")}", depth: graphqlNesting + 1, roots: 1},
		"schema":              {text: `{ __schema { types { name } } }`, depth: 3, roots: 1, schema: true},
		"schema, renamed":     {text: `{ s: __schema { types { name } } }`, depth: 3, aliases: 1, roots: 1, schema: true},
		"type in a fragment":  {text: `{ ...F } fragment F on Query { ... { t: __type(name: "User") { name } } }`, depth: 2, aliases: 1, roots: 1, schema: true},
		"schema further down": {text: `{ viewer { query { __schema { types { name } } } } }`, depth: 5, roots: 1, schema: true},
		"only the type name":  {text: `{ __typename a { __typename } __schemas __schema: b }`, depth: 2, aliases: 1, roots: 4},
		"schema in a value":   {text: `{ a(x: "__schema", y: __schema) @__schema { b } }`, depth: 2, roots: 1},
		"GraphiQL":            {text: schemaQuestion, depth: 15, roots: 1, schema: true},

		"nothing closed":         {text: `{ a { b`, depth: 2, roots: 1, problem: unfinished},
		"one too many":           {text: `{ a } }`, depth: 1, roots: 1, problem: stranger},
		"strange character":      {text: "{ a \u00a0 { b } }", depth: 2, roots: 1, problem: stranger},
		"still counted":          {text: `{ %% ` + aliases(20, "login") + `}`, depth: 1, aliases: 20, roots: 20, problem: stranger},
		"value left open":        {text: `{ a(x: 1 { b } }`, depth: 1, roots: 1, problem: unfinished},
		"text left open":         {text: `{ a(x: "1) { b } }`, depth: 1, roots: 1, problem: unfinished},
		"text over a line":       {text: "{ a(x: \"1\n\") { b } }", depth: 2, roots: 1, problem: "a text in it goes over the end of the line"},
		"word":                   {text: `hello`, problem: unfinished},
		"graphql-java, no end":   {text: `{ a(x: """ \""") { b { c } } }`, depth: 3, roots: 1},
		"comment ends with LF":   {text: "{ a # \r \" \n { b { c } } #\" \n}", depth: 3, roots: 1, problem: stranger},
		"comment ends with CR":   {text: "{ a # \r { b { c } } \n}", depth: 3, roots: 1},
		"comment ends, U+2028":   {text: "{ a # \u2028 { b { c } } \n}", depth: 3, roots: 1},
		"U+2028 changes nothing": {text: "{ a # \u2028 \" \n { b { c } } #\" \n}", depth: 3, roots: 1},
		"definition of a type":   {text: `type A { b: C }`, depth: 1, aliases: 1, roots: 1},
	} {
		got, problem := countGraphQL([]byte(c.text))
		want := graphqlCount{depth: c.depth, aliases: c.aliases, roots: c.roots, schema: c.schema}
		if name == "too deep to go on" {
			got.roots, want.roots = 0, 0
		}
		if got != want || problem != c.problem {
			t.Errorf("%s: %+v %q, want %+v %q", name, got, problem, want, c.problem)
		}
	}
}

// Servers differ in where a quoted text ends, and in little more. Each of these texts is valid
// for the server that is named and hides three aliases from somebody who reads it only as the
// specification says. They were compared with gqlparser 2.5.32, graphql-js 16.8 and the published
// lexers of the others.
func TestGraphQLOtherServers(t *testing.T) {
	const three = ` b1: c b2: c b3: c `
	for name, text := range map[string]string{
		"gqlgen, four quotes":                    `{ a(x: """y"""")` + three + `d(x: "z") }`,
		"gqlgen, seven quotes":                   `{ a(x: """y""""""")` + three + `d(x: """z""") }`,
		"graphql-ruby in C, six quotes":          `{ a(x: ["""y"""""" "])` + three + `d(x: """z""") }`,
		"graphql-ruby in C, not hidden":          `{ a(x: """y"\""")` + three + `d(x: """z""") }`,
		"graphql-ruby, four quotes behind a \\":  `{ a(x: ["""\"""" "])` + three + `d(x: """z""") }`,
		"Hasura, two \\":                         `{ a(x: """\\""")` + three + `d(x: """z""") }`,
		"async-graphql, no end":                  `{ a(x: [""" "])` + three + `d(x: ["\""" "]) }`,
		"async-graphql, no end and nothing else": `{ a(x: [""" "])` + three + `}`,
		"graph-gophers, no such texts":           `{ a(x: [""" "])` + three + "d(x: [\"\"\" \"]) #\" ]) #\n}",
		"graph-gophers, comments of Go":          "{ a(x: 1 // \"\n)" + three + "d(x: 2 /* \" */) }",
		"graph-gophers, dots apart":              `{ . , . .F } fragment F on T {` + three + `}`,
		"graph-gophers, letters":                 `{ é: c ü: c b: c }`,
		"graphql-go-tools, end of the line":      "{ a(x: \"y\n)" + three + `d(x: "z") }`,
		"graphql-go-tools, any character":        `{ ~: c %: c b: c }`,
		"Absinthe, &":                            `{ b1&: c b2 & : c b3 & &: c }`,
	} {
		if count, _ := countGraphQL([]byte(text)); count.aliases < 3 || count.roots < 3 {
			t.Errorf("%s: %+v\n%s", name, count, text)
		}
	}
	// What another server would take for fields does not count when it makes no sense as a whole.
	for name, text := range map[string]string{
		"HTML":            `{ save(html: """<a href="x" title=":)" style="a: b; c: d">x (y) </a>""") { id } }`,
		"Python":          `{ save(code: """def f(): \"""doc\""" return {"a": 1}""", b: """\"""""") { id } }`,
		"addresses":       `{ save(url: "https://a.test/*", b: "//c", c: """ /* " ) a: b // """) { id } }`,
		"quotes, escaped": `{ save(json: """{\"a\": \"b\"}""", b: """""") { id } }`,
	} {
		if count, problem := countGraphQL([]byte(text)); count.aliases > 0 || count.roots != 1 || count.depth != 2 || problem != "" {
			t.Errorf("%s: %+v %q\n%s", name, count, problem, text)
		}
	}
}

// graphqlWriter writes random texts and counts them on its own, by writing every fragment out.
type graphqlWriter struct {
	*rand.Rand
	b     strings.Builder
	frags []string       // written so far
	count []graphqlCount // of them
}

func (w *graphqlWriter) one(of ...string) string { return of[w.Intn(len(of))] }

func (w *graphqlWriter) gap() string {
	return w.one(" ", " ", "\n", "\r\n", ",", "\t", " # { \" ( ...F \"\"\"\n", "\ufeff ")
}

func (w *graphqlWriter) value() string {
	return w.one(`5`, `"{ a: b }"`, `"\"{"`, `"\\"`, `"""{ \""" " {"""`, `[{a: {b: "}"}}, 1]`, `$v`, `ENUM`, `-1.5e3`, `""`)
}

// selection writes "{ ... }" with fragments that exist already.
func (w *graphqlWriter) selection(depth int) (c graphqlCount) {
	w.b.WriteString("{")
	for range 1 + w.Intn(4) {
		w.b.WriteString(w.gap())
		switch kind := w.Intn(8); {
		case kind == 0 && len(w.frags) > 0:
			n := w.Intn(len(w.frags))
			w.b.WriteString("..." + w.one("", " ", "\n") + w.frags[n] + w.one("", " @include(if: true)"))
			f := w.count[n]
			c.depth, c.aliases, c.roots, c.schema = max(c.depth, f.depth), c.aliases+f.aliases, c.roots+f.roots, c.schema || f.schema
		case kind == 1 && depth > 0:
			w.b.WriteString("..." + w.one("", " on T ", " @skip(if: $x) "))
			f := w.selection(depth - 1)
			c.depth, c.aliases, c.roots, c.schema = max(c.depth, f.depth), c.aliases+f.aliases, c.roots+f.roots, c.schema || f.schema
		default:
			if w.Intn(3) == 0 {
				w.b.WriteString(w.one("x", "on", "__schema", "query") + w.gap() + ":" + w.gap())
				c.aliases++
			}
			name := w.one("a", "on", "query", "fragment", "__typename", "__type", "nama_siswa")
			c.schema = c.schema || name == "__type"
			w.b.WriteString(name)
			if w.Intn(3) == 0 {
				w.b.WriteString(w.gap() + "(" + w.gap() + "x" + w.gap() + ":" + w.gap() + w.value() + " y:" + w.value() + ")")
			}
			c.roots++
			c.depth = max(c.depth, 1)
			if depth > 0 && w.Intn(2) == 0 {
				w.b.WriteString(w.gap())
				f := w.selection(depth - 1)
				c.depth, c.aliases, c.schema = max(c.depth, 1+f.depth), c.aliases+f.aliases, c.schema || f.schema
			}
		}
	}
	w.b.WriteString(w.gap() + "}")
	return c
}

// Texts that were made by the grammar are counted as somebody counts who writes out every
// fragment.
func TestGraphQLRandomTexts(t *testing.T) {
	for seed := range int64(3000) {
		w := &graphqlWriter{Rand: rand.New(rand.NewSource(seed))}
		var parts []string
		take := func() { parts = append(parts, w.b.String()); w.b.Reset() }
		for i := range w.Intn(6) {
			name := fmt.Sprintf("F%d", i)
			w.b.WriteString(w.one("", `"about { it" `) + "fragment " + name + " on T ")
			c := w.selection(3)
			w.frags, w.count = append(w.frags, name), append(w.count, c)
			take()
		}
		w.b.WriteString(w.one("", "query ", "mutation M", "subscription S($v: [Int!]! = [1] @x(y: 2), $x: T = {a: 1})", `"{" query `))
		want := w.selection(4)
		take()
		w.Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
		text := strings.Join(parts, w.gap())
		if got, problem := countGraphQL([]byte(text)); got != want || problem != "" {
			t.Fatalf("seed %d: %+v %q, want %+v\n%s", seed, got, problem, want, text)
		}
	}
}

// Fragments that multiply, or go in circles, cost no more than their length.
func TestGraphQLFragmentsStayCheap(t *testing.T) {
	var twice, chain, ring strings.Builder
	twice.WriteString("{ ...F0 }")
	chain.WriteString("{ ...F0 }")
	ring.WriteString("{ ...F0 }")
	for i := range 60 {
		fmt.Fprintf(&twice, " fragment F%d on T { x: a { ...F%d } y: a { ...F%d } }", i, i+1, i+1)
	}
	twice.WriteString(" fragment F60 on T { a }")
	for i := range 9000 {
		fmt.Fprintf(&chain, " fragment F%d on T { a { ...F%d } }", i, i+1)
		fmt.Fprintf(&ring, " fragment F%d on T { ...F%d }", i, (i+1)%9000)
	}
	crowd := "{" + strings.Repeat("...F ", 2_000_000/5) + "}"
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	defer func() {
		if runtime.ReadMemStats(&after); after.TotalAlloc-before.TotalAlloc > 32<<20 {
			t.Errorf("%d MB were allocated for a few MB of text", (after.TotalAlloc-before.TotalAlloc)>>20)
		}
	}()
	for name, c := range map[string]struct {
		text string
		want graphqlCount
	}{
		"twice": {twice.String(), graphqlCount{depth: 61, aliases: graphqlMost, roots: 2}},
		"chain": {chain.String(), graphqlCount{depth: 9001, roots: 1}},
		"ring":  {ring.String(), graphqlCount{depth: 1}},
		"crowd": {crowd, graphqlCount{depth: 1, fragments: true}},
		"empty": {strings.Repeat("{}", 1_000_000), graphqlCount{depth: 1, fragments: true}},
	} {
		start := time.Now()
		got, _ := countGraphQL([]byte(c.text))
		if took := time.Since(start); got != c.want || took > 2*time.Second {
			t.Errorf("%s: %+v in %s, want %+v", name, got, took, c.want)
		}
	}
}

func textOf(v any) string { return string(jsonOf(v)) }

func graphqlUTF16(text string, bigEndian bool) string {
	var out []byte
	for _, u := range utf16.Encode([]rune(text)) {
		if bigEndian {
			out = append(out, byte(u>>8), byte(u))
		} else {
			out = append(out, byte(u), byte(u>>8))
		}
	}
	return string(out)
}

func graphqlForm(fields ...string) (contentType, body string) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for i := 0; i+1 < len(fields); i += 2 {
		if name, file := strings.CutPrefix(fields[i], "file:"); file {
			part, _ := w.CreateFormFile(name, "foto.jpg")
			_, _ = io.WriteString(part, fields[i+1])
		} else {
			_ = w.WriteField(fields[i], fields[i+1])
		}
	}
	_ = w.Close()
	return w.FormDataContentType(), b.String()
}

// Every way in which a common server takes a query, and every way to hide one.
func TestGraphQLRequests(t *testing.T) {
	rules, problems := apiRulesFrom(t, `{"graphql":{"mode":"block","introspection":"block"}}`)
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	const jsonType, plain = "application/json", "text/plain"
	good, logins, deep := `{ siswa(id: 5) { nama } }`, "mutation {"+aliases(1000, `login(u: "x") { token }`)+"}", nested(100)
	asked := func(query string) string { return textOf(map[string]any{"query": query}) }
	post := func(path, kind, body string, headers ...string) *http.Request {
		if kind != "" {
			headers = append([]string{"Content-Type", kind}, headers...)
		}
		return request("POST", path, body, headers...)
	}
	get := func(query string) *http.Request { return request("GET", "/graphql?"+query, "") }
	form := func(fields ...string) *http.Request {
		kind, body := graphqlForm(fields...)
		return post("/graphql", kind, body)
	}
	batch := func(n int, query string) string {
		return "[" + strings.TrimSuffix(strings.Repeat(asked(query)+",", n), ",") + "]"
	}
	escaped := url.QueryEscape
	const tooMany, tooDeep = "1000 aliases (limit 15), 1000 fields at the root (limit 20)", "a depth of 100 (limit 15)"
	for name, c := range map[string]struct {
		r    *http.Request
		want string // part of the reason; "" = passes; "?..." = passes and is recorded
	}{
		"good":                  {post("/graphql", jsonType, asked(good)), ""},
		"1000 logins":           {post("/graphql", jsonType, asked(logins)), tooMany},
		"200 levels":            {post("/graphql", jsonType, asked(nested(200))), "a depth of 200 (limit 15)"},
		"300 levels":            {post("/graphql", jsonType, asked(nested(300))), "a depth of more than 200 (limit 15)"},
		"no end":                {post("/graphql", jsonType, asked("{...F} fragment F on Q {a{...F}}")), "a fragment that contains itself has no end"},
		"500 at once":           {post("/graphql", jsonType, batch(500, good)), "500 queries in one request (limit 10)"},
		"10 at once":            {post("/graphql", jsonType, batch(10, good)), ""},
		"one bad of 3":          {post("/graphql", jsonType, "["+asked(good)+","+asked(logins)+","+asked(good)+"]"), tooMany},
		"schema":                {post("/graphql", jsonType, asked(schemaQuestion)), "a question about the schema"},
		"type name":             {post("/graphql", jsonType, asked("{ __typename }")), ""},
		"persisted":             {post("/graphql", jsonType, `{"operationName":"A","variables":{"query":"{"},"extensions":{"persistedQuery":{"version":1,"sha256Hash":"ab"}}}`), ""},
		"persisted, null":       {post("/graphql", jsonType, `{"query":null,"id":"ab"}`), ""},
		"persisted, address":    {get("extensions=%7B%7D&operationName=A"), ""},
		"empty":                 {post("/graphql", jsonType, ""), ""},
		"empty query":           {post("/graphql", jsonType, `{"query":" "}`), ""},
		"the page of GraphiQL":  {request("GET", "/graphql", ""), ""},
		"other page":            {post("/graphqls", jsonType, asked(logins)), ""},
		"below":                 {post("/graphql/", jsonType, asked(logins)), tooMany},
		"far below":             {post("/graphql/v1", jsonType, asked(logins)), tooMany},
		"case of the path":      {post("/GraphQL", jsonType, asked(logins)), tooMany},
		"other way to write it": {post("/x/..%2fgraphql", jsonType, asked(logins)), tooMany},
		"rewritten path":        {post("/", jsonType, asked(logins), "X-Original-Url", "/graphql"), tooMany},
		"preflight":             {request("OPTIONS", "/graphql?query="+escaped(deep), "", "Origin", "https://b.test", "Access-Control-Request-Method", "POST"), ""},

		"charset":              {post("/graphql", "Application/JSON; Charset=UTF-8", asked(logins)), tooMany},
		"response type":        {post("/graphql", "application/graphql-response+json", asked(logins)), tooMany},
		"graphql text":         {post("/graphql", "application/graphql", logins), tooMany},
		"graphql text, short":  {post("/graphql", "application/graphql; charset=utf-8", deep), tooDeep},
		"graphql+json":         {post("/graphql", "application/graphql+json", asked(logins)), tooMany},
		"graphql+json, text":   {post("/graphql", "application/graphql+json", deep), tooDeep},
		"no type":              {post("/graphql", "", asked(logins)), tooMany},
		"wrong type":           {post("/graphql", "image/png", asked(logins)), tooMany},
		"plain text":           {post("/graphql", plain, asked(logins)), tooMany},
		"form":                 {post("/graphql", "application/x-www-form-urlencoded", "a=1&query="+escaped(logins)), tooMany},
		"form, good":           {post("/graphql", "application/x-www-form-urlencoded", "a=1&query="+escaped(good)), ""},
		"form that is none":    {post("/graphql", "application/x-www-form-urlencoded", logins), tooMany},
		"form that is JSON":    {post("/graphql", "application/x-www-form-urlencoded", asked(logins)), tooMany},
		"form, other type":     {post("/graphql", plain, "a=1&query="+escaped(logins)), tooMany},
		"form, not decoded":    {post("/graphql", "application/x-www-form-urlencoded", `query={ a(x: "%22 ) { b } }#" ) `+deep+` }`), "a depth of 101 (limit 15)"},
		"other form":           {post("/graphql", "application/x-www-form-urlencoded", "a=1&b=2"), ""},
		"address":              {get("query=" + escaped(logins)), tooMany},
		"address, good":        {get("query=" + escaped(good)), ""},
		"address, of a POST":   {post("/graphql?query="+escaped(deep), jsonType, asked(good)), tooDeep},
		"address, case":        {get("Query=" + escaped(deep)), tooDeep},
		"address, twice":       {get("query=" + escaped(good) + "&query=" + escaped(deep)), tooDeep},
		"address, first":       {get("query=" + escaped(deep) + "&query=" + escaped(good)), tooDeep},
		"address, joined":      {get("query=" + escaped(strings.Repeat("{a", 10)) + "&query=" + escaped(strings.Repeat("{a", 10)+strings.Repeat("}", 20))), "a depth of 20 (limit 15)"},
		"address, semicolon":   {get("a=1;query=" + escaped(deep)), tooDeep},
		"address, name":        {get("%71uery=" + escaped(deep)), tooDeep},
		"address, list":        {get("query[]=" + escaped(deep)), tooDeep},
		"address, %u":          {get("query=" + escaped(`{ a(x: "`) + "%u0022" + escaped(`) `+deep+` } #"`)), "a depth of 101 (limit 15)"},
		"address, %u not read": {get("query=" + escaped(`{ a(x: "`) + "%u0022" + escaped(` # ") `+deep+` }`)), "a depth of 101 (limit 15)"},
		"operations by name":   {post("/graphql?batchOperations=["+strings.Repeat("A,", 19)+"A]", jsonType, asked("query A { a }")), "20 queries in one request (limit 10)"},
		"list of variables":    {post("/graphql", jsonType, `{"query":"mutation($p:P){login(p:$p)}","variables":[`+strings.Repeat(`{"p":[1,2]},`, 40)+`{}]}`), "41 queries in one request (limit 10)"},

		"key twice":              {post("/graphql", jsonType, `{"query":`+textOf(good)+`,"query":`+textOf(logins)+`}`), tooMany},
		"key twice, first":       {post("/graphql", jsonType, `{"query":`+textOf(logins)+`,"query":`+textOf(good)+`}`), tooMany},
		"case of the key":        {post("/graphql", jsonType, `{"QUERY":`+textOf(logins)+`}`), tooMany},
		"key with escapes":       {post("/graphql", jsonType, `{"\u0071uer\u0079":`+textOf(logins)+`}`), tooMany},
		"query with escapes":     {post("/graphql", jsonType, `{"query":"`+strings.ReplaceAll(deep, "{", `\u007b`)+`"}`), tooDeep},
		"behind the variables":   {post("/graphql", jsonType, `{"variables":{"a":[{"query":"{"}],"b":"}]"},"query":`+textOf(logins)+`}`), tooMany},
		"numbers of Python":      {post("/graphql", jsonType, `{"variables":{"a":NaN,"b":-Infinity},"query":`+textOf(logins)+`}`), tooMany},
		"JSON with comments":     {post("/graphql", jsonType, `/* } */ { // {`+"\n"+`query /*:*/ : /*"*/ '`+deep+`', }`), tooDeep},
		"JSON with data behind":  {post("/graphql", jsonType, asked(logins)+" {}"), tooMany},
		"byte order mark":        {post("/graphql", jsonType, "\ufeff"+asked(logins)), tooMany},
		"UTF-16":                 {post("/graphql", jsonType+"; charset=utf-16", graphqlUTF16("\ufeff"+asked(logins), false)), tooMany},
		"UTF-16, not announced":  {post("/graphql", jsonType, graphqlUTF16(asked(logins), true)), tooMany},
		"UTF-32":                 {post("/graphql", jsonType, strings.ReplaceAll(strings.ReplaceAll(asked(deep), "", "\x00\x00\x00"), "\x00\x00\x00\x00\x00\x00", "")[:4*len(asked(deep))]), tooDeep},
		"UTF-7":                  {post("/graphql", jsonType+"; charset=utf-7", "+AHsAIg-query+ACI-:+ACI-+AHs-a+AH0AIgB9-"), graphqlCharset},
		"compressed":             {post("/graphql", jsonType, "\x1f\x8b", "Content-Encoding", "gzip"), "a compressed body"},
		"two types":              {post("/graphql", jsonType, asked(good), "Content-Type", plain), "contradicting types"},
		"too large":              {post("/graphql", jsonType, `{"variables":"`+strings.Repeat("x", jsonCheckMax)+`","query":"{a}"}`), graphqlTooLarge},
		"large":                  {post("/graphql", jsonType, `{"variables":"`+strings.Repeat("x", jsonCheckMax-100)+`","query":"{a}"}`), ""},
		"thousands of queries":   {post("/graphql", jsonType, "{"+strings.Repeat(`"query":"{a}",`, 3000)+`}`), "queries in one request (limit 10)"},
		"thousands of fragments": {post("/graphql", jsonType, asked("{"+strings.Repeat("...F ", 20000)+"}")), "more than 10000 operations, fragments or uses of them"},

		"upload":                  {form("operations", asked(`mutation($f: Upload!) { kirim(f: $f) { id } }`), "map", `{"0":["variables.f"]}`, "file:0", "photo"), ""},
		"upload, 1000 logins":     {form("operations", asked(logins), "map", `{}`, "file:0", "photo"), tooMany},
		"upload, batch":           {form("operations", batch(11, good), "map", `{}`, "file:0", "photo"), "11 queries in one request"},
		"upload, twice":           {form("operations", asked(good), "operations", asked(logins)), tooMany},
		"upload, behind the file": {form("file:0", "photo", "operations", asked(logins)), tooMany},
		"upload, as a file":       {form("file:operations", asked(logins), "file:0", "x"), tooMany},
		"upload, query":           {form("query", logins, "variables", "{}"), tooMany},
		"upload that is JSON":     {post("/graphql", "multipart/form-data; boundary=a", asked(logins)), "servers read in different ways"},
		"upload, no boundary":     {post("/graphql", "multipart/form-data", "x"), "a form that cannot be read"},
		"upload, two boundaries":  {post("/graphql", "multipart/form-data; boundary=a; boundary=b", "x"), "a form that cannot be read"},
		"upload, half a boundary": {post("/graphql", "multipart/form-data; boundary=a", "--a\r\nContent-Disposition: form-data; name=x\r\n\r\n\r\n--ab\r\n"), "servers read in different ways"},
		"upload, base64":          {post("/graphql", "multipart/form-data; boundary=a", "--a\r\nContent-Disposition: form-data; name=operations\r\nContent-Transfer-Encoding: base64\r\n\r\ne30=\r\n--a--\r\n"), "an encoded field"},
		"upload, encoded name":    {post("/graphql", "multipart/form-data; boundary=a", "--a\r\nContent-Disposition: form-data; name=\"=?utf-8?q?operations?=\"\r\n\r\n{}\r\n--a--\r\n"), "an encoded name"},
		"upload, split name":      {post("/graphql", "multipart/form-data; boundary=a", "--a\r\nContent-Disposition: form-data; name*0=opera; name*1=tions\r\n\r\n"+asked(logins)+"\r\n--a--\r\n"), tooMany},
		"upload, name with \\":    {post("/graphql", "multipart/form-data; boundary=a", "--a\nContent-disposition: form-data; NAME=\"oper\\ations\"\n\n"+asked(logins)+"\n--a--\n"), tooMany},
		"upload, charset":         {post("/graphql", "multipart/form-data; boundary=a", "--a\r\nContent-Disposition: form-data; name=operations\r\nContent-Type: application/json; charset=utf-16le\r\n\r\n"+graphqlUTF16(asked(logins), false)+"\r\n--a--\r\n"), tooMany},

		"WordPress":              {post("/index.php?graphql", jsonType, asked(logins)), "1000 fields at the root"},
		"WordPress, start page":  {post("/?a=1&graphql=true", jsonType, asked(logins)), "1000 fields at the root"},
		"WordPress, masked":      {post("/blog/?%67raphql[]=1", jsonType, asked(logins)), "1000 fields at the root"},
		"WordPress, honest":      {post("/index.php?graphql", jsonType, asked(good)), ""},
		"WordPress, other names": {post("/index.php?q=graphql&graphql_id=1", jsonType, asked(logins)), ""},
		"address in a variable":  {post("/graphql", jsonType, `{"query":"{ a }","variables":{"url":"https://a.test/?a=1&query=foo&query=bar"}}`), ""},

		"broken text":       {post("/graphql", jsonType, asked("{ a { b }")), "?it ends in the middle"},
		"broken JSON":       {post("/graphql", jsonType, `{"query":"{ a }"`), "?it is not the JSON of a query"},
		"query is a number": {post("/graphql", jsonType, `{"query":5}`), "?it is not the JSON of a query"},
		"no GraphQL":        {post("/graphql", plain, `hello world`), "?it ends in the middle"},
		"list of anything":  {post("/graphql", jsonType, `[1,"a",[2],}:]`), "?it is not the JSON of a query"},
	} {
		body, _ := io.ReadAll(c.r.Body)
		c.r.Body = io.NopCloser(bytes.NewReader(body))
		refused, observed := rules.compare(c.r, false)
		want, passes := strings.CutPrefix(c.want, "?")
		no := refused
		if passes || want == "" {
			if no = observed; refused != nil {
				t.Errorf("%s: refused, %s", name, refused.reason)
				continue
			}
		}
		switch {
		case (no != nil) != (want != ""):
			t.Errorf("%s: %+v %+v, want %q", name, refused, observed, c.want)
		case no != nil && (no.threat != "graphql" || !strings.Contains(no.reason, want)):
			t.Errorf("%s: %+v, want %q", name, no, c.want)
		}
		if after, _ := io.ReadAll(c.r.Body); !bytes.Equal(after, body) {
			t.Errorf("%s: %d bytes of the body are left, want %d", name, len(after), len(body))
		}
	}
	if refused, observed := rules.compare(post("/graphql", jsonType, asked(logins)), true); refused != nil || observed != nil {
		t.Errorf("gRPC: %+v %+v", refused, observed)
	}

	watch, _ := apiRulesFrom(t, `{"graphql":{"mode":"monitor","paths":["/api/","v2/*"],"max_aliases":2000}}`)
	if refused, observed := watch.compare(post("/api", jsonType, asked(logins)), false); refused != nil || observed == nil || observed.reason != "GraphQL: 1000 fields at the root (limit 20)" {
		t.Errorf("monitor: %+v %+v", refused, observed)
	}
	for _, path := range []string{"/graphql", "/?graphql", "/?api", "/?v2"} {
		if refused, observed := watch.compare(post(path, jsonType, asked(logins)), false); refused != nil || observed != nil {
			t.Errorf("other path %s: %+v %+v", path, refused, observed)
		}
	}
}

func TestGraphQLSettings(t *testing.T) {
	for _, off := range []string{`{}`, `{"graphql":{}}`, `{"graphql":{"mode":"off","max_depth":-1}}`} {
		if a, problems := apiRulesFrom(t, off); a != nil || len(problems) > 0 {
			t.Errorf("%s: %+v %v", off, a, problems)
		}
	}
	if a, problems := apiRulesFrom(t, `{"graphql":{"mode":"on"}}`); a != nil || !slices.Equal(problems, []string{"api_security.graphql.mode: Unknown value, so GraphQL is not limited."}) {
		t.Errorf("unknown mode: %+v %v", a, problems)
	}
	a, problems := apiRulesFrom(t, `{"graphql":{"mode":"Block","paths":[" ","/q*"],"max_depth":0,"max_aliases":0,"max_root_fields":-5,"max_batch":5000,"introspection":"no"}}`)
	g := a.graphql
	if !g.block || g.depth != 1 || g.aliases != 0 || g.roots != 1 || g.batch != 1000 || g.hideSchema || len(g.paths) != 1 {
		t.Errorf("%+v", g)
	}
	if want := []string{
		"api_security.graphql.max_depth: 0 is too small, 1 is used.",
		"api_security.graphql.max_root_fields: -5 is too small, 1 is used.",
		"api_security.graphql.max_batch: 5000 is too large, 1000 is used.",
		"api_security.graphql.introspection: Unknown value, so questions about the schema are allowed.",
		"api_security.graphql.paths[1]: The characters * and ? have no meaning here. Write how the path begins.",
	}; !slices.Equal(problems, want) {
		t.Errorf("%q", problems)
	}
	a, problems = apiRulesFrom(t, `{"graphql":{"mode":"monitor","paths":[""]}}`)
	if g = a.graphql; g.depth != 15 || g.aliases != 15 || g.roots != 20 || g.batch != 10 || g.block || g.paths[0].literal != "/graphql" || len(problems) != 1 {
		t.Errorf("%+v %q", g, problems)
	}
}

// Through the whole engine: what visitors see, what is recorded, and files that are larger
// than anything that is held back.
func TestGraphQLEngine(t *testing.T) {
	logs := t.TempDir()
	t.Setenv("SECURITY_LOG_DIR", logs)
	var complete atomic.Int64 // bytes of the last request that arrived completely
	o := testOrigin(t, func(w http.ResponseWriter, r *http.Request) {
		if n, err := io.Copy(io.Discard, r.Body); err == nil {
			complete.Store(n)
		}
	})
	graphql := func(mode string) apiSecurityCfg { return apiSecurityCfg{GraphQL: graphqlCfg{Mode: mode}} }
	lab := startOriginLab(t,
		site{Domain: "a.test", Origins: []origin{o}, ApiSecurity: graphql("block")},
		site{Domain: "b.test", Origins: []origin{o}, ApiSecurity: graphql("monitor")},
		site{Domain: "c.test", Origins: []origin{o}, ApiSecurity: graphql("block"), Mode: "block"})
	good, bad := textOf(map[string]string{"query": "{ a }"}), textOf(map[string]string{"query": "{" + aliases(50, "login") + "}"})
	photo := strings.Repeat("\x89\xff\x01photo\x00\n--\x7f", 6<<20/12)
	kind, upload := graphqlForm("operations", good, "map", "{}", "file:0", photo)
	evilKind, evil := graphqlForm("operations", good, "map", "{}", "file:0", photo, "operations", bad)
	lateKind, late := graphqlForm("file:0", photo, "operations", good)
	for _, host := range []string{"a.test", "b.test", "c.test"} {
		refused := 403
		if host == "b.test" {
			refused = 200
		}
		for name, c := range map[string]struct {
			kind, body string
			want       int
		}{
			"good": {"application/json", good, 200}, "bad": {"application/json", bad, refused},
			"photo": {kind, upload, 200}, "query behind the photo": {evilKind, evil, refused}, "only behind the photo": {lateKind, late, refused},
			"broken": {"application/json", `{"query":"{ a "}`, 200},
		} {
			complete.Store(-1)
			status, page, _ := lab.do("POST", host, "/graphql", strings.NewReader(c.body), "Content-Type", c.kind)
			if status != c.want {
				t.Errorf("%s, %s: %d %.200s", host, name, status, page)
			}
			if got := complete.Load(); c.want == 200 && got != int64(len(c.body)) || c.want != 200 && got != -1 {
				t.Errorf("%s, %s: the origin has %d complete bytes of %d", host, name, got, len(c.body))
			}
		}
	}
	seen := map[string]int{}
	for _, action := range []string{"blocked", "detected"} {
		for _, row := range readAuditRows(t, logs+"/"+action+"-"+time.Now().UTC().Format(logDayLayout)+".jsonl") {
			if row.Threat == "graphql" {
				seen[row.Host+" "+row.Action+" "+row.Detail]++
			}
			if strings.Contains(textOf(row), "login") {
				t.Errorf("the log repeats the query: %+v", row)
			}
		}
	}
	for _, want := range []string{
		"a.test blocked GraphQL: 50 aliases (limit 15), 50 fields at the root (limit 20)", "b.test detected GraphQL: 50 aliases (limit 15), 50 fields at the root (limit 20)",
		"a.test blocked GraphQL: a query behind the files, where it cannot be checked", "b.test detected GraphQL: a query behind the files, where it cannot be checked",
		"c.test blocked GraphQL: a query behind the files, where it cannot be checked", "a.test detected GraphQL: the text cannot be read, it ends in the middle",
	} {
		if seen[want] == 0 {
			t.Errorf("not recorded: %s\n%v", want, seen)
		}
	}
}

// A form is read the same whatever pieces it arrives in.
func TestGraphQLUploadInPieces(t *testing.T) {
	kind, body := graphqlForm("x", "\r\n--no\r\n\r\n", "operations", "{\"query\":\n\"{a}\"}\r\n", "map", "", "query", "", "file:0", "photo", "operations", "late")
	_, params := mediaType(kind)
	for size := 1; size < 200; size += 1 + size/20 {
		r := request("POST", "/graphql", "", "Content-Type", kind)
		r.Body, r.ContentLength = io.NopCloser(&pieces{body, size}), -1
		run := &graphqlRun{rules: &graphqlRules{batch: 10}}
		fields := run.takeUpload(r, params["boundary"])
		if len(fields) < 2 || string(fields[0].text) != "{\"query\":\n\"{a}\"}\r\n" || len(fields[1].text) != 0 || run.closed != "" && size < 100 {
			t.Fatalf("pieces of %d: %q %q", size, fields, run.closed)
		}
		if after, _ := io.ReadAll(r.Body); string(after) != body {
			t.Fatalf("pieces of %d: the body changed", size)
		}
	}
}

// Every part costs what it is long, also when there is nothing in it: one form of 1 MB kept a
// processor busy for a second.
func TestGraphQLUploadOfVeryManyParts(t *testing.T) {
	read := func(text string, size int) time.Duration {
		best := time.Hour
		for range 5 {
			r := request("POST", "/graphql", "", "Content-Type", "multipart/form-data; boundary=b")
			r.Body, r.ContentLength = io.NopCloser(&pieces{text, size}), -1
			run := &graphqlRun{rules: &graphqlRules{batch: 10}}
			began := time.Now()
			run.takeUpload(r, "b")
			if best = min(best, time.Since(began)); run.closed != "" {
				t.Fatalf("%.20q: %s", text, run.closed)
			}
		}
		return best
	}
	for _, part := range []string{"\n--b\n", "\n--b\n\n", "\r\n--b\r\n\r\n", "\n--b\na:b\n\n"} {
		text := strings.Repeat(part, (256<<10)/len(part))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		whole := read(text, len(text))
		runtime.ReadMemStats(&after)
		if used := (after.TotalAlloc - before.TotalAlloc) / 5 / uint64(len(text)); used > 100 {
			t.Errorf("%q: %d bytes of memory for each byte", part, used)
		}
		// In small pieces there is never much to search through.
		if small := read(text, 64); whole > 3*small {
			t.Errorf("%q: %s at once and %s in small pieces", part, whole, small)
		}
	}
	// The other way round: the headers of one part, byte by byte.
	long := "--b\n" + strings.Repeat("a:\n", 5000) + "\n"
	if whole, small := read(strings.Repeat(long, 8), 1<<20), read(strings.Repeat(long, 8), 1); small > 100*whole {
		t.Errorf("long headers: %s at once and %s byte by byte", whole, small)
	}
	// The limit for headers is the same in both.
	for length, refused := range map[int]bool{uploadHeaders - 1: false, uploadHeaders: true} {
		for _, end := range []string{"\n\n", "\r\n\r\n"} {
			text := "--b\n" + "a:" + strings.Repeat("x", length-len(end)/2-2) + end + "x\n--b--\n"
			for _, size := range []int{1, 100, 1 << 20} {
				r := request("POST", "/graphql", "", "Content-Type", "multipart/form-data; boundary=b")
				r.Body, r.ContentLength = io.NopCloser(&pieces{text, size}), -1
				run := &graphqlRun{rules: &graphqlRules{batch: 10}}
				if run.takeUpload(r, "b"); (run.closed != "") != refused {
					t.Errorf("headers of %d bytes with %q in pieces of %d: %q", length, end, size, run.closed)
				}
			}
		}
	}
}

type pieces struct {
	text string
	size int
}

func (p *pieces) Read(b []byte) (int, error) {
	if p.text == "" {
		return 0, io.EOF
	}
	n := copy(b[:min(len(b), p.size)], p.text)
	p.text = p.text[n:]
	return n, nil
}

// Whatever a visitor repeats, the time grows with the length and not with its square.
func TestGraphQLNoSlowTexts(t *testing.T) {
	rules, _ := apiRulesFrom(t, `{"graphql":{"mode":"monitor","max_batch":1000,"max_depth":200}}`)
	const size = 128 << 10
	part := "--b\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n"
	for _, piece := range []string{
		"{", "}", "{a", "[", "]", "(", ")", "(a:[", "\"", "'", `"""`, `\"""`, `"""\"""`, `""""`, `"\"""`, `\\"""`, `"""\\`, ". ", "/**/", "&", `\`, `"\`, "#", "#\r", "\r", "\n", "\u2028", "#\u2028\"", "/*", "//", "/*/", "...", "...F", "{...F}", "...{",
		"fragment F{", "fragment F on T{...F}", "@", "a:", ":", ",", "\ufeff", `{"query":`, `{"query":"`, `"query":"{a}",`, `{"variables":[`, `[{`, `{},`, "query=", "query=a&", "query=a;", ";", "&", "%u0022", "%", "=",
		"--b", "\n--b", "\n--b\n", "\n--b\n\n", "\n--b\nContent-Disposition: form-data; name=a; ", "name*0=a;", part, "\r\n" + part + "{a}", "\n--", "\x00", "\x00{", "\xff", "a",
	} {
		repeated := strings.Repeat(piece, size/len(piece)+1)[:size]
		for _, start := range []string{"", "{", "{a(b:", `{"query":"`, `{"a":`, "query=", part, "--b\r\nContent-Disposition: form-data; "} {
			for _, kind := range []string{"application/json", "application/x-www-form-urlencoded", "multipart/form-data; boundary=b"} {
				check := func(text string) time.Duration {
					began := time.Now()
					_, _ = rules.compare(request("POST", "/graphql", text, "Content-Type", kind), false)
					return time.Since(began)
				}
				took := check(start + repeated)
				if took < 2*time.Second {
					continue
				}
				// A busy machine, or a square? Then half of the text takes a quarter of the time.
				half := max(check(start+repeated[:size/2]), check(start+repeated[:size/2]))
				if took = min(took, check(start+repeated)); took > 3*half {
					t.Fatalf("%q and then %q, %s: %s for 128 KiB, %s for half of it", start, piece, kind, took, half)
				}
			}
		}
	}
}

func FuzzGraphQL(f *testing.F) {
	for _, seed := range []string{schemaQuestion, "{ a(x: \"\"\"\\\"\"\"\") { b } }", "{...F} fragment F on T {a{...F}}", `[{"query":"{a}","variables":[1,{}]}]`, "query=%7Ba%7D&query=b;c",
		"--b\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n{\"query\":\"{a}\"}\r\n--b--", "{'query':'{a}'}", "\ufeff{a#\u2028\r{b}}", "\xff\xfe{\x00}\x00"} {
		f.Add([]byte(seed))
	}
	rules, _ := apiRulesFrom(f, `{"graphql":{"mode":"block","introspection":"block"}}`)
	f.Fuzz(func(t *testing.T, text []byte) {
		count, _ := countGraphQL(text)
		if count.depth < 0 || count.aliases < 0 || count.roots < 0 || count.aliases > len(text)*len(text)+1 {
			t.Fatalf("%+v", count)
		}
		for _, kind := range []string{"application/json", "application/graphql", "application/x-www-form-urlencoded", "multipart/form-data; boundary=b", ""} {
			r := request("POST", "/graphql", string(text), "Content-Type", kind)
			_, _ = rules.compare(r, false)
			if after, _ := io.ReadAll(r.Body); !bytes.Equal(after, text) {
				t.Fatalf("%s: the body changed", kind)
			}
		}
	})
}

// What a request costs: go test -run '^$' -bench GraphQL -benchmem
func BenchmarkGraphQL(b *testing.B) {
	rules, _ := apiRulesFrom(b, `{"graphql":{"mode":"block"}}`)
	apollo := textOf(map[string]any{"operationName": "Beranda", "variables": map[string]any{"id": 5}, "query": `query Beranda($id: ID!) { siswa(id: $id) { ...Siswa kelas { ...Kelas } } }
fragment Siswa on Siswa { id nama nis nilai(first: 10) { edges { node { mapel angka } } } } fragment Kelas on Kelas { id nama wali { ...Guru } } fragment Guru on Guru { id nama }`})
	large := textOf(map[string]any{"query": "{" + strings.Repeat("a(x: \"text\", y: [1, 2]) { b c ...F } ", 28000) + "} fragment F on T { d }"})
	for _, c := range []struct{ name, path, body string }{{"other path", "/api", apollo}, {"Apollo", "/graphql", apollo}, {"1 MB", "/graphql", large}} {
		b.Run(c.name, func(b *testing.B) {
			b.SetBytes(int64(len(c.body)))
			b.ReportAllocs()
			for b.Loop() {
				r := request("POST", c.path, "", "Content-Type", "application/json")
				r.Body, r.ContentLength = io.NopCloser(strings.NewReader(c.body)), int64(len(c.body))
				_, _ = rules.compare(r, false)
			}
		})
	}
}

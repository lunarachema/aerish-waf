// Makes the table of tests/crs/run.sh from the regression tests of OWASP CRS. Needed only
// for another version of CRS; the finished table is in the repository.
//
//	cd tests/crs/convert && go run . -version 4.25.0 FOLDER ../cases.jsonl.gz
//
// FOLDER is tests/regression/tests in the source of CRS (or "tests" in the Go module
// corazawaf/coraza-coreruleset) with the folders REQUEST-911-... to REQUEST-949-.... It is a
// module of its own, so the engine does not need its YAML reader.
//
// Each request is written as go-ftw, the program of CRS for these tests, would send it: a
// form that is not encoded yet is encoded, lines of a multipart body end with CR LF, and
// Content-Type, Content-Length and Connection are added when they are missing. The
// expectation becomes yes or no, because from outside only the answer can be seen.
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"unicode/utf8"

	"github.com/goccy/go-yaml"
)

type file struct {
	Tests []struct {
		ID     int    `yaml:"test_id"`
		Title  string `yaml:"test_title"`
		Stages []struct {
			Input  input  `yaml:"input"`
			Output output `yaml:"output"`
		} `yaml:"stages"`
	} `yaml:"tests"`
}

type input struct {
	Method       string        `yaml:"method"`
	URI          string        `yaml:"uri"`
	Version      *string       `yaml:"version"`
	Headers      yaml.MapSlice `yaml:"headers"`
	Data         string        `yaml:"data"`
	Encoded      string        `yaml:"encoded_request"`
	Autocomplete *bool         `yaml:"autocomplete_headers"`
}

type output struct {
	Status int  `yaml:"status"`
	Error  bool `yaml:"expect_error"`
	Log    struct {
		Expect  []int  `yaml:"expect_ids"`
		Without []int  `yaml:"no_expect_ids"`
		Match   string `yaml:"match_regex"`
	} `yaml:"log"`
}

// testCase is one line of the table. The same type is in send.go.
type testCase struct {
	Rule   int    `json:"rule"`
	Test   string `json:"test"`             // the number in CRS, "8.2" for the second request of a test
	Refuse bool   `json:"refuse,omitempty"` // the rule must match; else it must not
	Raw    string `json:"raw,omitempty"`    // the request, byte for byte
	Base64 string `json:"b64,omitempty"`    // the same when it is no text
}

func main() {
	version := flag.String("version", "", "version of CRS, for the first line of the table")
	flag.Parse()
	if flag.NArg() != 2 || *version == "" {
		log.Fatal("usage: convert -version 4.25.0 FOLDER TABLE")
	}
	names, err := filepath.Glob(filepath.Join(flag.Arg(0), "REQUEST-9*", "*.yaml"))
	if err != nil || len(names) == 0 {
		log.Fatalf("no tests in %s (%v)", flag.Arg(0), err)
	}
	slices.Sort(names)
	var cases []testCase
	for _, name := range names {
		found, err := read(name)
		if err != nil {
			log.Fatalf("%s: %v", name, err)
		}
		cases = append(cases, found...)
	}
	if err := write(flag.Arg(1), *version, cases); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d requests of CRS %s in %s\n", len(cases), *version, flag.Arg(1))
}

func read(name string) ([]testCase, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	var f file
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	rule, err := strconv.Atoi(strings.TrimSuffix(filepath.Base(name), ".yaml")) // rule_id has typing errors
	if err != nil {
		return nil, err
	}
	var out []testCase
	for _, t := range f.Tests {
		id := strconv.Itoa(t.ID)
		if t.ID == 0 && t.Title != "" {
			id = t.Title
		}
		for i, s := range t.Stages {
			c := testCase{Rule: rule, Test: id, Refuse: s.Output.refuses()}
			if len(t.Stages) > 1 {
				c.Test += "." + strconv.Itoa(i+1)
			}
			raw, err := s.Input.request()
			if err != nil {
				return nil, fmt.Errorf("test %s: %w", c.Test, err)
			}
			if utf8.Valid(raw) {
				c.Raw = string(raw)
			} else {
				c.Base64 = base64.StdEncoding.EncodeToString(raw)
			}
			out = append(out, c)
		}
	}
	return out, nil
}

// refuses: CRS expects a match, or an answer that says so without a rule of its own.
func (o output) refuses() bool {
	return len(o.Log.Expect) > 0 || o.Log.Match != "" || o.Status >= 400 || o.Error
}

var withBody = regexp.MustCompile(`^(?:POST|PUT|PATCH|DELETE)$`)

func (in input) request() ([]byte, error) {
	if in.Encoded != "" {
		return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(in.Encoded), ""))
	}
	method, uri, version := in.Method, in.URI, "HTTP/1.1"
	if method == "" {
		method = "GET"
	}
	if uri == "" {
		uri = "/"
	}
	if in.Version != nil {
		version = *in.Version
	}
	type header struct{ name, value string }
	var headers []header
	value := func(name string) (string, bool) {
		for _, h := range headers {
			if strings.EqualFold(h.name, name) {
				return h.value, true
			}
		}
		return "", false
	}
	for _, h := range in.Headers {
		v := ""
		if h.Value != nil {
			v = fmt.Sprint(h.Value)
		}
		headers = append(headers, header{fmt.Sprint(h.Key), v})
	}
	data, complete := fill(in.Data), in.Autocomplete == nil || *in.Autocomplete
	kind, hasKind := value("Content-Type")
	if complete && data != "" {
		if !hasKind {
			kind = "application/x-www-form-urlencoded"
			headers = append(headers, header{"Content-Type", kind})
		}
		if kind == "application/x-www-form-urlencoded" {
			data = encodeForm(data)
		}
	}
	if strings.Contains(kind, "multipart/form-data;") {
		data = strings.ReplaceAll(strings.ReplaceAll(data, "\r\n", "\n"), "\n", "\r\n")
	}
	if complete {
		if _, ok := value("Connection"); !ok {
			headers = append(headers, header{"Connection", "close"})
		}
		if _, ok := value("Content-Length"); !ok && (data != "" || withBody.MatchString(method)) {
			headers = append(headers, header{"Content-Length", strconv.Itoa(len(data))})
		}
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s %s\r\n", method, uri, version)
	for _, h := range headers {
		fmt.Fprintf(&b, "%s: %s\r\n", h.name, h.value)
	}
	b.WriteString("\r\n" + data)
	return b.Bytes(), nil
}

// fill replaces {{ "a" | repeat 100 }}. Other braces are the attack itself and stay.
func fill(data string) string {
	if !strings.Contains(data, "{{") {
		return data
	}
	t, err := template.New("").Funcs(template.FuncMap{
		"repeat": func(n int, s string) string { return strings.Repeat(s, n) },
	}).Parse(data)
	if err != nil {
		return data
	}
	var b strings.Builder
	if err := t.Execute(&b, nil); err != nil {
		return data
	}
	return b.String()
}

// encodeForm encodes a form unless something in it is encoded already.
func encodeForm(data string) string {
	if plain, err := url.QueryUnescape(data); err != nil || plain != data {
		return data
	}
	parts := strings.Split(data, "&")
	for i, part := range parts {
		name, value, found := strings.Cut(part, "=")
		parts[i] = url.QueryEscape(name)
		if found {
			parts[i] += "=" + url.QueryEscape(value)
		}
	}
	return strings.Join(parts, "&")
}

func write(name, version string, cases []testCase) error {
	var b bytes.Buffer
	z, _ := gzip.NewWriterLevel(&b, gzip.BestCompression) // no time in it: the same input gives the same file
	lines := json.NewEncoder(z)
	lines.SetEscapeHTML(false)
	_ = lines.Encode(map[string]any{"crs": version, "requests": len(cases), "licence": "Apache-2.0, see NOTICE"})
	for _, c := range cases {
		_ = lines.Encode(c)
	}
	if err := z.Close(); err != nil {
		return err
	}
	return os.WriteFile(name, b.Bytes(), 0o644)
}

package main

// Keys in sites.json that the engine does not know. JSON leaves them out without a word, so
// a typing error such as "actoin" would switch a rule to its default and nobody would see
// it. They are only reported: the site is served, because a file may also come from a newer
// Console than this engine.

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

// consoleKeys are what the Console and people note in a file and the engine has no use for,
// by the place where they stand ("" = the site itself). TestConsoleFileHasNoUnknownKeys
// reads a file that the Console wrote.
var consoleKeys = map[string][]string{
	"":                {"id", "status", "error", "created_at", "created_by", "updated_at", "updated_by", "key_pem"},
	"rule_exceptions": {"rule_id", "id", "reason", "owner", "ticket", "created_at", "created_by"},
}

// consoleFact: what the Console found out about a site starts with one of these.
func consoleFact(path, key string) bool {
	if strings.HasPrefix(key, "_") {
		return true // "_note": JSON has no comments, so people write them like this
	}
	if path != "" {
		return slices.Contains(consoleKeys[path], key)
	}
	return strings.HasPrefix(key, "dns_") || strings.HasPrefix(key, "cert_") || strings.HasPrefix(key, "acme_") || slices.Contains(consoleKeys[""], key)
}

// mostUnknownKeys is how many are named for one site. A file of something else has thousands.
const mostUnknownKeys = 20

// unknownKeys names the keys in the settings of one site, at any depth.
func unknownKeys(raw json.RawMessage, report reportFunc) {
	w := keyWalk{report: report}
	w.value(raw, reflect.TypeFor[site](), "", "")
	if more := w.found - mostUnknownKeys; more > 0 {
		report("", fmt.Sprintf("%d more settings are unknown to the engine and do nothing.", more))
	}
}

type keyWalk struct {
	report reportFunc
	found  int
}

// value compares raw with the type it is read into. at is the place with the numbers of list
// entries, for people; path is the same without them.
func (w *keyWalk) value(raw json.RawMessage, t reflect.Type, at, path string) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		var keys map[string]json.RawMessage
		if json.Unmarshal(raw, &keys) != nil {
			return // null, or an old short form that the type reads itself
		}
		fields := settingsOf(t)
		for _, key := range sortedKeys(keys) {
			inner := strings.TrimPrefix(at+"."+cutText(key, 60), ".")
			if f, ok := fieldNamed(fields, key); ok {
				w.value(keys[key], f.kind, inner, strings.TrimPrefix(path+"."+f.name, "."))
			} else if !consoleFact(path, key) {
				if w.found++; w.found <= mostUnknownKeys {
					w.report(inner, "The engine does not know this setting, so it does nothing."+suggestion(fields, key))
				}
			}
		}
	case reflect.Slice:
		if t == reflect.TypeFor[json.RawMessage]() || !holdsStruct(t.Elem()) {
			return
		}
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil {
			return
		}
		for i, item := range items {
			w.value(item, t.Elem(), fmt.Sprintf("%s[%d]", at, i), path)
		}
	case reflect.Map:
		if !holdsStruct(t.Elem()) {
			return // the names are the owner's own
		}
		var items map[string]json.RawMessage
		if json.Unmarshal(raw, &items) != nil {
			return
		}
		for _, key := range sortedKeys(items) {
			w.value(items[key], t.Elem(), at+"."+cutText(key, 60), path)
		}
	}
}

func holdsStruct(t reflect.Type) bool {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Map || t.Kind() == reflect.Slice && t != reflect.TypeFor[json.RawMessage]() {
		t = t.Elem()
	}
	return t.Kind() == reflect.Struct
}

type settingField struct {
	name string
	kind reflect.Type
}

func settingsOf(t reflect.Type) []settingField {
	var out []settingField
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "" && f.Anonymous {
			out = append(out, settingsOf(f.Type)...)
		} else if name != "" && name != "-" {
			out = append(out, settingField{name, f.Type})
		}
	}
	return out
}

// fieldNamed ignores case like encoding/json, which has read the file.
func fieldNamed(fields []settingField, key string) (settingField, bool) {
	for _, f := range fields {
		if strings.EqualFold(f.name, key) {
			return f, true
		}
	}
	return settingField{}, false
}

// suggestion names the setting that was probably meant.
func suggestion(fields []settingField, key string) string {
	best, least := "", 3
	for _, f := range fields {
		if d := typingErrors(strings.ToLower(key), f.name, least); d < least && d*3 <= len(f.name) {
			best, least = f.name, d
		}
	}
	if best == "" {
		return ""
	}
	return " Did you mean " + best + "?"
}

// typingErrors counts the letters that are missing, wrong, too many or swapped, up to most.
func typingErrors(a, b string, most int) int {
	if len(a)-len(b) >= most || len(b)-len(a) >= most {
		return most
	}
	before, last, row := make([]int, len(b)+1), make([]int, len(b)+1), make([]int, len(b)+1)
	for j := range last {
		last[j] = j
	}
	for i := 1; i <= len(a); i++ {
		row[0] = i
		for j := 1; j <= len(b); j++ {
			wrong := 1
			if a[i-1] == b[j-1] {
				wrong = 0
			}
			row[j] = min(last[j]+1, row[j-1]+1, last[j-1]+wrong)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				row[j] = min(row[j], before[j-2]+1)
			}
		}
		before, last, row = last, row, before
	}
	return min(last[len(b)], most)
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for key := range m {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

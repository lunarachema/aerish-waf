package main

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The WafPolicy of the Kubernetes package has the fields of a site. Its schema is made from
// the struct that reads them, so that a new field cannot be forgotten there. After a change:
//
//	UPDATE_SCHEMA=1 go test -run TestWafPolicySchema .
const wafPolicySchema = "../../kubernetes/chart/aerish-waf/files/site-settings.schema.json"

// notInPolicy: the Ingress decides these, and "id" style fields that are only for the Console.
var notInPolicy = map[string]bool{
	"domain": true, "aliases": true, "tls": true, "origins": true, "routes": true, "origin_options": true, "health_check.path": true, "health_check.interval": true,
	"wildcard_deep": true,
}

var schemaChoices = map[string][]string{
	"websocket.mode": {"off", "monitor", "block"}, "sticky.mode": {"off", "cookie"}, "policy": {"basic", "standard", "strict"}, "mode": {"off", "monitor", "block"}, "tls_min": {"1.1", "1.2", "1.3"},
	"geo_block.mode": {"off", "block", "allow"}, "geo_block.unknown": {"allow", "block"},
	"vpn_block.level": {"standard", "strict"}, "upload_check.mode": {"off", "monitor", "block"}, "dlp.mode": {"block", "monitor", "redact"},
	"mtls.mode": {"optional", "require"}, "rate_rules.action": {"block", "monitor"}, "path_rules.action": {"block", "allow_only_ips"}, "custom_rules.action": {"block", "log", "challenge"},
	"api_security.openapi.check": {"off", "monitor", "block"}, "api_security.graphql.mode": {"off", "monitor", "block"}, "api_security.graphql.introspection": {"allow", "block"},
	"api_security.jwt.mode": {"off", "monitor", "block"},
}

func schemaOf(t reflect.Type, path string) map[string]any {
	textOrList := path == "custom_rules.value" || path == "custom_rules.when.value"
	if t == reflect.TypeFor[json.RawMessage]() || textOrList {
		return map[string]any{"x-kubernetes-preserve-unknown-fields": true}
	}
	switch t.Kind() {
	case reflect.Map:
		return map[string]any{"type": "object", "additionalProperties": schemaOf(t.Elem(), path)}
	case reflect.Pointer:
		return schemaOf(t.Elem(), path)
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int:
		return map[string]any{"type": "integer"}
	case reflect.String:
		s := map[string]any{"type": "string"}
		if c := schemaChoices[path]; c != nil {
			s["enum"] = c
		}
		return s
	case reflect.Slice:
		return map[string]any{"type": "array", "items": schemaOf(t.Elem(), path)}
	case reflect.Struct:
		fields := map[string]any{}
		for i := range t.NumField() {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			inner := strings.TrimPrefix(path+"."+name, ".")
			if name == "" || name == "-" || notInPolicy[inner] {
				continue
			}
			fields[name] = schemaOf(f.Type, inner)
		}
		if t == reflect.TypeFor[ruleException]() {
			fields["rule_id"] = map[string]any{"type": "integer"} // read by UnmarshalJSON
			fields["reason"] = map[string]any{"type": "string"}   // only for people
		}
		return map[string]any{"type": "object", "properties": fields}
	}
	panic("no schema for " + t.String() + " at " + path)
}

func TestWafPolicySchema(t *testing.T) {
	want, err := json.MarshalIndent(schemaOf(reflect.TypeFor[site](), ""), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	if os.Getenv("UPDATE_SCHEMA") != "" {
		if err := os.WriteFile(wafPolicySchema, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(wafPolicySchema)
	if os.IsNotExist(err) {
		t.Skip("the Kubernetes package is not here") // the engine folder alone, as in its image build
	}
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Error("the schema of WafPolicy is not up to date: UPDATE_SCHEMA=1 go test -run TestWafPolicySchema . and then deployment/kubernetes/build-manifest.sh")
	}
}

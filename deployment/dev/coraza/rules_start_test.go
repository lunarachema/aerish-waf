package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAerishRulesMustBeThere(t *testing.T) {
	from := os.Getenv("AERISH_RULES_DIR")
	if err := checkAerishRules(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("AERISH_RULES_DIR", dir)
	names := []string{"aerish-managed-rules.conf", "aerish-semantic-include.conf", "aerish-auth-exclusions.conf"}
	for _, name := range names {
		if err := checkAerishRules(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("without %s: %v", name, err)
		}
		content, err := os.ReadFile(filepath.Join(from, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkAerishRules(); err != nil {
		t.Error(err)
	}
	if err := os.WriteFile(filepath.Join(dir, names[1]), []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkAerishRules(); err == nil {
		t.Error("an empty file counts as rules")
	}
}

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestMain points AERISH_RULES_DIR at the repo's deployment/local/waf, the directory
// docker-compose bind-mounts at /etc/aerish/rules. Without it the managed, semantic
// and auth-exclusion layers are silently skipped (rules.go) and buildSiteWAF tests
// would run against bare CRS, which is not what any deployed site runs. The loader
// is a sync.Once, so this has to happen before the first buildSiteWAF call.
func TestMain(m *testing.M) {
	if os.Getenv("AERISH_RULES_DIR") == "" {
		dir, err := filepath.Abs(filepath.Join("..", "..", "local", "waf"))
		if err == nil {
			_ = os.Setenv("AERISH_RULES_DIR", dir)
		}
	}
	os.Exit(m.Run())
}

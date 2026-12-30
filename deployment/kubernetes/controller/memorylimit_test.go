package main

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

func TestMemoryLimit(t *testing.T) {
	before := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(before)
	for _, c := range []struct {
		name, file, text, env string
		want                  int64
	}{
		{"cgroup v2", "memory.max", "402653184\n", "", 201326592},
		{"cgroup v1", "memory/memory.limit_in_bytes", "268435456\n", "", 134217728},
		{"plenty", "memory.max", "4294967296\n", "", 3650722120},
		{"no limit", "memory.max", "max\n", "", 0},
		{"no limit, v1", "memory/memory.limit_in_bytes", "9223372036854771712\n", "", 0},
		{"no container", "", "", "", 0},
		{"set by the owner", "memory.max", "402653184\n", "300MiB", 0},
	} {
		t.Setenv("GOMEMLIMIT", c.env)
		folder := t.TempDir()
		if c.file != "" {
			path := filepath.Join(folder, c.file)
			_ = os.MkdirAll(filepath.Dir(path), 0o755)
			if err := os.WriteFile(path, []byte(c.text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		debug.SetMemoryLimit(before)
		got := tellGoTheMemoryLimit(folder)
		if set := debug.SetMemoryLimit(-1); got != c.want || c.want > 0 && set != c.want || c.want == 0 && set != before {
			t.Errorf("%s: %d, Go uses %d, want %d", c.name, got, set, c.want)
		}
	}
}

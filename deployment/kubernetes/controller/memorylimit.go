package main

// Go does not know the memory limit of its container: it lets the memory in use double before
// it cleans up, and the container is killed although half of that was garbage. So the limit
// is read here and Go is told, as in the engine (memorylimit.go there).

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
)

// foldersInMemory is what the folders "data" and "certs" of the pod may hold. They lie in
// memory and count for this container (sizeLimit in templates/gateway.yaml).
const foldersInMemory = 192 << 20

// containerMemory returns the memory limit of the container in bytes, 0 = none. The first
// file is of cgroup v2, the second of v1, which writes "no limit" as a huge number.
func containerMemory(folder string) int64 {
	for _, name := range []string{"memory.max", "memory/memory.limit_in_bytes"} {
		text, err := os.ReadFile(filepath.Join(folder, name))
		if err != nil {
			continue
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(string(text)), 10, 64); err == nil && n > 0 && n < 1<<46 {
			return n
		}
	}
	return 0
}

// goMemory is the part of the limit that Go may use: what the folders leave, but at least
// half and at most 85%.
func goMemory(limit int64) int64 {
	return min(limit/100*85, max(limit/2, limit-foldersInMemory))
}

// tellGoTheMemoryLimit returns what Go was told, 0 = nothing. GOMEMLIMIT wins; Go reads that
// itself.
func tellGoTheMemoryLimit(folder string) int64 {
	limit := containerMemory(folder)
	if limit == 0 || os.Getenv("GOMEMLIMIT") != "" {
		return 0
	}
	told := goMemory(limit)
	debug.SetMemoryLimit(told)
	return told
}

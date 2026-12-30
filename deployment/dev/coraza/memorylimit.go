package main

// How much memory this process may use. Go does not know the limit of its container: it lets
// the heap grow to twice of what is in use before it cleans up, and the container is killed
// although half of that was garbage. So the limit is read here and Go is told.

import (
	"log"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"time"
)

var cgroupFolder = "/sys/fs/cgroup" // tests have their own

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

// memoryLimit is what the limits for bodies and connections are computed from; 0 = unknown.
func memoryLimit() int64 {
	if n := containerMemory(cgroupFolder); n > 0 {
		return n
	}
	if n := debug.SetMemoryLimit(-1); n < math.MaxInt64 {
		return n
	}
	return 0
}

// tellGoTheMemoryLimit lets the garbage collector work harder near the limit of the
// container. GOMEMLIMIT wins; Go reads that itself.
func tellGoTheMemoryLimit() (told, limit int64) {
	if limit = containerMemory(cgroupFolder); limit == 0 || os.Getenv("GOMEMLIMIT") != "" {
		return 0, limit
	}
	told = limit / 100 * 85 // the rest is for what Go does not count, and for its delay
	debug.SetMemoryLimit(told)
	return told, limit
}

// watchSockets makes room for what the system keeps of connections: up to 6 MB for each one that
// sends faster than it is read, or that takes an answer slowly. It counts for the container, but Go
// does not see it. 20 connections with large uploads were enough to have the container killed. told
// is what Go got as its limit, 0 = the person has set that. It never returns.
func (m *bodyMemory) watchSockets(told int64) {
	for range time.Tick(250 * time.Millisecond) {
		m.leaveRoom(told, socketMemory(cgroupFolder))
	}
}

// leaveRoom counts bytes in sockets as bodies that nobody has read yet, up to half of what those may
// take: the visitors of small forms need the rest.
func (m *bodyMemory) leaveRoom(told, bytes int64) {
	if told > 0 {
		// A twentieth of the container is free for the system anyway.
		debug.SetMemoryLimit(max(told/2, min(told, told-bytes+told/17)))
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sockets = min(bytes, m.limit/2)
	m.serve()
}

// socketMemory reads it from cgroup v2; 0 = unknown.
func socketMemory(folder string) int64 {
	text, err := os.ReadFile(filepath.Join(folder, "memory.stat"))
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(text)) {
		if value, ok := strings.CutPrefix(line, "sock "); ok {
			n, _ := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
			return max(0, n)
		}
	}
	return 0
}

func logMemoryLimit(told, limit int64) {
	switch {
	case told > 0:
		log.Printf("[aerish-coraza] memory limit %d MB, Go uses at most about %d MB", limit>>20, told>>20)
	case os.Getenv("GOMEMLIMIT") != "":
		log.Printf("[aerish-coraza] memory: GOMEMLIMIT=%s", os.Getenv("GOMEMLIMIT"))
	}
}

func writeMemoryMetrics(m *metricWriter) {
	// Not GOMEMLIMIT: Go fills that and stays there, and nothing ends the engine at it.
	if n := containerMemory(cgroupFolder); n > 0 {
		m.metric("memory_limit_bytes", "gauge", "Memory limit of the container, where the system ends this engine. Not there without a limit.")
		m.add(float64(n))
	}
	sample := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	metrics.Read(sample)
	m.metric("memory_used_bytes", "gauge", "Memory this engine uses, with what waits to be cleaned up.")
	m.add(float64(sample[0].Value.Uint64() - sample[1].Value.Uint64()))
	m.metric("goroutines", "gauge", "Tasks inside the engine; every open connection has some.")
	m.add(float64(runtime.NumGoroutine()))
}

package main

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func TestContainerMemory(t *testing.T) {
	for _, try := range []struct {
		name, file, text string
		want             int64
	}{
		{"cgroup v2", "memory.max", "1073741824\n", 1 << 30},
		{"cgroup v2 without a limit", "memory.max", "max\n", 0},
		{"cgroup v1", "memory/memory.limit_in_bytes", "536870912\n", 512 << 20},
		{"cgroup v1 without a limit", "memory/memory.limit_in_bytes", "9223372036854771712\n", 0},
		{"no file", "other", "1", 0},
		{"damaged", "memory.max", "-5", 0},
	} {
		folder := t.TempDir()
		path := filepath.Join(folder, try.file)
		_ = os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(try.text), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := containerMemory(folder); got != try.want {
			t.Errorf("%s: %d, want %d", try.name, got, try.want)
		}
	}
}

func TestMemoryIsInTheMetrics(t *testing.T) {
	lab := startOriginLab(t, site{Domain: "a.test", Origins: []origin{testOrigin(t, answer("ok"))}})
	_, body := lab.control("GET", "/metrics", "", "")
	for _, name := range []string{"\naerish_memory_used_bytes ", "\naerish_goroutines "} {
		if !strings.Contains(body, name) {
			t.Errorf("%q is missing", name)
		}
	}

	// GOMEMLIMIT alone is no limit that ends the engine. Go fills it and stays there, so an alert
	// about memory near its limit would never end.
	folder, before, limit := t.TempDir(), cgroupFolder, debug.SetMemoryLimit(512<<20)
	cgroupFolder = folder
	t.Cleanup(func() { cgroupFolder = before; debug.SetMemoryLimit(limit) })
	if _, body = lab.control("GET", "/metrics", "", ""); strings.Contains(body, "aerish_memory_limit_bytes") {
		t.Error("GOMEMLIMIT is shown as the limit of the container")
	}
	if err := os.WriteFile(filepath.Join(folder, "memory.max"), []byte("1073741824\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, body = lab.control("GET", "/metrics", "", ""); !strings.Contains(body, "\naerish_memory_limit_bytes 1.073741824e+09\n") {
		t.Error("the limit of the container is missing")
	}
}

// What the system keeps in sockets counts for the container, so Go and the bodies get less.
func TestSocketsTakeMemory(t *testing.T) {
	folder := t.TempDir()
	stat := filepath.Join(folder, "memory.stat")
	if got := socketMemory(folder); got != 0 {
		t.Errorf("without the file: %d", got)
	}
	for text, want := range map[string]int64{"anon 5\nsock 79360000\nslab 344584\n": 79360000, "anon 5\nsocks 3\n": 0, "sock x\n": 0, "sock -4\n": 0} {
		if err := os.WriteFile(stat, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := socketMemory(folder); got != want {
			t.Errorf("%q: %d, want %d", text, got, want)
		}
	}
	before := debug.SetMemoryLimit(-1)
	defer debug.SetMemoryLimit(before)
	const told = 850 << 20
	m := newBodyMemory(500<<20, &refusalCount{})
	for _, c := range []struct{ sockets, forGo, forBodies int64 }{
		{0, 850, 500}, {40, 850, 460}, {150, 750, 350}, {400, 500, 250}, {900, 425, 250},
	} {
		m.leaveRoom(told, c.sockets<<20)
		if got := debug.SetMemoryLimit(-1) >> 20; got != c.forGo {
			t.Errorf("%d MB in sockets: %d MB for Go, want %d", c.sockets, got, c.forGo)
		}
		l := &memoryLease{memory: m, held: 1}
		if m.fits(l, c.forBodies<<20) != nil || m.fits(l, c.forBodies<<20+1) == nil {
			t.Errorf("%d MB in sockets: not exactly %d MB for bodies", c.sockets, c.forBodies)
		}
	}
	m.leaveRoom(0, 0) // set by the person: only the bodies follow
	if got := debug.SetMemoryLimit(-1) >> 20; got != 425 {
		t.Errorf("a limit of the person became %d MB", got)
	}
}

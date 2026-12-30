package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The Dockerfiles make the folder /licenses of an image with licences.sh. This program has the same
// modules in it as the engine.
func TestLicencesOfTheProgram(t *testing.T) {
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	if said, err := exec.Command("sh", "licences.sh", out, program).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, said)
	}
	for _, name := range []string{"go/LICENSE", "github.com/corazawaf/coraza/v3@v*/LICENSE", "golang.org/x/net@v*/PATENTS"} {
		if found, _ := filepath.Glob(filepath.Join(out, name)); len(found) != 1 {
			t.Errorf("%s: %d files", name, len(found))
		}
	}
	// A program that does not say what is inside must not lead to an image without texts.
	if exec.Command("sh", "licences.sh", t.TempDir(), "licences.sh").Run() == nil {
		t.Error("a file without a list of modules was accepted")
	}
}

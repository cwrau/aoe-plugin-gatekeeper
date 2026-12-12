//go:build mage

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/magefile/mage/mg"
	"github.com/magefile/mage/sh"
)

// Default is what `go run -C magefiles mage.go -w ..` (no target) runs.
var Default = Check

// workerBinary is the output path of aoe-plugin.toml's [[runtime.build]] command.
const workerBinary = ".aoe-build/gatekeeper-worker"

// Build compiles the plugin worker binary.
func Build() error {
	// GOWORK=off mirrors the manifest build: independent of any go.work above the checkout.
	return sh.RunWithV(map[string]string{"GOWORK": "off"}, "go", "build", "-o", workerBinary, "./cmd/gatekeeper-worker")
}

// Pages installs the locked npm dependency of the pages (npm ci, no lifecycle
// scripts) and regenerates pages/approvals.html from its sources.
func Pages() error {
	if err := sh.RunV("npm", "ci", "--prefix", "pages", "--ignore-scripts"); err != nil {
		return err
	}
	return sh.RunV("go", "run", "./pages/genpage")
}

// pagesDeps installs the npm dependency when it is missing, so Check works on a
// fresh clone without reinstalling on every run.
func pagesDeps() error {
	if _, err := os.Stat(filepath.Join("pages", "node_modules", ".package-lock.json")); err == nil {
		return nil
	}
	return sh.RunV("npm", "ci", "--prefix", "pages", "--ignore-scripts")
}

var generatedFiles = []string{filepath.Join("pages", "approvals.html")}

// Generated regenerates every generated file from its sources and fails when
// that changed one, so a source or dependency change that was not followed by
// a regeneration (e.g. a bumped marked) cannot pass. The regenerated file stays
// in place, ready to commit.
func Generated() error {
	mg.Deps(pagesDeps)
	before := map[string][]byte{}
	for _, f := range generatedFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		before[f] = b
	}
	if err := sh.RunV("go", "run", "./pages/genpage"); err != nil {
		return err
	}
	var stale []string
	for _, f := range generatedFiles {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if !bytes.Equal(before[f], b) {
			stale = append(stale, f)
		}
	}
	if len(stale) > 0 {
		return fmt.Errorf("generated files were stale and have been regenerated, commit them:\n%s", strings.Join(stale, "\n"))
	}
	return nil
}

// Test runs the full test suite.
func Test() error { return sh.RunV("go", "test", "./...") }

// TestRace runs the full test suite with the race detector.
func TestRace() error { return sh.RunV("go", "test", "-race", "./...") }

// Vet runs go vet.
func Vet() error { return sh.RunV("go", "vet", "-tags", e2eTag, "./...") }

// e2eTag gates the end-to-end test against a real gatekeeper. Vet and Lint
// include it, so those files are checked without running them.
const e2eTag = "realgk"

// Fmt fails and lists any file that isn't gofmt-clean. It never rewrites.
func Fmt() error {
	out, err := sh.Output("gofmt", "-l", ".")
	if err != nil {
		return err
	}
	if out != "" {
		return fmt.Errorf("gofmt needs to be run on:\n%s", out)
	}
	return nil
}

// Lint runs golangci-lint, the tool pinned in magefiles/go.mod, against the main module.
func Lint() error {
	bin, err := sh.Output("go", "-C", "magefiles", "tool", "-n", "golangci-lint")
	if err != nil {
		return err
	}
	return sh.RunV(bin, "run", "--build-tags", e2eTag, "./...")
}

// E2EReal runs the realgk end-to-end test against a real gatekeeper-mcp: it
// builds the worker and, from $GATEKEEPER_SRC (default ../gatekeeper-mcp), a
// gatekeeper binary into a scratch dir, never into the source tree's bin/. The
// test runs gatekeeper on a scratch config with no notification channel.
func E2EReal() error {
	mg.Deps(Build)
	src := os.Getenv("GATEKEEPER_SRC")
	if src == "" {
		src = filepath.Join("..", "gatekeeper-mcp")
	}
	src, err := filepath.Abs(src)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(src, "cmd", "gatekeeper")); err != nil {
		return fmt.Errorf("gatekeeper source not found at %s (set GATEKEEPER_SRC): %w", src, err)
	}
	scratch, err := os.MkdirTemp("", "gke2e-bin-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	gk := filepath.Join(scratch, "gatekeeper")
	if err := sh.RunWithV(map[string]string{"GOWORK": "off"}, "go", "build", "-C", src, "-o", gk, "./cmd/gatekeeper"); err != nil {
		return err
	}
	worker, err := filepath.Abs(workerBinary)
	if err != nil {
		return err
	}
	return sh.RunWithV(map[string]string{"GK_E2E_WORKER": worker, "GK_E2E_GATEKEEPER": gk},
		"go", "test", "-tags", e2eTag, "-count=1", "-v", "./e2e/...")
}

func E2EUI() error {
	return sh.RunV("playwright", "test", "-c", filepath.Join("e2e", "ui"))
}

// Check runs everything a change should be gated on, cheapest failure first.
func Check() {
	mg.SerialDeps(Generated, Fmt, Vet, Lint, TestRace, Build)
}

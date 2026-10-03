//go:build mage

package main

import (
	"fmt"

	"github.com/magefile/mage/mg"
	"github.com/magefile/mage/sh"
)

// Default is what `go run -C magefiles mage.go -w ..` (no target) runs.
var Default = Check

// workerBinary is the output path of aoe-plugin.toml's [[runtime.build]] command.
const workerBinary = ".aoe-build/gatekeeper-worker"

const golangciLintPkg = "github.com/golangci/golangci-lint/v2/cmd/golangci-lint"

// Build compiles the plugin worker binary.
func Build() error {
	// GOWORK=off mirrors the manifest build: independent of go.work.
	return sh.RunWithV(map[string]string{"GOWORK": "off"}, "go", "build", "-o", workerBinary, "./cmd/gatekeeper-worker")
}

// Test runs the full test suite.
func Test() error { return sh.RunV("go", "test", "./...") }

// TestRace runs the full test suite with the race detector.
func TestRace() error { return sh.RunV("go", "test", "-race", "./...") }

// Vet runs go vet.
func Vet() error { return sh.RunV("go", "vet", "./...") }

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

// Lint runs golangci-lint against the main module.
func Lint() error { return sh.RunV("go", "run", golangciLintPkg, "run", "./...") }

// Check runs everything a change should be gated on, cheapest failure first.
func Check() {
	mg.SerialDeps(Fmt, Vet, Lint, TestRace, Build)
}

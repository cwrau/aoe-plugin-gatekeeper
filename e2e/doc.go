// Package e2e holds the end-to-end test against a real gatekeeper-mcp process.
// It only builds with the realgk tag, so the default test run stays hermetic:
//
//	go run -C magefiles mage.go -w .. e2eReal
package e2e

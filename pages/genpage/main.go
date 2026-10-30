// Command genpage writes pages/approvals.html from its sources.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/cwrau/aoe-plugin-gatekeeper/pages"
)

func main() {
	dir := "pages"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	page, err := pages.Build(dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "genpage:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(filepath.Join(dir, "approvals.html"), page, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "genpage:", err)
		os.Exit(1)
	}
}

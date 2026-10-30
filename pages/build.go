// Package pages builds the plugin's dashboard pages.
//
// approvals.html is generated: src/approvals.tmpl.html is the page, with the
// vendored marked lexer and src/render.js inlined, because a plugin page must be
// one self-contained file. Run `go run ./pages/genpage` after changing a source;
// a test fails when the checked-in page is stale.
package pages

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Markers around the vendored code in the generated page, so tests can tell it
// from the code of the page itself.
const (
	VendorBegin = "/* vendor:begin "
	VendorEnd   = "/* vendor:end */"
)

func read(dir, rel string) ([]byte, error) {
	return os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
}

// checksum returns the pinned sha256 of a vendored file from vendor/SHA256SUMS.
func checksum(dir, name string) (string, error) {
	sums, err := read(dir, "vendor/SHA256SUMS")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(sums), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[1] == name {
			return f[0], nil
		}
	}
	return "", fmt.Errorf("vendor/SHA256SUMS has no entry for %s", name)
}

// Build returns the content of approvals.html for the pages directory dir.
func Build(dir string) ([]byte, error) {
	tmpl, err := read(dir, "src/approvals.tmpl.html")
	if err != nil {
		return nil, err
	}
	marked, err := read(dir, "vendor/marked.umd.js")
	if err != nil {
		return nil, err
	}
	want, err := checksum(dir, "marked.umd.js")
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(marked); hex.EncodeToString(sum[:]) != want {
		return nil, fmt.Errorf("vendor/marked.umd.js does not match vendor/SHA256SUMS")
	}
	render, err := read(dir, "src/render.js")
	if err != nil {
		return nil, err
	}
	for name, b := range map[string][]byte{"marked.umd.js": marked, "render.js": render} {
		if bytes.Contains(bytes.ToLower(b), []byte("</script")) {
			return nil, fmt.Errorf("%s contains </script and cannot be inlined", name)
		}
	}
	out := string(tmpl)
	for placeholder, body := range map[string]string{
		"/*@@MARKED@@*/": VendorBegin + "marked.umd.js sha256:" + want + " */\n" + strings.TrimSpace(string(marked)) + "\n" + VendorEnd,
		"/*@@RENDER@@*/": strings.TrimSpace(string(render)),
	} {
		if strings.Count(out, placeholder) != 1 {
			return nil, fmt.Errorf("template must contain %s exactly once", placeholder)
		}
		out = strings.Replace(out, placeholder, body, 1)
	}
	return []byte(out), nil
}

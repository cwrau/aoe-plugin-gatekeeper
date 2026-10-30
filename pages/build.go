// Package pages builds the plugin's dashboard pages.
//
// approvals.html is generated: src/approvals.tmpl.html is the page, with the
// marked lexer from the npm package in node_modules and src/render.js inlined,
// because a plugin page must be one self-contained file. The generated page is
// committed, so installing the plugin needs no node. Run `mage pages` (or
// `go run ./pages/genpage` once the package is installed) after changing a
// source; a test fails when the checked-in page is stale.
package pages

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Markers around the third-party code in the generated page, so tests can tell
// it from the code of the page itself.
const (
	VendorBegin = "/* vendor:begin "
	VendorEnd   = "/* vendor:end */"
)

func read(dir, rel string) ([]byte, error) {
	return os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
}

// lockedMarked returns the version and integrity the lockfile pins for marked,
// after checking that the package installed in node_modules is that version.
// npm ci verifies the tarball against this integrity when it installs.
func lockedMarked(dir string) (version, integrity string, err error) {
	b, err := read(dir, "package-lock.json")
	if err != nil {
		return "", "", err
	}
	var lock struct {
		Packages map[string]struct {
			Version   string `json:"version"`
			Integrity string `json:"integrity"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return "", "", fmt.Errorf("package-lock.json: %w", err)
	}
	m := lock.Packages["node_modules/marked"]
	if m.Version == "" || !strings.HasPrefix(m.Integrity, "sha512-") {
		return "", "", fmt.Errorf("package-lock.json does not pin marked with an integrity hash")
	}
	b, err = read(dir, "node_modules/marked/package.json")
	if err != nil {
		return "", "", fmt.Errorf("marked is not installed (run `mage pages`): %w", err)
	}
	var inst struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(b, &inst); err != nil || inst.Version != m.Version {
		return "", "", fmt.Errorf("installed marked is %q but package-lock.json pins %s (run `mage pages`)", inst.Version, m.Version)
	}
	return m.Version, m.Integrity, nil
}

// Build returns the content of approvals.html for the pages directory dir.
func Build(dir string) ([]byte, error) {
	tmpl, err := read(dir, "src/approvals.tmpl.html")
	if err != nil {
		return nil, err
	}
	version, integrity, err := lockedMarked(dir)
	if err != nil {
		return nil, err
	}
	marked, err := read(dir, "node_modules/marked/lib/marked.umd.js")
	if err != nil {
		return nil, err
	}
	licence, err := read(dir, "node_modules/marked/LICENSE")
	if err != nil {
		return nil, err
	}
	render, err := read(dir, "src/render.js")
	if err != nil {
		return nil, err
	}
	for name, b := range map[string][]byte{"marked.umd.js": marked, "LICENSE": licence, "render.js": render} {
		if bytes.Contains(bytes.ToLower(b), []byte("</script")) {
			return nil, fmt.Errorf("%s contains </script and cannot be inlined", name)
		}
	}
	if bytes.Contains(licence, []byte("*/")) {
		return nil, fmt.Errorf("the marked LICENSE contains */ and cannot go into a comment")
	}
	vendored := VendorBegin + "marked@" + version + " " + integrity + " */\n" +
		"/* marked is MIT-licensed; its licence text, as shipped in the package:\n\n" + strings.TrimSpace(string(licence)) + "\n*/\n" +
		strings.TrimSpace(string(marked)) + "\n" + VendorEnd
	out := string(tmpl)
	for placeholder, body := range map[string]string{
		"/*@@MARKED@@*/": vendored,
		"/*@@RENDER@@*/": strings.TrimSpace(string(render)),
	} {
		if strings.Count(out, placeholder) != 1 {
			return nil, fmt.Errorf("template must contain %s exactly once", placeholder)
		}
		out = strings.Replace(out, placeholder, body, 1)
	}
	return []byte(out), nil
}

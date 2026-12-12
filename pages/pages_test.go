package pages

import (
	"encoding/json"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/approvals"
)

// The approvals page runs in a sandboxed iframe on an opaque origin and shows
// text an agent influences (tool names, arguments), so it has hard rules:
// one self-contained file, text only through textContent, no storage. These
// tests pin them; the page's behaviour is checked in a browser.

func rawPage(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("approvals.html")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// page is the page without the vendored marked lexer, which is third-party
// code with its own URLs in comments; the rules below are about our code.
func page(t *testing.T) string {
	t.Helper()
	p := rawPage(t)
	begin := strings.Index(p, VendorBegin)
	end := strings.Index(p, VendorEnd)
	if begin < 0 || end < begin {
		t.Fatal("the vendored code is not marked in the page")
	}
	return p[:begin] + p[end+len(VendorEnd):]
}

func TestPageIsUpToDateWithItsSources(t *testing.T) {
	want, err := Build(".")
	if err != nil {
		t.Fatal(err)
	}
	if rawPage(t) != string(want) {
		t.Fatal("pages/approvals.html is stale: run `go run ./pages/genpage` (it is generated from pages/src and the marked package in pages/node_modules)")
	}
}

// markedLock reads what the lockfile pins for marked, and checks that
// package.json asks for exactly that and for nothing else.
func markedLock(t *testing.T) (version, integrity string) {
	t.Helper()
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	var lock struct {
		Packages map[string]struct {
			Version   string `json:"version"`
			Resolved  string `json:"resolved"`
			Integrity string `json:"integrity"`
		} `json:"packages"`
	}
	for file, into := range map[string]any{"package.json": &pkg, "package-lock.json": &lock} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, into); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
	}
	if len(pkg.DevDependencies) != 0 || len(pkg.Dependencies) != 1 {
		t.Fatalf("package.json may depend on marked and nothing else: %v %v", pkg.Dependencies, pkg.DevDependencies)
	}
	want := pkg.Dependencies["marked"]
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(want) {
		t.Fatalf("marked must be pinned to an exact version, not %q", want)
	}
	if len(lock.Packages) != 2 { // the root and marked
		t.Fatalf("the lockfile holds %d packages, want only marked", len(lock.Packages)-1)
	}
	m := lock.Packages["node_modules/marked"]
	if m.Version != want || !strings.HasPrefix(m.Integrity, "sha512-") || !strings.HasPrefix(m.Resolved, "https://registry.npmjs.org/") {
		t.Fatalf("package-lock.json does not pin marked@%s with an integrity hash: %+v", want, m)
	}
	return m.Version, m.Integrity
}

func installedMarked(t *testing.T, version string) []byte {
	t.Helper()
	b, err := os.ReadFile("node_modules/marked/package.json")
	if err != nil {
		t.Fatal("marked is not installed: run `mage pages` (npm ci --ignore-scripts in pages/): ", err)
	}
	var inst struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(b, &inst) != nil || inst.Version != version {
		t.Fatalf("installed marked is %q, the lockfile pins %s: run `mage pages`", inst.Version, version)
	}
	file, err := os.ReadFile("node_modules/marked/lib/marked.umd.js")
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func TestInlinedLexerIsTheInstalledPackageTheLockfilePins(t *testing.T) {
	version, integrity := markedLock(t)
	file := installedMarked(t, version)
	p := rawPage(t)
	begin := strings.Index(p, VendorBegin)
	end := strings.Index(p, VendorEnd)
	if begin < 0 || end < begin {
		t.Fatal("the vendored code is not marked in the page")
	}
	inlined := p[begin:end]
	if !strings.Contains(inlined, strings.TrimSpace(string(file))) {
		t.Fatal("the lexer inlined in the page differs from node_modules/marked/lib/marked.umd.js")
	}
	if !strings.HasPrefix(inlined, VendorBegin+"marked@"+version+" "+integrity+" ") {
		t.Fatalf("the page does not name marked@%s with the lockfile's integrity", version)
	}
	licence, err := os.ReadFile("node_modules/marked/LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(inlined, "Permission is hereby granted, free of charge") || !strings.Contains(strings.Join(strings.Fields(inlined), " "), strings.Join(strings.Fields(string(licence)), " ")) {
		t.Fatal("the page does not carry marked's licence text")
	}
	if _, err := os.Stat("vendor"); err == nil {
		t.Fatal("pages/vendor must be gone: marked comes from the npm dependency")
	}
	// The page uses the lexer only: marked.parse would build an HTML string.
	for _, bad := range []string{"marked.parse", "marked(", "parseInline", "marked.use", "marked.setOptions"} {
		if strings.Contains(page(t), bad) {
			t.Errorf("page calls %s, but only marked.lexer may be used", bad)
		}
	}
}

// The tests of the pure rendering code run under node's built-in test runner.
func TestRenderingCodePassesItsNodeTests(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal("node is needed to run the renderer tests (pages/src/render.test.js): ", err)
	}
	out, err := exec.Command(node, "--test", "src/render.test.js").CombinedOutput()
	if err != nil {
		t.Fatalf("node --test failed: %v\n%s", err, out)
	}
}

func TestPageIsOneSelfContainedFile(t *testing.T) {
	p := page(t)
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(p)), "<!doctype html>") {
		t.Fatal("not an HTML document")
	}
	if len(p) > 200<<10 {
		t.Fatalf("page is %d bytes", len(p))
	}
	for name, re := range map[string]*regexp.Regexp{
		"external script": regexp.MustCompile(`(?i)<script[^>]*\bsrc\s*=`),
		"link element":    regexp.MustCompile(`(?i)<link\b`),
		"css import":      regexp.MustCompile(`(?i)@import`),
		"remote url":      regexp.MustCompile(`(?i)https?://[\w.-]`),
		"iframe":          regexp.MustCompile(`(?i)<iframe\b`),
	} {
		if m := re.FindString(p); m != "" {
			t.Errorf("%s: %q", name, m)
		}
	}
	// A CSS url() may only carry an inline data: URL.
	for _, style := range regexp.MustCompile(`(?is)<style[^>]*>(.*?)</style>`).FindAllStringSubmatch(p, -1) {
		css := style[1]
		for _, loc := range regexp.MustCompile(`(?i)url\(\s*["']?`).FindAllStringIndex(css, -1) {
			if !strings.HasPrefix(strings.ToLower(css[loc[1]:]), "data:") {
				t.Errorf("css url() that is not a data: URL near %q", css[loc[0]:min(loc[1]+20, len(css))])
			}
		}
	}
}

func TestPageNeverBuildsHTMLFromText(t *testing.T) {
	p := page(t)
	for _, bad := range []string{
		"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "createContextualFragment",
		"eval(", "new Function", "srcdoc", "DOMParser",
	} {
		if strings.Contains(p, bad) {
			t.Errorf("page uses %s, which turns untrusted text into markup or code", bad)
		}
	}
	if regexp.MustCompile(`set(Timeout|Interval)\(\s*["'` + "`" + `]`).MatchString(p) {
		t.Error("page passes a string to setTimeout or setInterval")
	}
}

func TestPageUsesNoStorage(t *testing.T) {
	p := page(t)
	for _, bad := range []string{"localStorage", "sessionStorage", "document.cookie", "indexedDB"} {
		if strings.Contains(p, bad) {
			t.Errorf("page uses %s; the sandbox gives it an opaque origin with no storage", bad)
		}
	}
}

func TestPageSpeaksTheBridgeAndTheWorkersMethods(t *testing.T) {
	p := page(t)
	for _, want := range []string{
		"aoeBridge", "plugins.uiState", "sessions.list", "openSession", `"ready"`, "location.hash",
		approvals.PluginID, approvals.PageID,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("page does not mention %q", want)
		}
	}
}

func TestPageCannotDecide(t *testing.T) {
	p := page(t)
	for _, bad := range []string{"approval.approve", "approval.deny", "approval.arm", "confirmed:"} {
		if strings.Contains(p, bad) {
			t.Errorf("page contains %q", bad)
		}
	}
	if n := strings.Count(p, `call("action"`); n != 1 || !strings.Contains(p, `call("action", { method: OPEN_METHOD[t.kind], params: { id } })`) {
		t.Errorf("the page may fire only an open method with nothing but an id, found %d action calls", n)
	}
	methods := regexp.MustCompile(`const OPEN_METHOD = \{ approval: "([^"]*)", action: "([^"]*)" \};`).FindAllStringSubmatch(p, -1)
	if strings.Count(p, "OPEN_METHOD =") != 1 || len(methods) != 1 || methods[0][1] != approvals.MethodOpen || methods[0][2] != approvals.MethodOpenAction {
		t.Errorf("the open methods must be exactly %s and %s, found %v", approvals.MethodOpen, approvals.MethodOpenAction, methods)
	}
	if !strings.Contains(p, `return Object.hasOwn(TARGET_ID, t.kind) && typeof t.id === "string" && TARGET_ID[t.kind].test(t.id);`) ||
		!strings.Contains(p, `if (!validTarget(t) || openBusy(t)) return;`) {
		t.Error("an open request must only ever carry a known kind and a well-formed id")
	}
	for _, want := range []string{"p.url", "p.truncated", "state.gatekeeper", "a.url", "state.actions"} {
		if !strings.Contains(p, want) {
			t.Errorf("page does not read %s", want)
		}
	}
}

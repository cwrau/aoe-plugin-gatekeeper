package pages

import (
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
		t.Fatal("pages/approvals.html is stale: run `go run ./pages/genpage` (it is generated from pages/src and pages/vendor)")
	}
}

func TestVendoredLexerIsTheOneThatIsPinned(t *testing.T) {
	file, err := os.ReadFile("vendor/marked.umd.js")
	if err != nil {
		t.Fatal(err)
	}
	p := rawPage(t)
	inlined := p[strings.Index(p, VendorBegin):]
	inlined = inlined[:strings.Index(inlined, VendorEnd)]
	if !strings.Contains(inlined, strings.TrimSpace(string(file))) {
		t.Fatal("the lexer inlined in the page differs from vendor/marked.umd.js")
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
		approvals.MethodApprove, approvals.MethodDeny,
	} {
		if !strings.Contains(p, want) {
			t.Errorf("page does not mention %q", want)
		}
	}
}

func TestPageNeverApprovesWhatItCouldNotShowInFull(t *testing.T) {
	p := page(t)
	if !strings.Contains(p, "p.truncated") {
		t.Fatal("the page must read the truncated flag of each approval and refuse to approve a truncated call")
	}
}

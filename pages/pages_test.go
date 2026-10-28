package pages

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/approvals"
)

// The approvals page runs in a sandboxed iframe on an opaque origin and shows
// text an agent influences (tool names, arguments), so it has hard rules:
// one self-contained file, text only through textContent, no storage. These
// tests pin them; the page's behaviour is checked in a browser.

func page(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("approvals.html")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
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
		"remote url":      regexp.MustCompile(`(?i)https?://`),
		"iframe":          regexp.MustCompile(`(?i)<iframe\b`),
	} {
		if m := re.FindString(p); m != "" {
			t.Errorf("%s: %q", name, m)
		}
	}
	// A CSS url() may only carry an inline data: URL.
	for _, loc := range regexp.MustCompile(`(?i)url\(\s*["']?`).FindAllStringIndex(p, -1) {
		if !strings.HasPrefix(strings.ToLower(p[loc[1]:]), "data:") {
			t.Errorf("css url() that is not a data: URL near %q", p[loc[0]:min(loc[1]+20, len(p))])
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

package pages

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/cwrau/aoe-plugin-gatekeeper/internal/approvals"
	"github.com/cwrau/aoe-plugin-gatekeeper/internal/service"
)

// The manifest must declare every UI slot the worker pushes to (AoE rejects a
// push to an undeclared slot) and every capability its host calls need.

func manifest(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../aoe-plugin.toml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// uiBlocks returns the key/value pairs of each [[ui]] table.
func uiBlocks(m string) []map[string]string {
	var out []map[string]string
	parts := strings.Split(m, "[[ui]]")[1:]
	for _, part := range parts {
		block := map[string]string{}
		for line := range strings.SplitSeq(part, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "[") {
				break // the next table
			}
			if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
				block[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
			}
		}
		out = append(out, block)
	}
	return out
}

func TestManifestDeclaresEveryApprovalSlot(t *testing.T) {
	blocks := uiBlocks(manifest(t))
	want := []struct{ slot, id string }{
		{approvals.SlotHeader, approvals.HeaderID},
		{approvals.SlotHeader, approvals.ActionsID},
		{approvals.SlotStatusBar, approvals.HeaderID},
		{approvals.SlotStatusBar, approvals.ActionsID},
		{approvals.SlotBadge, approvals.BadgeID},
		{approvals.SlotPane, approvals.PaneID},
		{approvals.SlotPage, approvals.PageID},
		{service.StatusSlot, service.StatusID},
		{service.RemovedSlot, service.RemovedID},
	}
	for _, w := range want {
		found := false
		for _, b := range blocks {
			found = found || (b["slot"] == w.slot && b["id"] == w.id)
		}
		if !found {
			t.Errorf("manifest has no [[ui]] slot %q id %q", w.slot, w.id)
		}
	}
}

func TestManifestPageEntryExistsAndIsTitled(t *testing.T) {
	for _, b := range uiBlocks(manifest(t)) {
		if b["slot"] != approvals.SlotPage {
			continue
		}
		if b["title"] == "" || b["entry"] == "" {
			t.Fatalf("page needs a title and an entry: %v", b)
		}
		if _, err := os.Stat("../" + b["entry"]); err != nil {
			t.Fatalf("page entry %q: %v", b["entry"], err)
		}
		if !strings.HasSuffix(b["entry"], ".html") {
			t.Fatalf("page entry %q is not an .html file", b["entry"])
		}
		// Opens the page on one approval from a toast or a phone link; hosts
		// without deep links ignore the key.
		if b["deep_link"] != "true" {
			t.Fatalf("the approvals page must opt in to deep links: %v", b)
		}
		return
	}
	t.Fatal("no page slot")
}

func TestManifestCapabilitiesCoverTheWorkersHostCalls(t *testing.T) {
	m := manifest(t)
	caps := regexp.MustCompile(`(?m)^capabilities\s*=\s*\[(.*)\]`).FindStringSubmatch(m)
	if caps == nil {
		t.Fatal("no capabilities line")
	}
	for _, c := range []string{"runtime.worker", "mcp.rewrite", "mcp.serve", "notifications", "session.read"} {
		if !strings.Contains(caps[1], `"`+c+`"`) {
			t.Errorf("capability %q missing: toasts need notifications, session titles and the page's session list need session.read", c)
		}
	}
}

func TestManifestAPIVersionCoversThePageAndHeaderSlots(t *testing.T) {
	m := regexp.MustCompile(`(?m)^api_version\s*=\s*(\d+)`).FindStringSubmatch(manifest(t))
	if m == nil {
		t.Fatal("no api_version")
	}
	v, _ := strconv.Atoi(m[1])
	// page needs 16, header-start 17, deep_link 20, then mcp.rewrite 24 and
	// mcp.serve 26 in upstream's numbering (main itself took 23 for the
	// suggestions contract).
	if v < 54 {
		t.Fatalf("api_version %d, but the MCP gateway needs 54", v)
	}
	if strings.Contains(manifest(t), "deep_link = true") && v < 20 {
		t.Fatalf("api_version %d, but deep_link needs 20", v)
	}
}

func setting(t *testing.T, key string) string {
	t.Helper()
	m := manifest(t)
	i := strings.Index(m, `key = "`+key+`"`)
	if i < 0 {
		t.Fatalf("no %s setting", key)
	}
	block := m[i:]
	if j := strings.Index(block, "[[settings]]"); j >= 0 {
		block = block[:j]
	}
	return block
}

func TestManifestOffersTheModeSettingWithLocalAsDefault(t *testing.T) {
	block := setting(t, "mode")
	for _, want := range []string{`type = "select"`, `options = ["local", "remote"]`, `default = "local"`} {
		if !strings.Contains(block, want) {
			t.Errorf("mode setting lacks %s", want)
		}
	}
}

func TestManifestHookSeesEverySession(t *testing.T) {
	m := manifest(t)
	i := strings.Index(m, "[hooks.mcp_rewrite]")
	if i < 0 {
		t.Fatal("no mcp_rewrite hook")
	}
	block := m[i:]
	if j := strings.Index(block[1:], "\n["); j >= 0 {
		block = block[:j+1]
	}
	if !strings.Contains(block, `applies_to = "all"`) {
		t.Fatalf("host sessions must be registered too: %s", block)
	}
	if !strings.Contains(block, "gateway = true") {
		t.Fatalf("the hook must offer itself as AoE's MCP gateway to get plugin-served servers: %s", block)
	}
}

func TestManifestHasNoServerRulesOrHostPassthrough(t *testing.T) {
	m := manifest(t)
	for _, key := range []string{"rules", "host_passthrough"} {
		if strings.Contains(m, `key = "`+key+`"`) {
			t.Errorf("every server goes through gatekeeper, yet the manifest still offers %s", key)
		}
	}
}

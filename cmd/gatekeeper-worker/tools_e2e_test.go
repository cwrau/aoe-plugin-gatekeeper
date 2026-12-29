package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func toolsRequest(server string) string {
	return `{"jsonrpc":"2.0","id":"h-7","method":"mcp.gateway.tools.list","params":{"server":"` + server +
		`","type":"http","url":"https://docs.gatekeeper.invalid/mcp","session_id":null}}`
}

func TestEndToEndGatewayToolListComesFromGatekeeper(t *testing.T) {
	admin, sock := startFakeAdmin(t)
	quoted, _ := json.Marshal(sock)

	line, _, _ := runWorker(t, map[string]string{"admin_socket": string(quoted)}, toolsRequest("docs"))

	var reply struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal([]byte(line), &reply); err != nil {
		t.Fatal(err)
	}
	want := `{"tools":[{"name":"read_it","annotations":{"readOnlyHint":true}},{"name":"write_it","annotations":{"readOnlyHint":false}}]}`
	if string(reply.Result) != want {
		t.Fatalf("reply %s", line)
	}
	reqs := admin.snapshot()
	if len(reqs) != 1 || reqs[0].body != `{"name":"docs","type":"http","url":"https://docs.gatekeeper.invalid/mcp"}` {
		t.Fatalf("admin requests %+v", reqs)
	}
}

func TestEndToEndGatewayToolListFailureIsAnOrdinaryError(t *testing.T) {
	_, sock := startFakeAdmin(t)
	quoted, _ := json.Marshal(sock)
	for name, values := range map[string]map[string]string{
		"gatekeeper refuses": {"admin_socket": string(quoted)},
		"remote mode":        {"admin_socket": string(quoted), "mode": `"remote"`},
	} {
		line, _, _ := runWorker(t, values, toolsRequest("other"))
		if !strings.Contains(line, `"error"`) || strings.Contains(line, "-32601") || strings.Contains(line, `"tools":`) {
			t.Errorf("%s: %s", name, line)
		}
	}
}

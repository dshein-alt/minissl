package api_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
)

// ------------------------------------------------------------------ envelope

// The envelope is checked before anything runs, and a message that fails the
// check is answered with a protocol error: a tool is never executed on a body
// the server could not read to the end.
func TestMCPRPCValidation(t *testing.T) {
	e := newEnv(t, "tok")

	cases := []struct {
		name   string
		body   string
		code   int
		status int
	}{
		{"empty", "", -32700, 400},
		{"whitespace", "   ", -32700, 400},
		{"truncated", `{"jsonrpc":"2.0","id":1,"method":"tools/`, -32700, 400},
		{"trailing value", modernCall(`"1"`, "tools/list") + modernCall(`"2"`, "tools/list"), -32700, 400},
		{"trailing garbage", modernCall(`"1"`, "tools/list") + " !", -32700, 400},
		{"batch", `[` + modernCall(`"1"`, "tools/list") + `]`, -32600, 400},
		{"array of one", `[]`, -32600, 400},
		{"scalar", `42`, -32600, 400},
		{"duplicate method", `{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/list"}`, -32600, 400},
		{"duplicate nested", modernBody("1", "tools/call",
			`{"name":"cert_list","arguments":{"limit":1,"limit":2}}`), -32600, 400},
		{"duplicate deep", modernBody("1", "tools/call",
			`{"name":"cert_issue","arguments":{"sans":["dns:a"],"cn":{"a":1,"a":2}}}`), -32600, 400},
		{"null id", `{"jsonrpc":"2.0","id":null,"method":"tools/list"}`, -32600, 400},
		{"fraction id", `{"jsonrpc":"2.0","id":1.5,"method":"tools/list"}`, -32600, 400},
		{"exponent id", `{"jsonrpc":"2.0","id":1e3,"method":"tools/list"}`, -32600, 400},
		{"boolean id", `{"jsonrpc":"2.0","id":true,"method":"tools/list"}`, -32600, 400},
		{"array id", `{"jsonrpc":"2.0","id":[1],"method":"tools/list"}`, -32600, 400},
		{"object id", `{"jsonrpc":"2.0","id":{"a":1},"method":"tools/list"}`, -32600, 400},
		{"client response", `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`, -32600, 400},
		{"client error response", `{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"x"}}`, -32600, 400},
		{"wrong version", `{"jsonrpc":"2.1","id":1,"method":"tools/list"}`, -32600, 400},
		{"no version", `{"id":1,"method":"tools/list"}`, -32600, 400},
		{"method not a string", `{"jsonrpc":"2.0","id":1,"method":7}`, -32600, 400},
		{"empty method", `{"jsonrpc":"2.0","id":1,"method":""}`, -32600, 400},
		{"params a string", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":"x"}`, -32600, 400},
		{"params null", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":null}`, -32600, 400},
		{"extra envelope field", `{"jsonrpc":"2.0","id":1,"method":"tools/list","sid":"x"}`, -32600, 400},
		{"protocol field is case-sensitive", `{"jsonrpc":"2.0","id":1,"Method":"tools/list"}`, -32600, 400},
		{"unknown method", modernCall(`"1"`, "no/such"), -32601, 404},
		{"notification method with an id", modernCall(`"1"`, "notifications/initialized"), -32601, 404},
	}
	for _, tc := range cases {
		status, _, raw := e.mcpPost(t, methodOf(t, tc.body), tc.body, nil)
		if status != tc.status {
			t.Errorf("%s: %d, want %d: %s", tc.name, status, tc.status, raw)
			continue
		}
		if got := mcpDecode(t, raw).Error; got == nil || got.Code != tc.code {
			t.Errorf("%s: error = %+v, want code %d", tc.name, got, tc.code)
		}
	}

	// Invalid UTF-8 is a parse error, not a message with a strange string in it.
	status, _, raw := e.mcpPost(t, "tools/list", modernCall(`"1"`, "tools/list")[:40]+"\xff\xfe", nil)
	if status != 400 || mcpDecode(t, raw).Error.Code != -32700 {
		t.Errorf("invalid UTF-8: %d %s", status, raw)
	}
}

// methodOf mirrors the Mcp-Method header from the body, so a fixture that is
// about the body is not also about the header.
func methodOf(t *testing.T, body string) string {
	t.Helper()
	var m struct {
		Method string `json:"method"`
	}
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		return ""
	}
	return m.Method
}

// A reply to a message with no readable id carries no id in the modern revision,
// which forbids null, and a null id in the legacy one, which expects it.
func TestMCPErrorIDs(t *testing.T) {
	e := newEnv(t, "tok")

	status, _, raw := e.mcpPost(t, "tools/list", `{"jsonrpc":"2.0","id":1.5,"method":"tools/list"}`, nil)
	r := mcpDecode(t, raw)
	if status != 400 || r.hasID() || r.Error == nil {
		t.Errorf("modern parse failure: %d %s", status, raw)
	}

	// Legacy traffic (no mirrored headers) gets the null id JSON-RPC asks for.
	legacy := `{"jsonrpc":"2.0","id":1.5,"method":"tools/list"}`
	status, _, raw = e.mcpPost(t, "", legacy, map[string][]string{"Mcp-Method": nil, "MCP-Protocol-Version": nil})
	r = mcpDecode(t, raw)
	if string(r.ID) != "null" {
		t.Errorf("legacy parse failure id = %s, want null (%s)", r.ID, raw)
	}
}

// An id is echoed as it arrived: a string keeps its characters, an integer keeps
// its digits, and a number past 2^53 keeps all of them.
func TestMCPIDPreservation(t *testing.T) {
	e := newEnv(t, "tok")
	for _, id := range []string{`"list-1"`, `"∞ id"`, `9007199254740993`, `-42`, `0`, `123456789012345678901234567890`} {
		r := e.mcpOK(t, "tools/list", modernCall(id, "tools/list"))
		if got := string(r.ID); got != id {
			t.Errorf("id %s came back as %s", id, got)
		}
	}
}

// ------------------------------------------------------------------ modern

func TestMCPModernDiscovery(t *testing.T) {
	e := newEnv(t, "tok")
	r := e.mcpOK(t, "server/discover", modernCall(`"discover-1"`, "server/discover"))

	if r.Result["resultType"] != "complete" {
		t.Errorf("resultType = %v, want complete", r.Result["resultType"])
	}
	versions, _ := r.Result["supportedVersions"].([]any)
	if len(versions) != 2 || versions[0] != revModern || versions[1] != revLegacy {
		t.Errorf("supportedVersions = %v, want [%s %s]", versions, revModern, revLegacy)
	}
	caps, ok := r.Result["capabilities"].(map[string]any)
	if !ok {
		t.Fatal("no capabilities")
	}
	if _, ok := caps["tools"].(map[string]any); !ok {
		t.Errorf("capabilities.tools = %v, want an object", caps["tools"])
	}
	if _, exists := caps["resources"]; exists {
		t.Error("the server advertises resources it does not serve")
	}
	meta, _ := r.Result["_meta"].(map[string]any)
	info, _ := meta[metaServer].(map[string]any)
	if info["name"] != "minissl" || info["version"] == "" || info["version"] == nil {
		t.Errorf("server identity = %v", meta)
	}
}

// Discovery is optional: a client may invoke a tool on a fresh endpoint without
// a round trip first, and every result says what it is.
func TestMCPModernDirectCalls(t *testing.T) {
	e := newEnv(t, "tok")

	r := e.mcpOK(t, "tools/list", modernCall(`"list-1"`, "tools/list"))
	if r.Result["resultType"] != "complete" {
		t.Error("tools/list carries no resultType")
	}
	if _, ok := r.Result["nextCursor"]; ok {
		t.Error("the server issued a cursor it cannot honour")
	}
	tools, _ := r.Result["tools"].([]any)
	if len(tools) != 9 {
		t.Fatalf("%d tools, want 9", len(tools))
	}
	want := []string{"ca_status", "artifact_get", "cert_list", "cert_get",
		"cert_issue", "cert_renew", "cert_revoke", "cert_unrevoke", "crl_refresh"}
	for i, name := range want {
		tool, _ := tools[i].(map[string]any)
		if tool["name"] != name {
			t.Errorf("tool %d is %v, want %s", i, tool["name"], name)
		}
		if tool["description"] == "" || tool["description"] == nil {
			t.Errorf("%s has no description", name)
		}
		for _, key := range []string{"inputSchema", "outputSchema", "annotations"} {
			if _, ok := tool[key].(map[string]any); !ok {
				t.Errorf("%s carries no %s", name, key)
			}
		}
	}

	r = e.mcpCall(t, "tools/call", toolCall(`"call-1"`, "ca_status", ""),
		map[string][]string{"Mcp-Name": {"ca_status"}})
	if r.Result["resultType"] != "complete" {
		t.Error("a tool result carries no resultType")
	}
	if _, isError, _ := r.tool(t); isError {
		t.Error("ca_status failed on a fresh endpoint")
	}
}

// The per-request metadata is the request's own handshake: the version, the
// capabilities and, when present, the client's identity.
func TestMCPModernMetadata(t *testing.T) {
	e := newEnv(t, "tok")
	params := func(meta string) string { return modernBody(`"1"`, "tools/list", `{"_meta":`+meta+`}`) }

	cases := []struct {
		name   string
		meta   string
		status int
		code   int
	}{
		{"full", metaJSON(), 200, 0},
		{"with client info", metaJSON(`"` + metaInfo + `":{"name":"cli","version":"1.0"}`), 200, 0},
		{"with extra metadata", metaJSON(`"com.example/trace":"x"`), 200, 0},
		{"no capabilities", `{"` + metaVersion + `":"` + revModern + `"}`, 400, -32602},
		{"empty capabilities", `{"` + metaVersion + `":"` + revModern + `","` + metaCaps + `":{}}`, 200, 0},
		{"capabilities not an object", `{"` + metaVersion + `":"` + revModern + `","` + metaCaps + `":[]}`, 400, -32602},
		// null decodes into an empty map without complaint, and it is not a set
		// of capabilities: a call that declares null declares nothing.
		{"capabilities null", `{"` + metaVersion + `":"` + revModern + `","` + metaCaps + `":null}`, 400, -32602},
		{"client info null", metaJSON(`"` + metaInfo + `":null`), 400, -32602},
		{"no version", `{"` + metaCaps + `":{}}`, 400, -32602},
		{"empty version", `{"` + metaVersion + `":"", "` + metaCaps + `":{}}`, 400, -32602},
		{"version not a string", `{"` + metaVersion + `":7, "` + metaCaps + `":{}}`, 400, -32602},
		{"no metadata", `{}`, 400, -32602},
		{"client info without a name", metaJSON(`"` + metaInfo + `":{"version":"1.0"}`), 400, -32602},
		{"client info not an object", metaJSON(`"` + metaInfo + `":"cli"`), 400, -32602},
	}
	for _, tc := range cases {
		body := params(tc.meta)
		status, _, raw := e.mcpPost(t, "tools/list", body, nil)
		if status != tc.status {
			t.Errorf("%s: %d, want %d: %s", tc.name, status, tc.status, raw)
			continue
		}
		if tc.code != 0 {
			if got := mcpDecode(t, raw).Error; got == nil || got.Code != tc.code {
				t.Errorf("%s: error = %+v, want %d", tc.name, got, tc.code)
			}
		}
	}

	// No params at all is a modern request with no metadata, which is the same
	// missing-metadata case.
	if status, _, _ := e.mcpPost(t, "tools/list", modernBody(`"1"`, "tools/list", ""), nil); status != 400 {
		t.Errorf("a modern request with no params = %d, want 400", status)
	}
}

// The mirrored headers are checked against the body, so that a gateway routing
// on a header and this server acting on a body cannot be told different things.
func TestMCPModernHeaders(t *testing.T) {
	e := newEnv(t, "tok")
	call := modernCall(`"1"`, "tools/list")
	cases := []struct {
		name    string
		body    string
		headers map[string][]string
		status  int
		code    int
	}{
		{"no method header", call, map[string][]string{"Mcp-Method": nil}, 400, -32020},
		{"empty method header", call, map[string][]string{"Mcp-Method": {""}}, 400, -32020},
		{"duplicate method header", call, map[string][]string{"Mcp-Method": {"tools/list", "tools/list"}}, 400, -32020},
		{"mismatched method header", call, map[string][]string{"Mcp-Method": {"tools/call"}}, 400, -32020},
		{"method header case", call, map[string][]string{"Mcp-Method": {"Tools/List"}}, 400, -32020},
		{"no version header", call, map[string][]string{"MCP-Protocol-Version": nil}, 400, -32020},
		{"duplicate version header", call, map[string][]string{"MCP-Protocol-Version": {revModern, revModern}}, 400, -32020},
		{"version header disagrees", call, map[string][]string{"MCP-Protocol-Version": {"2025-06-18"}}, 400, -32020},
		{"header name is case-insensitive", call, map[string][]string{"mcp-method": {"tools/list"}, "mcp-protocol-version": {revModern}}, 200, 0},
		{"name header ignored on list", call, map[string][]string{"Mcp-Name": {"whatever"}}, 200, 0},
		{"call without a name header", toolCall(`"1"`, "ca_status", ""), map[string][]string{"Mcp-Name": nil}, 400, -32020},
		{"call with a matching name", toolCall(`"1"`, "ca_status", ""), map[string][]string{"Mcp-Name": {"ca_status"}}, 200, 0},
		{"call with a base64 name", toolCall(`"1"`, "ca_status", ""),
			map[string][]string{"Mcp-Name": {"=?base64?" + b64("ca_status") + "?="}}, 200, 0},
		{"call with a broken base64 name", toolCall(`"1"`, "ca_status", ""),
			map[string][]string{"Mcp-Name": {"=?base64?not base64!?="}}, 400, -32020},
		{"call with a mismatched name", toolCall(`"1"`, "ca_status", ""), map[string][]string{"Mcp-Name": {"cert_list"}}, 400, -32020},
		{"call with a duplicate name", toolCall(`"1"`, "ca_status", ""),
			map[string][]string{"Mcp-Name": {"ca_status", "ca_status"}}, 400, -32020},
		{"call with an empty name in the body", modernBody(`"1"`, "tools/call", `{"_meta":`+metaJSON()+`,"name":""}`),
			map[string][]string{"Mcp-Name": {"ca_status"}}, 400, -32602},
		{"param headers are ignored", call, map[string][]string{"Mcp-Param-Tenant": {"acme"}}, 200, 0},
	}
	for _, tc := range cases {
		status, _, raw := e.mcpPost(t, methodOf(t, tc.body), tc.body, tc.headers)
		if status != tc.status {
			t.Errorf("%s: %d, want %d: %s", tc.name, status, tc.status, raw)
			continue
		}
		if tc.code != 0 {
			if got := mcpDecode(t, raw).Error; got == nil || got.Code != tc.code {
				t.Errorf("%s: error = %+v, want %d", tc.name, got, tc.code)
			}
		}
	}
}

// A version the server does not speak is answered with the list it does, so a
// client can pick one; the legacy revision is not a modern envelope at all.
func TestMCPModernVersion(t *testing.T) {
	e := newEnv(t, "tok")

	for _, tc := range []struct {
		name    string
		version string
		status  int
		code    int
	}{
		{"a future revision", "2027-01-01", 400, -32022},
		{"a legacy revision", revLegacy, 400, -32602},
		{"an old revision", "2025-06-18", 400, -32022},
		{"not a date", "tomorrow", 400, -32022},
	} {
		body := modernBody(`"1"`, "tools/list", `{"_meta":`+metaJSON2(tc.version)+`}`)
		status, _, raw := e.mcpPost(t, "tools/list", body, map[string][]string{"MCP-Protocol-Version": {tc.version}})
		if status != tc.status {
			t.Errorf("%s: %d, want %d: %s", tc.name, status, tc.status, raw)
			continue
		}
		r := mcpDecode(t, raw)
		if r.Error == nil || r.Error.Code != tc.code {
			t.Errorf("%s: error = %+v, want %d", tc.name, r.Error, tc.code)
			continue
		}
		if tc.code == -32022 {
			data, _ := r.Error.Data.(map[string]any)
			supported, _ := data["supported"].([]any)
			if len(supported) != 2 || data["requested"] != tc.version {
				t.Errorf("%s: data = %v, want the supported versions and %q", tc.name, data, tc.version)
			}
		}
	}
}

// metaJSON2 is the per-request metadata naming one protocol version.
func metaJSON2(version string) string {
	return `{"` + metaVersion + `":"` + version + `","` + metaCaps + `":{}}`
}

// A modern request for a method this server does not serve is a 404 with
// -32601, which is how a client tells "no such method here" from "no such
// endpoint at this URL" and knows not to fall back to an older transport.
func TestMCPModernUnknownMethod(t *testing.T) {
	e := newEnv(t, "tok")
	for _, m := range []string{"resources/list", "prompts/list", "initialize", "ping", "subscriptions/listen"} {
		status, _, raw := e.mcpPost(t, m, modernCall(`"1"`, m), nil)
		if status != http.StatusNotFound {
			t.Errorf("%s: %d, want 404: %s", m, status, raw)
			continue
		}
		if got := mcpDecode(t, raw).Error; got == nil || got.Code != -32601 {
			t.Errorf("%s: error = %+v, want -32601", m, got)
		}
	}
}

// This revision defines no client-to-server notification over Streamable HTTP,
// so a notification POST is a bad request with no body — and no tool runs.
func TestMCPModernNotification(t *testing.T) {
	e := newEnv(t, "tok")
	body := modernBody("", "tools/call", `{"_meta":`+metaJSON()+`,"name":"cert_issue","arguments":{"sans":["dns:mcp.local"]}}`)
	status, hdr, raw := e.mcpPost(t, "tools/call", body, map[string][]string{"Mcp-Name": {"cert_issue"}})
	if status != http.StatusBadRequest || len(raw) != 0 {
		t.Fatalf("a modern notification = %d %q, want 400 with an empty body", status, raw)
	}
	if hdr.Get("Mcp-Session-Id") != "" {
		t.Error("the endpoint issued a session id")
	}
	if _, err := e.ca.Get("mcp.local"); err == nil {
		t.Error("a notification executed a tool")
	}
}

// ------------------------------------------------------------------ legacy

// The initialize-era client shakes hands, is answered with the revision this
// server speaks, and names it on every later POST.
func TestMCPLegacyFlow(t *testing.T) {
	e := newEnv(t, "tok")
	legacy := map[string][]string{"Mcp-Method": nil, "MCP-Protocol-Version": nil}
	withVersion := map[string][]string{"Mcp-Method": nil, "MCP-Protocol-Version": {revLegacy}}

	init := legacyBody(`"init-1"`, "initialize", `{"protocolVersion":"`+revLegacy+
		`","capabilities":{"roots":{}},"clientInfo":{"name":"cli","version":"1.0"}}`)
	r := e.mcpCall(t, "", init, legacy)
	if r.Result["protocolVersion"] != revLegacy {
		t.Errorf("negotiated %v, want %s", r.Result["protocolVersion"], revLegacy)
	}
	if _, ok := r.Result["capabilities"].(map[string]any)["tools"]; !ok {
		t.Error("the handshake advertises no tools capability")
	}
	info, _ := r.Result["serverInfo"].(map[string]any)
	if info["name"] != "minissl" || info["version"] == "" || info["version"] == nil {
		t.Errorf("serverInfo = %v", r.Result["serverInfo"])
	}
	if _, ok := r.Result["resultType"]; ok {
		t.Error("a legacy result carries a modern resultType")
	}
	if _, ok := r.Result["_meta"]; ok {
		t.Error("a legacy result carries modern metadata")
	}

	// A client that proposes a revision the server does not have gets the
	// counteroffer, not an error: that is how the era negotiates.
	probe := legacyBody(`"init-2"`, "initialize", `{"protocolVersion":"1999-01-01",
		"capabilities":{},"clientInfo":{"name":"cli","version":"1"}}`)
	r = e.mcpCall(t, "", probe, legacy)
	if r.Result["protocolVersion"] != revLegacy {
		t.Errorf("counteroffer = %v, want %s", r.Result["protocolVersion"], revLegacy)
	}

	// The handshake's own parameters.
	// The handshake's own parameters: a bad one is a -32602, which this revision
	// reports inside a 200.
	for _, tc := range []struct {
		name   string
		params string
	}{
		{"no protocolVersion", `{"capabilities":{},"clientInfo":{"name":"a","version":"1"}}`},
		{"no capabilities", `{"protocolVersion":"` + revLegacy + `","clientInfo":{"name":"a","version":"1"}}`},
		{"null capabilities", `{"protocolVersion":"` + revLegacy + `","capabilities":null,"clientInfo":{"name":"a","version":"1"}}`},
		{"null metadata", `{"protocolVersion":"` + revLegacy + `","capabilities":{},"clientInfo":{"name":"a","version":"1"},"_meta":null}`},
		{"clientInfo without a version", `{"protocolVersion":"` + revLegacy +
			`","capabilities":{},"clientInfo":{"name":"a"}}`},
		{"clientInfo not an object", `{"protocolVersion":"` + revLegacy +
			`","capabilities":{},"clientInfo":"cli"}`},
		{"no params", ""},
	} {
		body := legacyBody(`"init-3"`, "initialize", tc.params)
		status, _, raw := e.mcpPost(t, "", body, legacy)
		if status != http.StatusOK {
			t.Errorf("%s: %d, want 200: %s", tc.name, status, raw)
			continue
		}
		if got := mcpDecode(t, raw).Error; got == nil || got.Code != -32602 {
			t.Errorf("%s: error = %+v, want -32602", tc.name, got)
		}
	}

	// initialized: accepted, with no body and no session.
	status, hdr, raw := e.mcpPost(t, "", legacyBody("", "notifications/initialized", ""), withVersion)
	if status != http.StatusAccepted || len(raw) != 0 {
		t.Errorf("notifications/initialized = %d %q, want 202 with an empty body", status, raw)
	}
	if hdr.Get("Mcp-Session-Id") != "" {
		t.Error("the handshake issued a session id")
	}

	// ping, the tools, and a call.
	r = e.mcpCall(t, "", legacyBody(`"p"`, "ping", ""), withVersion)
	if len(r.Result) != 0 {
		t.Errorf("ping = %v, want {}", r.Result)
	}
	r = e.mcpCall(t, "", legacyBody(`"l"`, "tools/list", ""), withVersion)
	if tools, _ := r.Result["tools"].([]any); len(tools) != 9 {
		t.Errorf("%d tools on the legacy wire", len(tools))
	}
	r = e.mcpCall(t, "", legacyBody(`"c"`, "tools/call", `{"name":"ca_status"}`), withVersion)
	if _, isError, structured := r.tool(t); isError || structured["root"] == nil {
		t.Errorf("legacy ca_status = %v", r.Result)
	}

	for _, tc := range []struct{ method, params string }{
		{"ping", `{"_meta":null}`},
		{"tools/list", `{"_meta":null}`},
		{"tools/call", `{"name":"ca_status","_meta":[]}`},
	} {
		status, _, raw := e.mcpPost(t, "", legacyBody(`"bad-meta"`, tc.method, tc.params), withVersion)
		if status != http.StatusOK {
			t.Errorf("%s with malformed metadata = %d, want 200: %s", tc.method, status, raw)
			continue
		}
		if got := mcpDecode(t, raw).Error; got == nil || got.Code != -32602 {
			t.Errorf("%s with malformed metadata: error = %+v, want -32602", tc.method, got)
		}
	}

	// A cursor is a page this server cannot give: it issues none.
	status, _, raw = e.mcpPost(t, "", legacyBody(`"l"`, "tools/list", `{"cursor":"x"}`), withVersion)
	if status != http.StatusOK || mcpDecode(t, raw).Error == nil || mcpDecode(t, raw).Error.Code != -32602 {
		t.Errorf("a cursor on tools/list = %d %s", status, raw)
	}

	// Every POST after the handshake names the revision.
	for _, tc := range []struct {
		name    string
		headers map[string][]string
	}{
		{"no version header", legacy},
		{"an old revision", map[string][]string{"Mcp-Method": nil, "MCP-Protocol-Version": {"2025-06-18"}}},
		{"a modern revision", map[string][]string{"Mcp-Method": nil, "MCP-Protocol-Version": {revModern}}},
		{"two version headers", map[string][]string{"Mcp-Method": nil, "MCP-Protocol-Version": {revLegacy, revLegacy}}},
	} {
		status, _, raw := e.mcpPost(t, "", legacyBody(`"l"`, "tools/list", ""), tc.headers)
		if status != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400: %s", tc.name, status, raw)
		}
	}

	// An unknown method is a 200 with -32601: this revision has no mapping from
	// a JSON-RPC error to an HTTP status.
	status, _, raw = e.mcpPost(t, "", legacyBody(`"u"`, "resources/list", ""), withVersion)
	if status != http.StatusOK {
		t.Errorf("a legacy unknown method = %d, want 200: %s", status, raw)
	}
	if got := mcpDecode(t, raw).Error; got == nil || got.Code != -32601 {
		t.Errorf("a legacy unknown method: error = %+v, want -32601", got)
	}

	// A session id sent by an old client is ignored, never echoed.
	status, hdr, _ = e.mcpPost(t, "", legacyBody(`"l"`, "tools/list", ""),
		map[string][]string{"Mcp-Method": nil, "MCP-Protocol-Version": {revLegacy}, "Mcp-Session-Id": {"abc"}})
	if status != http.StatusOK || hdr.Get("Mcp-Session-Id") != "" {
		t.Errorf("an incoming session id: %d %q", status, hdr.Get("Mcp-Session-Id"))
	}
}

// A legacy notification with an id is a request for a method that has no
// answer, and a legacy request without one is a notification this server has no
// use for.
func TestMCPLegacyNotifications(t *testing.T) {
	e := newEnv(t, "tok")
	withVersion := map[string][]string{"Mcp-Method": nil, "MCP-Protocol-Version": {revLegacy}}

	status, _, raw := e.mcpPost(t, "", legacyBody(`"n"`, "notifications/initialized", ""), withVersion)
	if status != http.StatusOK || mcpDecode(t, raw).Error == nil || mcpDecode(t, raw).Error.Code != -32601 {
		t.Errorf("initialized with an id = %d %s, want 200/-32601", status, raw)
	}
	status, _, raw = e.mcpPost(t, "", legacyBody("", "ping", ""), withVersion)
	if status != http.StatusBadRequest || len(raw) != 0 {
		t.Errorf("a ping notification = %d %q, want 400 with an empty body", status, raw)
	}
	status, _, raw = e.mcpPost(t, "", legacyBody("", "tools/call", `{"name":"ca_status"}`), withVersion)
	if status != http.StatusBadRequest || len(raw) != 0 {
		t.Errorf("a tools/call notification = %d %q, want 400 with an empty body", status, raw)
	}
	status, _, raw = e.mcpPost(t, "", legacyBody("", "notifications/initialized", `{"_meta":null}`), withVersion)
	if status != http.StatusBadRequest || len(raw) != 0 {
		t.Errorf("initialized with malformed metadata = %d %q, want 400 with an empty body", status, raw)
	}

	// The handshake notification is the one legacy message that may arrive with
	// no version header. A header that is present has to name this revision, and
	// name it once: a client that declares 2026-07-28, or two revisions at once,
	// is not speaking the legacy flow and is not answered as though it were.
	bare := map[string][]string{"Mcp-Method": nil, "MCP-Protocol-Version": nil}
	if status, _, _ := e.mcpPost(t, "", legacyBody("", "notifications/initialized", ""), bare); status != http.StatusAccepted {
		t.Errorf("initialized with no version header = %d, want 202", status)
	}
	for name, headers := range map[string]map[string][]string{
		"the modern revision": {
			"Mcp-Method": nil, "MCP-Protocol-Version": {revModern},
		},
		"an unknown revision": {
			"Mcp-Method": nil, "MCP-Protocol-Version": {"2024-11-05"},
		},
		"two revisions": {
			"Mcp-Method": nil, "MCP-Protocol-Version": {revLegacy, revModern},
		},
		"the revision twice": {
			"Mcp-Method": nil, "MCP-Protocol-Version": {revLegacy, revLegacy},
		},
	} {
		if status, _, _ := e.mcpPost(t, "", legacyBody("", "notifications/initialized", ""), headers); status != http.StatusBadRequest {
			t.Errorf("initialized with %s = %d, want 400", name, status)
		}
	}
}

// b64 is the Base64 of a string, for the sentinel form of a mirrored header.
func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

package api_test

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"minissl/internal/api"
	"minissl/internal/ca"
)

// The two revisions the endpoint serves, spelled out here so a fixture says
// which revision it is testing rather than trusting a constant of the package
// under test to agree with itself.
const (
	revModern = "2026-07-28"
	revLegacy = "2025-11-25"

	metaVersion = "io.modelcontextprotocol/protocolVersion"
	metaCaps    = "io.modelcontextprotocol/clientCapabilities"
	metaInfo    = "io.modelcontextprotocol/clientInfo"
	metaServer  = "io.modelcontextprotocol/serverInfo"
)

const mcpPath = "/v1/mcp"

// ------------------------------------------------------------------ fixtures

// metaJSON is the per-request metadata a 2026-07-28 request must carry, plus
// whatever a test adds to it.
func metaJSON(extra ...string) string {
	fields := []string{`"` + metaVersion + `":"` + revModern + `"`, `"` + metaCaps + `":{}`}
	fields = append(fields, extra...)
	return "{" + strings.Join(fields, ",") + "}"
}

// modernBody builds one 2026-07-28 message. id is the raw JSON of the id ("" for
// a notification, so a fixture can ask for exactly the id-less form), params the
// raw JSON of params.
func modernBody(id, method, params string) string {
	parts := []string{`"jsonrpc":"2.0"`}
	if id != "" {
		parts = append(parts, `"id":`+id)
	}
	parts = append(parts, `"method":`+strconv.Quote(method))
	if params != "" {
		parts = append(parts, `"params":`+params)
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// modernCall is a 2026-07-28 request with the standard metadata in params._meta.
// Each extra argument is one more member of params, already JSON:
// modernCall("1", "tools/call", `"name":"ca_status"`).
func modernCall(id, method string, params ...string) string {
	fields := []string{`"_meta":` + metaJSON()}
	for _, p := range params {
		if p != "" {
			fields = append(fields, p)
		}
	}
	return modernBody(id, method, "{"+strings.Join(fields, ",")+"}")
}

// toolCall is a tools/call of one tool with one set of arguments.
func toolCall(id, tool, arguments string, params ...string) string {
	fields := []string{`"name":` + strconv.Quote(tool)}
	if arguments != "" {
		fields = append(fields, `"arguments":`+arguments)
	}
	fields = append(fields, params...)
	return modernCall(id, "tools/call", fields...)
}

// legacyBody builds a 2025-11-25 message: no per-request metadata, the shape of
// the initialize era.
func legacyBody(id, method, params string) string {
	return modernBody(id, method, params)
}

// rpcReply is one decoded JSON-RPC reply.
type rpcReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  map[string]any  `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    any    `json:"data"`
	} `json:"error"`
}

func mcpDecode(t *testing.T, body []byte) rpcReply {
	t.Helper()
	var r rpcReply
	if err := json.Unmarshal(body, &r); err != nil {
		t.Fatalf("the endpoint did not answer with JSON: %v\n%s", err, body)
	}
	return r
}

// hasID reports whether the reply carries an id member at all: a modern server
// omits it for a message it could not read, where the revision forbids null.
func (r rpcReply) hasID() bool { return len(r.ID) > 0 }

// tool is the result of a tools/call: the one text block, the flag, and the
// structured content.
func (r rpcReply) tool(t *testing.T) (text string, isError bool, structured map[string]any) {
	t.Helper()
	if r.Error != nil {
		t.Fatalf("tools/call answered with a protocol error: %d %s", r.Error.Code, r.Error.Message)
	}
	items, ok := r.Result["content"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("the tool result has no single content block: %v", r.Result["content"])
	}
	block, _ := items[0].(map[string]any)
	if block["type"] != "text" {
		t.Fatalf("the content block is not text: %v", items[0])
	}
	text, _ = block["text"].(string)
	isError, _ = r.Result["isError"].(bool)
	if raw, ok := r.Result["structuredContent"]; ok {
		structured, _ = raw.(map[string]any)
		if structured == nil {
			t.Fatalf("structuredContent is not an object: %v", raw)
		}
	}
	return text, isError, structured
}

// mcpPost sends one POST to the endpoint and reports the status, the headers and
// the body: the headers are part of the protocol here, so a fixture has to be
// able to read them.
//
// The defaults are a well-formed modern request with the bearer token. headers
// then replaces a default (a one-element list), adds a header, removes a default
// (a nil list) or sends a repeated header (a multi-element list, under the exact
// spelling it is given). A test therefore names exactly the one thing it is
// testing and inherits the rest.
func (e *env) mcpPost(t *testing.T, method, body string, headers map[string][]string) (int, http.Header, []byte) {
	t.Helper()
	return e.mcpPostReader(t, method, strings.NewReader(body), headers)
}

func (e *env) mcpPostReader(t *testing.T, method string, r io.Reader, headers map[string][]string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest("POST", e.ts.URL+mcpPath, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+e.token)
	req.Header.Set("MCP-Protocol-Version", revModern)
	if method != "" {
		req.Header.Set("Mcp-Method", method)
	}
	// Removals first: a test that replaces a default with a header under another
	// spelling names the default to remove and the spelling to add, and the two
	// must not race over the map's order.
	for name, values := range headers {
		if values == nil {
			req.Header.Del(name)
			continue
		}
		if name == "Host" {
			// The client owns the Host header; req.Host is the way to name a
			// different one, and the point of the test is that the endpoint
			// ignores it.
			req.Host = values[0]
			continue
		}
	}
	for name, values := range headers {
		if values == nil || name == "Host" {
			continue
		}
		if len(values) == 1 && name == http.CanonicalHeaderKey(name) {
			// A single value under the canonical spelling replaces the default.
			req.Header.Set(name, values[0])
			continue
		}
		// A repeated header, or a header named in another spelling, is sent
		// exactly as the test wrote it.
		req.Header.Del(name)
		req.Header[name] = values
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", mcpPath, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, raw
}

// mcpOK posts a call and decodes the reply, failing the test on any transport or
// protocol error: the fixtures that are not about the failures.
func (e *env) mcpOK(t *testing.T, method, body string) rpcReply {
	t.Helper()
	return e.mcpCall(t, method, body, nil)
}

func (e *env) mcpCall(t *testing.T, method, body string, headers map[string][]string) rpcReply {
	t.Helper()
	status, _, raw := e.mcpPost(t, method, body, headers)
	if status != http.StatusOK {
		t.Fatalf("POST %s = %d: %s", mcpPath, status, raw)
	}
	r := mcpDecode(t, raw)
	if r.Error != nil {
		t.Fatalf("%s answered with an error: %d %s", method, r.Error.Code, r.Error.Message)
	}
	return r
}

// mcpToolOK calls a tool and returns its structured content. The mirrored name
// header goes with the call, as the revision requires.
func (e *env) mcpToolOK(t *testing.T, tool, arguments string) map[string]any {
	t.Helper()
	r := e.mcpCall(t, "tools/call", toolCall(`"call-1"`, tool, arguments),
		map[string][]string{"Mcp-Name": {tool}})
	_, isError, structured := r.tool(t)
	if isError {
		t.Fatalf("%s failed: %v", tool, r.Result["content"])
	}
	return structured
}

// ------------------------------------------------------------------ boundary

// The endpoint is POST-only, and the method answer is the API's own: a JSON 405
// with an Allow header, not a redirect and not the interface's page.
func TestMCPMethodsAreRefused(t *testing.T) {
	e := newEnv(t, "tok")
	for _, m := range []string{"GET", "HEAD", "DELETE", "OPTIONS", "PUT", "PATCH"} {
		req, err := http.NewRequest(m, e.ts.URL+mcpPath, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer tok")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s %s = %d, want 405: %s", m, mcpPath, resp.StatusCode, raw)
			continue
		}
		if got := resp.Header.Get("Allow"); got != "POST" {
			t.Errorf("%s: Allow = %q, want POST", m, got)
		}
		// A client discards the body of a HEAD response, as HTTP says to: the
		// JSON answer is checked on the methods that get one.
		if m != "HEAD" && !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
			t.Errorf("%s: the 405 is not JSON: %s", m, raw)
		}
		// No CORS headers: this endpoint is not a browser's, and a response
		// that invites one is a response a page can read.
		for name := range resp.Header {
			if strings.HasPrefix(strings.ToLower(name), "access-control-") {
				t.Errorf("%s: the response carries %s", m, name)
			}
		}
	}
}

// The Origin check is what stops a page on another host, and a rebinding name,
// from driving this endpoint with a token the user's browser already holds.
func TestMCPOrigin(t *testing.T) {
	e := newEnv(t, "tok")
	port := portOf(t, e.ts.URL)
	host := e.ts.URL[strings.Index(e.ts.URL, "://")+3:]

	cases := []struct {
		name   string
		origin []string
		host   string
		want   int
	}{
		{"absent", nil, "", http.StatusOK},
		{"loopback name", []string{"http://localhost:" + port}, "", http.StatusOK},
		{"loopback literal", []string{"http://127.0.0.1:" + port}, "", http.StatusOK},
		{"loopback v6", []string{"http://[::1]:" + port}, "", http.StatusOK},
		{"configured public url", []string{"http://localhost:19080"}, "", http.StatusOK},
		{"public url with a default port", []string{"http://localhost:80"}, "", http.StatusForbidden},
		{"hostile", []string{"https://evil.example"}, "", http.StatusForbidden},
		{"the literal null", []string{"null"}, "", http.StatusForbidden},
		{"empty", []string{""}, "", http.StatusForbidden},
		{"a path", []string{"http://localhost:" + port + "/v1/mcp"}, "", http.StatusForbidden},
		{"a bare slash", []string{"http://localhost:19080/"}, "", http.StatusForbidden},
		{"a query", []string{"http://localhost:19080?x=1"}, "", http.StatusForbidden},
		{"user info", []string{"http://tok@localhost:" + port}, "", http.StatusForbidden},
		{"comma joined", []string{"http://localhost:" + port + ", http://evil.example"}, "", http.StatusForbidden},
		{"repeated header", []string{"http://localhost:" + port, "http://evil.example"}, "", http.StatusForbidden},
		{"the exact local ip", []string{"http://" + host + ""}, "", http.StatusOK},
		{"another loopback address", []string{"http://127.0.0.2:" + port}, "", http.StatusForbidden},
		{"a zone", []string{"http://[::1%25eth0]:" + port}, "", http.StatusForbidden},
		{"an empty port", []string{"http://localhost:"}, "", http.StatusForbidden},
		{"a port out of range", []string{"http://localhost:99999"}, "", http.StatusForbidden},
		{"zero port", []string{"http://localhost:0"}, "", http.StatusForbidden},
		{"not a url", []string{"localhost:19080"}, "", http.StatusForbidden},
		{"the scheme of the connection", []string{"https://localhost:" + port}, "", http.StatusForbidden},
		// A forged Host names a host this server is not: the Origin still has to
		// be one of its own.
		{"hostile origin, forged host", []string{"https://evil.example"}, "ca.internal:19443", http.StatusForbidden},
		{"own origin, forged host", []string{"http://localhost:" + port}, "evil.example", http.StatusOK},
	}
	for _, tc := range cases {
		headers := map[string][]string{}
		if tc.origin == nil {
			headers["Origin"] = nil // absent
		} else {
			headers["Origin"] = tc.origin
		}
		if tc.host != "" {
			headers["Host"] = []string{tc.host}
		}
		status, _, raw := e.mcpPost(t, "tools/list", modernCall(`"1"`, "tools/list"), headers)
		if status != tc.want {
			t.Errorf("%s: Origin %v = %d, want %d: %s", tc.name, tc.origin, status, tc.want, raw)
		}
	}

	// A rejected origin outranks the method and the token: the request worth
	// stopping is the one that would have passed both.
	status, _, _ := e.mcpPost(t, "", modernCall(`"1"`, "tools/list"),
		map[string][]string{"Origin": {"https://evil.example"}, "Authorization": nil})
	if status != http.StatusForbidden {
		t.Errorf("an unauthenticated request from a hostile origin = %d, want 403", status)
	}
	req, _ := http.NewRequest("GET", e.ts.URL+mcpPath, nil)
	req.Header.Set("Origin", "https://evil.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("GET from a hostile origin = %d, want 403 (not 405)", resp.StatusCode)
	}
}

func TestMCPOriginSendsNoStore(t *testing.T) {
	e := newEnv(t, "tok")
	for _, tc := range []struct {
		name string
		body string
	}{
		{"a call", toolCall(`"1"`, "ca_status", "")},
		{"a refusal", ""},
	} {
		status, hdr, _ := e.mcpPost(t, "tools/call", tc.body, nil)
		if hdr.Get("Cache-Control") != "no-store" {
			t.Errorf("%s (%d): Cache-Control = %q, want no-store", tc.name, status, hdr.Get("Cache-Control"))
		}
	}
}

// The token is the only thing that authorizes a call: the same header handling
// as the REST API, and nothing else.
func TestMCPAuth(t *testing.T) {
	e := newEnv(t, "secret")
	call := modernCall(`"1"`, "tools/list")

	cases := []struct {
		name    string
		headers map[string][]string
		want    int
		code    string
	}{
		{"no token", map[string][]string{"Authorization": nil}, 401, "missing_token"},
		{"wrong token", map[string][]string{"Authorization": {"Bearer nope"}}, 401, "invalid_token"},
		{"x-minissl-token", map[string][]string{
			"Authorization": nil, "X-Minissl-Token": {"secret"}}, 200, ""},
		{"token scheme", map[string][]string{
			"Authorization": {"Token secret"}}, 200, ""},
		// A token in a query string or a cookie is not a token: a URL lands in a
		// log, a shell history and a Referer, and a cookie a browser sends
		// without being asked to.
		{"query string", map[string][]string{"Authorization": nil}, 401, "missing_token"},
		{"cookie", map[string][]string{"Authorization": nil, "Cookie": {"minissl_token=secret"}}, 401, "missing_token"},
	}
	for _, tc := range cases {
		if tc.name == "query string" {
			req, _ := http.NewRequest("POST", e.ts.URL+mcpPath+"?token=secret", strings.NewReader(call))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("MCP-Protocol-Version", revModern)
			req.Header.Set("Mcp-Method", "tools/list")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 401 {
				t.Errorf("a token in the query string authenticated: %d %s", resp.StatusCode, raw)
			}
			continue
		}
		status, _, raw := e.mcpPost(t, "tools/list", call, tc.headers)
		if status != tc.want {
			t.Errorf("%s: %d, want %d: %s", tc.name, status, tc.want, raw)
		}
		if tc.code != "" && errCode(t, raw) != tc.code {
			t.Errorf("%s: code = %q, want %q", tc.name, errCode(t, raw), tc.code)
		}
	}

	// A rotation takes effect on the running server, the way it does for /v1.
	if err := e.ca.SetToken("rotated"); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := e.mcpPost(t, "tools/list", call, nil); status != 401 {
		t.Errorf("the old token still works: %d", status)
	}
	if status, _, _ := e.mcpPost(t, "tools/list", call,
		map[string][]string{"Authorization": {"Bearer rotated"}}); status != 200 {
		t.Errorf("the rotated token does not work: %d", status)
	}

	// No token stored at all: the endpoint refuses to run, and says so.
	if err := e.ca.SetToken(""); err != nil {
		t.Fatal(err)
	}
	status, _, raw := e.mcpPost(t, "tools/list", call, map[string][]string{"Authorization": nil})
	if status != http.StatusServiceUnavailable || errCode(t, raw) != "no_token_configured" {
		t.Errorf("no token configured: %d %s", status, raw)
	}
}

// The endpoint answers with one JSON object, and says so in both directions.
func TestMCPContentNegotiation(t *testing.T) {
	e := newEnv(t, "tok")
	call := modernCall(`"1"`, "tools/list")

	cases := []struct {
		name    string
		headers map[string][]string
		want    int
		code    string
	}{
		{"text body", map[string][]string{"Content-Type": {"text/plain"}}, 415, "unsupported_media_type"},
		{"no content type", map[string][]string{"Content-Type": nil}, 415, "unsupported_media_type"},
		{"conflicting content types", map[string][]string{"Content-Type": {"application/json; x-test=1", "text/plain"}}, 415, "unsupported_media_type"},
		{"comma-joined content types", map[string][]string{"Content-Type": {"application/json; x-test=1, text/plain"}}, 415, "unsupported_media_type"},
		{"charset utf-8", map[string][]string{"Content-Type": {"application/json; charset=UTF-8"}}, 200, ""},
		{"charset latin-1", map[string][]string{"Content-Type": {"application/json; charset=iso-8859-1"}}, 415, "unsupported_media_type"},
		{"gzip", map[string][]string{"Content-Encoding": {"gzip"}}, 415, "unsupported_media_type"},
		{"identity", map[string][]string{"Content-Encoding": {"identity"}}, 200, ""},
		{"event-stream only", map[string][]string{"Accept": {"text/event-stream"}}, 406, "not_acceptable"},
		{"json only", map[string][]string{"Accept": {"application/json"}}, 200, ""},
		{"wildcard", map[string][]string{"Accept": {"*/*"}}, 200, ""},
		{"json excluded by q", map[string][]string{"Accept": {"application/json;q=0, text/event-stream"}}, 406, "not_acceptable"},
		{"json after text", map[string][]string{"Accept": {"text/html, application/json"}}, 200, ""},
		{"application wildcard", map[string][]string{"Accept": {"application/*"}}, 200, ""},
		{"specific excludes json", map[string][]string{"Accept": {"application/json;q=0, */*"}}, 406, "not_acceptable"},
		{"no accept", map[string][]string{"Accept": nil}, 200, ""},
	}
	for _, tc := range cases {
		status, _, raw := e.mcpPost(t, "tools/list", call, tc.headers)
		if status != tc.want {
			t.Errorf("%s: %d, want %d: %s", tc.name, status, tc.want, raw)
		}
		if tc.code != "" && errCode(t, raw) != tc.code {
			t.Errorf("%s: code = %q, want %q", tc.name, errCode(t, raw), tc.code)
		}
	}
}

// A request body is read whole under a hard cap, so a truncated document is
// never decoded as if it were complete.
func TestMCPBodyLimit(t *testing.T) {
	e := newEnv(t, "tok")

	// A call padded to exactly the limit, and one byte more.
	pad := func(n int) string {
		return strings.Replace(modernCall(`"big"`, "tools/list"),
			metaJSON(), metaJSON(`"pad":"`+strings.Repeat("A", n)+`"`), 1)
	}
	size := len(pad(0))
	if size > 200 {
		t.Fatalf("the fixture is too large to pad: %d", size)
	}
	exact := 65536 - size
	if exact < 0 {
		t.Fatal("the fixture leaves no room to pad")
	}
	if status, _, raw := e.mcpPost(t, "tools/list", pad(exact), nil); status != 200 {
		t.Errorf("a body of exactly %d bytes = %d: %s", 65536, status, raw)
	}
	status, _, raw := e.mcpPost(t, "tools/list", pad(exact+1), nil)
	if status != http.StatusRequestEntityTooLarge || errCode(t, raw) != "request_too_large" {
		t.Errorf("one byte over the limit = %d: %s", status, raw)
	}

	// The same cap on a chunked body, which announces no length to honour.
	big := pad(exact + 4096)
	chunked := struct{ io.Reader }{strings.NewReader(big)}
	status, _, raw = e.mcpPostReader(t, "tools/list", chunked, nil)
	if status != http.StatusRequestEntityTooLarge {
		t.Errorf("a chunked body over the limit = %d: %s", status, raw)
	}
}

// portOf is the port an httptest server listens on.
func portOf(t *testing.T, url string) string {
	t.Helper()
	i := strings.LastIndex(url, ":")
	if i < 0 {
		t.Fatalf("no port in %q", url)
	}
	return url[i+1:]
}

// newLoggingEnv is an installation whose log the test reads: what the endpoint
// writes to the log is part of what it must never leak.
func newLoggingEnv(t *testing.T, token string, out io.Writer) (*ca.CA, *api.Server, *httptest.Server) {
	t.Helper()
	c, err := ca.Init(t.TempDir(), ca.InitOptions{PublicURL: "http://localhost:19080", Token: token})
	if err != nil {
		t.Fatal(err)
	}
	s := api.New(c, api.Options{Token: token, Logger: newTestLogger(out)})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return c, s, ts
}

// newTestLogger writes the server's log lines where a test can read them.
func newTestLogger(out io.Writer) *slog.Logger {
	return slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// The endpoint is a route of the API's own mux, so it is served with the browser
// interface mounted and with `serve --no-web` alike: the machine door does not
// depend on the human one.
func TestMCPIsServedWithTheInterfaceOff(t *testing.T) {
	e := newEnv(t, "tok") // the interface is off here, as it is under --no-web

	r := e.mcpOK(t, "tools/list", modernCall(`"1"`, "tools/list"))
	if tools, _ := r.Result["tools"].([]any); len(tools) != 9 {
		t.Errorf("%d tools with the interface off", len(tools))
	}
	if status, _, _ := e.mcpPost(t, "tools/list", modernCall(`"1"`, "tools/list"),
		map[string][]string{"MCP-Protocol-Version": {revLegacy}, "Mcp-Method": nil}); status != 400 {
		t.Error("a legacy request was served as a modern one")
	}

	// The JSON index, which is what answers on / with the interface off, names
	// the endpoint: a client that reads the index finds the machine door.
	status, raw := e.call(t, "GET", "/", nil, "")
	if status != http.StatusOK || !strings.Contains(string(raw), "/v1/mcp") {
		t.Errorf("GET / = %d, and the index does not name /v1/mcp: %s", status, raw)
	}
}

func TestMCPIsServedBesideTheInterface(t *testing.T) {
	e := newWebEnv(t, "tok")

	r := e.mcpOK(t, "tools/list", modernCall(`"1"`, "tools/list"))
	if tools, _ := r.Result["tools"].([]any); len(tools) != 9 {
		t.Errorf("%d tools with the interface mounted", len(tools))
	}
	// The interface holds / and the API keeps its paths: the endpoint is not
	// swallowed by the page, and a wrong method is still the API's own 405.
	req, _ := http.NewRequest("GET", e.ts.URL+mcpPath, nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "POST" {
		t.Errorf("GET %s = %d (Allow %q), want 405 with Allow: POST: %s",
			mcpPath, resp.StatusCode, resp.Header.Get("Allow"), body)
	}
	if status, _ := e.call(t, "GET", "/v1", nil, "tok"); status != http.StatusOK {
		t.Errorf("GET /v1 = %d with the interface mounted", status)
	}
	if _, raw := e.call(t, "GET", "/v1", nil, "tok"); !bytes.Contains(raw, []byte("/v1/mcp")) {
		t.Error("the endpoint index does not name /v1/mcp")
	}
}

// ------------------------------------------------------------------ headers

// RFC 9110 lets a client write a field as several field lines, and a proxy can
// split it for them: every line of an Accept counts, not the first one only.
func TestMCPAcceptFieldLines(t *testing.T) {
	e := newEnv(t, "tok")

	status, _, raw := e.mcpPost(t, "tools/list", modernCall(`"1"`, "tools/list"),
		map[string][]string{"Accept": {"text/event-stream", "application/json"}})
	if status != http.StatusOK {
		t.Fatalf("an Accept whose second line allows JSON = %d, want 200: %s", status, raw)
	}
	if tools, _ := mcpDecode(t, raw).Result["tools"].([]any); len(tools) != 9 {
		t.Errorf("the answer is not a tool list: %s", raw)
	}

	for _, lines := range [][]string{
		{"text/event-stream", "text/html"},
		{"text/html", "text/event-stream"},
		{"text/event-stream", "text/event-stream"},
	} {
		status, _, _ := e.mcpPost(t, "tools/list", modernCall(`"1"`, "tools/list"),
			map[string][]string{"Accept": lines})
		if status != http.StatusNotAcceptable {
			t.Errorf("Accept %q = %d, want 406", strings.Join(lines, " | "), status)
		}
	}

	// One line is read the same way it always was.
	if status, _, _ := e.mcpPost(t, "tools/list", modernCall(`"1"`, "tools/list"),
		map[string][]string{"Accept": {"application/json, text/event-stream"}}); status != http.StatusOK {
		t.Errorf("a single Accept line = %d, want 200", status)
	}
}

// A server mounted behind a path prefix is reached from the origin above that
// path: the configured public URL is read for its origin, and a public_url with a
// path must not silently drop the one origin a deployment behind a proxy needs.
func TestMCPPublicURLWithAPathContributesItsOrigin(t *testing.T) {
	e := newEnvPublicURL(t, "tok", "https://ca.example/pki")

	// The origin of the configured URL, with no path in it, is allowed: the
	// browser at https://ca.example is the client this is about.
	status, _, raw := e.mcpPost(t, "tools/list", modernCall(`"1"`, "tools/list"),
		map[string][]string{"Origin": {"https://ca.example"}})
	if status == http.StatusForbidden {
		t.Fatalf("the configured public origin was refused: %s", raw)
	}
	if status != http.StatusOK {
		t.Fatalf("the configured public origin = %d: %s", status, raw)
	}

	// Everything else stays refused, path prefix and all: the check is about the
	// origin, so another scheme, port or host is not this server's own.
	for _, origin := range []string{
		"https://evil.example", "http://ca.example", "https://ca.example:8443",
		"https://ca.example.evil", "null",
	} {
		status, _, _ := e.mcpPost(t, "tools/list", modernCall(`"1"`, "tools/list"),
			map[string][]string{"Origin": {origin}})
		if status != http.StatusForbidden {
			t.Errorf("Origin %q = %d, want 403", origin, status)
		}
	}
}

// newEnvPublicURL is newEnv with the public URL the operator would have written:
// the loopback listener of httptest is not the address clients name.
func newEnvPublicURL(t *testing.T, token, publicURL string) *env {
	t.Helper()
	c, err := ca.Init(t.TempDir(), ca.InitOptions{PublicURL: publicURL, Token: token})
	if err != nil {
		t.Fatalf("ca.Init: %v", err)
	}
	s := api.New(c, api.Options{Token: token})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return &env{ca: c, srv: s, ts: ts, token: token}
}

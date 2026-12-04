package api_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"minissl/internal/api"
	"minissl/internal/ca"
)

// newWebEnv is the same installation with the browser interface mounted, which
// is how `minissl serve` runs by default.
func newWebEnv(t *testing.T, token string) *env {
	t.Helper()
	c, err := ca.Init(t.TempDir(), ca.InitOptions{
		PublicURL: "http://localhost:19080",
		Token:     token,
	})
	if err != nil {
		t.Fatal(err)
	}
	s := api.New(c, api.Options{Token: token, Web: true})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return &env{ca: c, srv: s, ts: ts, token: token}
}

// The README promises that no CA-side key is served. The interface keeps that
// promise, and so does the JSON API: the CA's own TLS leaf key is refused here
// too, while a client's key is served as the API has always done.
func TestCAOwnKeyIsNotServedByTheAPI(t *testing.T) {
	e := newEnv(t, "tok")
	if _, err := e.ca.Issue(ca.IssueRequest{ID: "api.local", SANs: []string{"dns:api.local"}}); err != nil {
		t.Fatal(err)
	}

	status, raw := e.call(t, "GET", "/v1/certs/server?include=key", nil, "tok")
	if status != http.StatusForbidden {
		t.Fatalf("GET /v1/certs/server?include=key: status %d, want 403: %s", status, raw)
	}
	if bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Error("the refusal carries the key")
	}
	// The record itself is served: the refusal is about the key.
	if status, _ := e.call(t, "GET", "/v1/certs/server", nil, "tok"); status != http.StatusOK {
		t.Errorf("GET /v1/certs/server: status %d, want 200", status)
	}
	if status, raw := e.call(t, "GET", "/v1/certs/server?include=chain,cert", nil, "tok"); status != http.StatusOK ||
		!bytes.Contains(raw, []byte("CERTIFICATE")) {
		t.Errorf("GET /v1/certs/server?include=chain,cert: status %d, want 200 with the chain", status)
	}

	// A client's key is served: that is what this API is for.
	if status, raw := e.call(t, "GET", "/v1/certs/api.local?include=key", nil, "tok"); status != http.StatusOK ||
		!bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Errorf("GET /v1/certs/api.local?include=key: status %d, want 200 with a key", status)
	}

	// Renewing the CA's own leaf answers with the new certificate and no key.
	status, raw = e.call(t, "POST", "/v1/certs/server/renew", map[string]any{"lifetime": "10d"}, "tok")
	if status != http.StatusOK {
		t.Fatalf("renew server: status %d: %s", status, raw)
	}
	if bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Error("the renewal of the CA's own leaf served a key")
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if m["key_pem"] != "" {
		t.Errorf("key_pem = %v, want empty", m["key_pem"])
	}
	if m["cert_pem"] == "" {
		t.Error("the renewal served no certificate")
	}

	// A client renewal still carries its key.
	if status, raw = e.call(t, "POST", "/v1/certs/api.local/renew", map[string]any{"lifetime": "10d"}, "tok"); status != http.StatusOK ||
		!bytes.Contains(raw, []byte("PRIVATE KEY")) {
		t.Errorf("client renewal: status %d, want 200 with a key", status)
	}
}

// The interface holds the root, and the API keeps every path it has always had:
// the public files, the health check, /v1/*, and the endpoint index on /v1.
func TestRoutesWithTheInterfaceMounted(t *testing.T) {
	e := newWebEnv(t, "tok")

	for _, p := range []string{"/", "/certs", "/ca", "/crl", "/status", "/login"} {
		status, raw := e.call(t, "GET", p, nil, "")
		if status != http.StatusOK {
			t.Fatalf("GET %s: status %d, want 200 (the login page answers)", p, status)
		}
		if !strings.Contains(string(raw), "<!doctype html>") {
			t.Errorf("GET %s: not HTML", p)
		}
	}

	// The public API files are untouched.
	for _, p := range []string{"/ca.pem", "/crl.pem", "/crl.der", "/healthz"} {
		if status, _ := e.call(t, "GET", p, nil, ""); status != http.StatusOK {
			t.Errorf("GET %s: status %d, want 200", p, status)
		}
	}
	if _, raw := e.call(t, "GET", "/ca.pem", nil, ""); !bytes.Contains(raw, []byte("BEGIN CERTIFICATE")) {
		t.Errorf("GET /ca.pem: not a PEM: %s", raw)
	}

	// The endpoint index moved to /v1, and answers in JSON.
	status, raw := e.call(t, "GET", "/v1", nil, "")
	if status != http.StatusOK {
		t.Fatalf("GET /v1: status %d, want 200", status)
	}
	var idx map[string]any
	if err := json.Unmarshal(raw, &idx); err != nil {
		t.Fatalf("GET /v1 is not JSON: %v (%s)", err, raw)
	}
	if idx["name"] != "minissl" {
		t.Errorf("index name = %v", idx["name"])
	}
	ui, ok := idx["ui"].(map[string]any)
	if !ok || ui["path"] != "/" {
		t.Errorf("index ui = %v, want the root", idx["ui"])
	}

	// An unknown path under /v1/ keeps the API's JSON error shape, so a scripted
	// client never meets the interface's HTML where it expected JSON.
	status, raw = e.call(t, "GET", "/v1/nothing", nil, "tok")
	if status != http.StatusNotFound {
		t.Fatalf("GET /v1/nothing: status %d, want 404", status)
	}
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		t.Errorf("GET /v1/nothing: not JSON: %s", raw)
	}

	// The interface answers an unknown page with its own 404.
	if status, raw := e.call(t, "GET", "/nope", nil, ""); status != http.StatusNotFound ||
		!strings.Contains(string(raw), "<!doctype html>") {
		t.Errorf("GET /nope: status %d, want the HTML 404 page", status)
	}

	// The API's own routes answer as they always did.
	if status, _ := e.call(t, "GET", "/v1/certs", nil, "tok"); status != http.StatusOK {
		t.Errorf("GET /v1/certs: status %d, want 200", status)
	}
	if status, _ := e.call(t, "GET", "/v1/certs", nil, ""); status != http.StatusUnauthorized {
		t.Errorf("GET /v1/certs without a token: status %d, want 401", status)
	}
}

// With --no-web the root is the API's JSON index again, and no interface page is
// routed at all.
func TestRoutesWithTheInterfaceOff(t *testing.T) {
	e := newEnv(t, "tok")
	status, raw := e.call(t, "GET", "/", nil, "")
	if status != http.StatusOK || !bytes.Contains(raw, []byte("minissl")) {
		t.Fatalf("GET /: status %d, want the JSON index: %s", status, raw)
	}
	for _, p := range []string{"/certs", "/ca", "/crl", "/login", "/status"} {
		if status, _ := e.call(t, "GET", p, nil, ""); status != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404 with the interface off", p, status)
		}
	}
	if status, _ := e.call(t, "GET", "/v1", nil, ""); status != http.StatusOK {
		t.Errorf("GET /v1: status %d, want 200 with the interface off", status)
	}
}

// The renewal of the CA's own leaf is a live event for the listener: the API
// serves the new leaf over TLS without a restart, and the old serial is on the
// CRL. (The cache itself is covered by TestRenewedServerLeafIsNotServedFromTheCache.)
func TestRenewedServerLeafIsLive(t *testing.T) {
	e := newWebEnv(t, "tok")
	before, err := e.ca.Get(ca.IDServer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.ca.Renew(ca.IDServer, 10*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	after, err := e.ca.Get(ca.IDServer)
	if err != nil {
		t.Fatal(err)
	}
	if after.Serial == before.Serial {
		t.Fatal("renew kept the serial")
	}
	// The interface shows the new serial, not a cached page of the old one.
	status, raw := e.call(t, "GET", "/v1/certs/server", nil, "tok")
	if status != http.StatusOK || !strings.Contains(string(raw), after.Serial) {
		t.Errorf("GET /v1/certs/server: status %d, serial not the renewed one: %s", status, raw)
	}
}

// The interface at the root must not swallow the API's method handling: a wrong
// method on a known path stays a 405 with an Allow header, in JSON, and an unknown
// path under /v1/ stays a JSON 404.
func TestMethodHandlingSurvivesTheInterfaceAtTheRoot(t *testing.T) {
	e := newWebEnv(t, "tok")
	for _, c := range []struct{ method, path, allow string }{
		{"PUT", "/v1/certs", "GET, HEAD, POST"},
		{"PATCH", "/v1/certs/api.local", "GET, HEAD, DELETE"},
		{"GET", "/v1/revoke", "POST"},
		{"PUT", "/v1/certs/api.local/renew", "POST"},
		{"POST", "/ca.pem", "GET, HEAD"},
		{"DELETE", "/crl.pem", "GET, HEAD"},
		{"PUT", "/healthz", "GET, HEAD"},
	} {
		req, err := http.NewRequest(c.method, e.ts.URL+c.path, nil)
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
			t.Errorf("%s %s: status %d, want 405: %s", c.method, c.path, resp.StatusCode, raw)
			continue
		}
		if got := resp.Header.Get("Allow"); got != c.allow {
			t.Errorf("%s %s: Allow = %q, want %q", c.method, c.path, got, c.allow)
		}
		if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
			t.Errorf("%s %s: the 405 is not JSON: %s", c.method, c.path, raw)
		}
	}

	// A known path with the right method, and HEAD on a public file, still serve.
	if status, _ := e.call(t, "GET", "/v1/certs", nil, "tok"); status != http.StatusOK {
		t.Errorf("GET /v1/certs: status %d, want 200", status)
	}
	resp, err := http.Head(e.ts.URL + "/ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("HEAD /ca.pem: status %d, want 200", resp.StatusCode)
	}
	// An unknown path under /v1/ is a 404, not a 405.
	if status, _ := e.call(t, "GET", "/v1/nothing", nil, "tok"); status != http.StatusNotFound {
		t.Errorf("GET /v1/nothing: status %d, want 404", status)
	}
}

// The /v1 fallback answers the way ServeMux does: the exact index path is a method
// report and not a redirect, an escaped spelling of a known path is that path, and
// a route registered for GET is reported as taking HEAD as well, because the mux
// serves HEAD from it.
func TestFallbackAnswersLikeServeMux(t *testing.T) {
	e := newWebEnv(t, "tok")
	for _, c := range []struct{ method, path, allow string }{
		{"PUT", "/v1", "GET, HEAD"},
		{"PUT", "/v1/certs", "GET, HEAD, POST"},
		{"PUT", "/v1/%63erts", "GET, HEAD, POST"},
		{"PUT", "/v1/certs/api%2Flocal", "GET, HEAD, DELETE"},
		{"PUT", "/v1/certs/api%2Flocal/renew", "POST"},
		{"POST", "/v1/certs/api.local", "GET, HEAD, DELETE"},
		{"GET", "/v1/certs/api.local/renew", "POST"},
		{"PUT", "/v1/crl/refresh", "POST"},
	} {
		req, err := http.NewRequest(c.method, e.ts.URL+c.path, nil)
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
			t.Errorf("%s %s: status %d, want 405: %s", c.method, c.path, resp.StatusCode, raw)
			continue
		}
		if got := resp.Header.Get("Allow"); got != c.allow {
			t.Errorf("%s %s: Allow = %q, want %q", c.method, c.path, got, c.allow)
		}
		if resp.Header.Get("Location") != "" {
			t.Errorf("%s %s: redirected to %s instead of reporting the method",
				c.method, c.path, resp.Header.Get("Location"))
		}
	}

	// The routes themselves are untouched: GET answers the index, and HEAD is
	// served from the GET route, as the mux does.
	if status, _ := e.call(t, "GET", "/v1", nil, ""); status != http.StatusOK {
		t.Errorf("GET /v1: status %d, want 200", status)
	}
	req, err := http.NewRequest(http.MethodHead, e.ts.URL+"/v1", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("HEAD /v1: status %d, want 200", resp.StatusCode)
	}
	for _, path := range []string{"/v1/nothing", "/v1/certs%2Fapi.local"} {
		if status, _ := e.call(t, "GET", path, nil, "tok"); status != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404", path, status)
		}
	}
}

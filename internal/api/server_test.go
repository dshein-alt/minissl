package api_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"minissl/internal/api"
	"minissl/internal/ca"
)

// env is one API instance over a throwaway CA, driven through an httptest
// server: the handler is the same one the HTTP and HTTPS listeners serve.
type env struct {
	ca    *ca.CA
	srv   *api.Server
	ts    *httptest.Server
	token string
}

func newEnv(t *testing.T, token string) *env {
	t.Helper()
	c, err := ca.Init(t.TempDir(), ca.InitOptions{
		PublicURL: "http://localhost:19080",
		Token:     token,
	})
	if err != nil {
		t.Fatalf("ca.Init: %v", err)
	}
	s := api.New(c, api.Options{Token: token})
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return &env{ca: c, srv: s, ts: ts, token: token}
}

// call performs a request and returns the status and the body.
func (e *env) call(t *testing.T, method, path string, body any, token string) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			r = strings.NewReader(v)
		default:
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal body: %v", err)
			}
			r = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequest(method, e.ts.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, raw
}

func decode(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("body is not JSON: %v\n%s", err, raw)
	}
	return out
}

func errCode(t *testing.T, raw []byte) string {
	t.Helper()
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatalf("body is not an error document: %v\n%s", err, raw)
	}
	return body.Error.Code
}

// ---------------------------------------------------------------- public

func TestCAPemIsPublicAndAuthentic(t *testing.T) {
	e := newEnv(t, "tok")

	status, raw := e.call(t, "GET", "/ca.pem", nil, "")
	if status != 200 {
		t.Fatalf("GET /ca.pem = %d, want 200", status)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		t.Fatal("/ca.pem is not PEM")
	}
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("parse served certificate: %v", err)
	}
	root, err := e.ca.Root()
	if err != nil {
		t.Fatal(err)
	}
	if !crt.Equal(root) {
		t.Error("/ca.pem is not the root certificate")
	}
	if !crt.IsCA {
		t.Error("/ca.pem serves a non-CA certificate")
	}

	// The ETag lets a distribution script skip a download it already has.
	resp, err := http.Get(e.ts.URL + "/ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	etag := resp.Header.Get("ETag")
	resp.Body.Close()
	if etag == "" {
		t.Fatal("no ETag on /ca.pem")
	}
	req, _ := http.NewRequest("GET", e.ts.URL+"/ca.pem", nil)
	req.Header.Set("If-None-Match", etag)
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != 304 {
		t.Errorf("If-None-Match on /ca.pem = %d, want 304", r2.StatusCode)
	}
}

func TestCRLEndpointsArePublic(t *testing.T) {
	e := newEnv(t, "tok")

	status, pemBody := e.call(t, "GET", "/crl.pem", nil, "")
	if status != 200 {
		t.Fatalf("GET /crl.pem = %d", status)
	}
	blk, _ := pem.Decode(pemBody)
	if blk == nil {
		t.Fatal("/crl.pem is not PEM")
	}
	rl, err := x509.ParseRevocationList(blk.Bytes)
	if err != nil {
		t.Fatalf("parse CRL: %v", err)
	}
	root, err := e.ca.Root()
	if err != nil {
		t.Fatal(err)
	}
	if err := rl.CheckSignatureFrom(root); err != nil {
		t.Errorf("the served CRL is not signed by the root: %v", err)
	}

	status, der := e.call(t, "GET", "/crl.der", nil, "")
	if status != 200 {
		t.Fatalf("GET /crl.der = %d", status)
	}
	if _, err := x509.ParseRevocationList(der); err != nil {
		t.Errorf("the served DER CRL does not parse: %v", err)
	}
}

// TestCRLDistributionPointIsFetchable walks the client's own path: read the CRL
// Distribution Point out of an issued certificate, fetch it from the server, and
// parse the answer as a CRL. The point is the only way a client that trusts the
// root finds revocation on its own, so the URL in the certificate has to be a
// URL of this server, serving DER, under the media type of a CRL.
func TestCRLDistributionPointIsFetchable(t *testing.T) {
	e := newEnv(t, "tok")

	res, err := e.ca.Issue(ca.IssueRequest{ID: "dp.local", SANs: []string{"dns:dp.local"}})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	blk, _ := pem.Decode(res.CertPEM)
	if blk == nil {
		t.Fatal("the issued certificate is not PEM")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if len(leaf.CRLDistributionPoints) != 1 {
		t.Fatalf("distribution points = %v, want one", leaf.CRLDistributionPoints)
	}
	point := leaf.CRLDistributionPoints[0]
	if !strings.HasSuffix(point, "/"+ca.FileCRLDER) {
		t.Fatalf("distribution point %q is not the DER list", point)
	}

	// The test server stands in for the public URL the point was built from.
	resp, err := http.Get(e.ts.URL + point[strings.LastIndex(point, ":19080")+len(":19080"):])
	if err != nil {
		t.Fatalf("fetch the distribution point: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s = %d", point, resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/pkix-crl" {
		t.Errorf("media type at the distribution point = %q, want application/pkix-crl", ct)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if blk, _ := pem.Decode(body); blk != nil {
		t.Errorf("the distribution point serves a PEM block (%q)", blk.Type)
	}
	rl, err := x509.ParseRevocationList(body)
	if err != nil {
		t.Fatalf("the bytes at the distribution point do not parse as a CRL: %v", err)
	}
	root, err := e.ca.Root()
	if err != nil {
		t.Fatal(err)
	}
	if err := rl.CheckSignatureFrom(root); err != nil {
		t.Errorf("the list at the distribution point is not signed by the root: %v", err)
	}
}

// TestCRLDERSurvivesALostFile: the advertised endpoint regenerates the DER copy
// when the state directory has lost it, so the distribution point written into
// every certificate keeps answering even when only the PEM copy survived.
func TestCRLDERSurvivesALostFile(t *testing.T) {
	e := newEnv(t, "tok")

	if _, err := e.ca.CRLDER(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(e.ca.Dir, ca.FileCRLDER)); err != nil {
		t.Fatal(err)
	}

	status, body := e.call(t, "GET", "/crl.der", nil, "")
	if status != 200 {
		t.Fatalf("GET /crl.der after the file went missing = %d, want 200", status)
	}
	if _, err := x509.ParseRevocationList(body); err != nil {
		t.Errorf("the served DER does not parse: %v", err)
	}
}

func TestHealthIsPublic(t *testing.T) {
	e := newEnv(t, "tok")

	status, raw := e.call(t, "GET", "/healthz", nil, "")
	if status != 200 {
		t.Fatalf("GET /healthz = %d", status)
	}
	out := decode(t, raw)
	if out["status"] != "ok" {
		t.Errorf("health status = %v, want ok", out["status"])
	}
	if out["ca"] == nil || out["ca"] == "" {
		t.Error("health reports no CA subject")
	}
}

func TestIndexListsEndpoints(t *testing.T) {
	e := newEnv(t, "tok")
	status, raw := e.call(t, "GET", "/", nil, "")
	if status != 200 {
		t.Fatalf("GET / = %d", status)
	}
	if !strings.Contains(string(raw), "/v1/certs") {
		t.Error("the index does not document /v1/certs")
	}
}

// ---------------------------------------------------------------- auth

func TestAuthOnV1(t *testing.T) {
	e := newEnv(t, "secret-token")

	cases := []struct {
		name   string
		token  string
		header string
		want   int
		code   string
	}{
		{"no token", "", "", 401, "missing_token"},
		{"wrong token", "nope", "", 401, "invalid_token"},
		{"short prefix", "secret", "", 401, "invalid_token"},
		{"right token", "secret-token", "", 200, ""},
	}
	for _, tc := range cases {
		status, raw := e.call(t, "GET", "/v1/certs", nil, tc.token)
		if status != tc.want {
			t.Errorf("%s: GET /v1/certs = %d, want %d (%s)", tc.name, status, tc.want, raw)
		}
		if tc.code != "" && errCode(t, raw) != tc.code {
			t.Errorf("%s: error code = %q, want %q", tc.name, errCode(t, raw), tc.code)
		}
	}

	// The X-Minissl-Token header and the Token scheme are accepted too.
	req, _ := http.NewRequest("GET", e.ts.URL+"/v1/certs", nil)
	req.Header.Set("X-Minissl-Token", "secret-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("X-Minissl-Token = %d, want 200", resp.StatusCode)
	}

	req, _ = http.NewRequest("GET", e.ts.URL+"/v1/certs", nil)
	req.Header.Set("Authorization", "Token secret-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("Authorization: Token = %d, want 200", resp.StatusCode)
	}
}

func TestV1RefusesToRunWithoutAToken(t *testing.T) {
	e := newEnv(t, "tok")
	// Empty the stored token: ca.Init always generates one, so this is the
	// state a hand-edited config.json can end up in.
	if err := e.ca.SetToken(""); err != nil {
		t.Fatal(err)
	}

	status, raw := e.call(t, "POST", "/v1/certs", map[string]any{"id": "x", "sans": []string{"dns:x.local"}}, "")
	if status != http.StatusServiceUnavailable {
		t.Fatalf("POST /v1/certs with no token = %d, want 503 (%s)", status, raw)
	}
	if errCode(t, raw) != "no_token_configured" {
		t.Errorf("error code = %q, want no_token_configured", errCode(t, raw))
	}
	// The public endpoints keep working: a client must be able to fetch the
	// root certificate before it has any credentials.
	if status, _ := e.call(t, "GET", "/ca.pem", nil, ""); status != 200 {
		t.Errorf("GET /ca.pem = %d, want 200 even with no token", status)
	}
}

// ---------------------------------------------------------------- issue / revoke

func TestIssueRevokeFlow(t *testing.T) {
	e := newEnv(t, "tok")

	status, raw := e.call(t, "POST", "/v1/certs", map[string]any{
		"id":            "api.local",
		"sans":          []string{"dns:api.local", "ip:127.0.0.1"},
		"lifetime_days": 30,
	}, "tok")
	if status != 201 {
		t.Fatalf("POST /v1/certs = %d, want 201 (%s)", status, raw)
	}
	out := decode(t, raw)
	if out["status"] != "active" {
		t.Errorf("issued status = %v, want active", out["status"])
	}
	for _, field := range []string{"cert_pem", "key_pem", "chain_pem", "ca_pem", "serial"} {
		if v, ok := out[field].(string); !ok || v == "" {
			t.Errorf("the response carries no %s", field)
		}
	}
	serial, _ := out["serial"].(string)

	// The key in the response is the key of the certificate in the response.
	leaf := parsePEM(t, out["cert_pem"].(string))
	key := parsePEM(t, out["key_pem"].(string))
	leafCert, err := x509.ParseCertificate(leaf.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.ParsePKCS8PrivateKey(key.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ec, ok := priv.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("served key is %T, want ECDSA", priv)
	}
	if !ec.PublicKey.Equal(leafCert.PublicKey) {
		t.Error("the served key does not match the served certificate")
	}

	// It shows up in the list and in the detail.
	status, raw = e.call(t, "GET", "/v1/certs", nil, "tok")
	if status != 200 {
		t.Fatalf("GET /v1/certs = %d", status)
	}
	list := decode(t, raw)
	certs, _ := list["certs"].([]any)
	found := false
	for _, v := range certs {
		if m, ok := v.(map[string]any); ok && m["id"] == "api.local" {
			found = true
		}
	}
	if !found {
		t.Error("the issued certificate is missing from GET /v1/certs")
	}

	status, raw = e.call(t, "GET", "/v1/certs/api.local?include=key,cert,ca", nil, "tok")
	if status != 200 {
		t.Fatalf("GET /v1/certs/{id} = %d, want 200 (%s)", status, raw)
	}
	detail := decode(t, raw)
	if detail["key_pem"] == "" || detail["key_pem"] == nil {
		t.Error("?include=key returned no key")
	}
	if detail["ca_pem"] == nil {
		t.Error("?include=ca returned no root certificate")
	}

	// Revoking it publishes a CRL that names the serial.
	status, raw = e.call(t, "DELETE", "/v1/certs/api.local?reason=keyCompromise", nil, "tok")
	if status != 200 {
		t.Fatalf("DELETE /v1/certs/{id} = %d, want 200 (%s)", status, raw)
	}
	revoked := decode(t, raw)
	if cert, ok := revoked["cert"].(map[string]any); !ok || cert["status"] != "revoked" {
		t.Errorf("DELETE response = %s, want status revoked", raw)
	}

	status, raw = e.call(t, "GET", "/v1/crl", nil, "tok")
	if status != 200 {
		t.Fatalf("GET /v1/crl = %d", status)
	}
	crlInfo := decode(t, raw)
	if n, ok := crlInfo["revoked"].([]any); !ok || len(n) != 1 {
		t.Errorf("GET /v1/crl revoked = %v, want one entry", crlInfo["revoked"])
	}

	_, pemBody := e.call(t, "GET", "/crl.pem", nil, "")
	blk, _ := pem.Decode(pemBody)
	rl, err := x509.ParseRevocationList(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(rl.RevokedCertificateEntries) != 1 {
		t.Fatalf("the served CRL has %d entries, want 1", len(rl.RevokedCertificateEntries))
	}
	if got := strings.ToUpper(rl.RevokedCertificateEntries[0].SerialNumber.Text(16)); got != serial {
		t.Errorf("the CRL revokes %s, want %s", got, serial)
	}

	// Revoking twice is a conflict, and the key material stays on disk.
	if status, _ := e.call(t, "DELETE", "/v1/certs/api.local", nil, "tok"); status != http.StatusGone {
		t.Errorf("double revoke = %d, want 410", status)
	}
	if _, _, _, err := e.ca.Bundle("api.local"); err != nil {
		t.Errorf("revocation removed the client bundle: %v", err)
	}
}

func TestRevokeByBodyAndUnrevoke(t *testing.T) {
	e := newEnv(t, "tok")

	if status, raw := e.call(t, "POST", "/v1/certs", map[string]any{"id": "svc", "sans": []string{"dns:svc.local"}}, "tok"); status != 201 {
		t.Fatalf("issue = %d (%s)", status, raw)
	}
	status, raw := e.call(t, "POST", "/v1/revoke", map[string]any{"id": "svc", "reason": "cessationOfOperation"}, "tok")
	if status != 200 {
		t.Fatalf("POST /v1/revoke = %d (%s)", status, raw)
	}
	if cert := decode(t, raw)["cert"].(map[string]any); cert["status"] != "revoked" {
		t.Errorf("status = %v, want revoked", cert["status"])
	}

	status, raw = e.call(t, "POST", "/v1/unrevoke", map[string]any{"id": "svc"}, "tok")
	if status != 200 {
		t.Fatalf("POST /v1/unrevoke = %d (%s)", status, raw)
	}
	if cert := decode(t, raw)["cert"].(map[string]any); cert["status"] != "active" {
		t.Errorf("status after unrevoke = %v, want active", cert["status"])
	}
	if _, crl := e.call(t, "GET", "/v1/crl", nil, "tok"); !strings.Contains(string(crl), `"revoked": 0`) &&
		!strings.Contains(string(crl), `"revoked":0`) {
		t.Errorf("the CRL still reports revocations: %s", crl)
	}
}

func TestRenewEndpoint(t *testing.T) {
	e := newEnv(t, "tok")

	_, raw := e.call(t, "POST", "/v1/certs", map[string]any{"id": "web", "sans": []string{"dns:web.local"}}, "tok")
	old := decode(t, raw)

	status, raw := e.call(t, "POST", "/v1/certs/web/renew", map[string]any{"lifetime_days": 100}, "tok")
	if status != 200 {
		t.Fatalf("POST /v1/certs/{id}/renew = %d (%s)", status, raw)
	}
	fresh := decode(t, raw)
	if fresh["serial"] == old["serial"] {
		t.Error("renewal returned the same serial")
	}
	if fresh["key_pem"] != old["key_pem"] {
		t.Error("renewal replaced the client key")
	}
}

func TestRequestValidation(t *testing.T) {
	e := newEnv(t, "tok")

	cases := []struct {
		name   string
		method string
		path   string
		body   any
		want   int
		code   string
	}{
		{"no sans", "POST", "/v1/certs", map[string]any{"id": "x"}, 400, "invalid_request"},
		{"unknown field", "POST", "/v1/certs", `{"id":"x","sans":["dns:x"],"nope":1}`, 400, "invalid_request"},
		{"broken json", "POST", "/v1/certs", `{"id":`, 400, "invalid_request"},
		{"bad san", "POST", "/v1/certs", map[string]any{"id": "x", "sans": []string{"ip:nope"}}, 400, "invalid_request"},
		{"bad id", "POST", "/v1/certs", map[string]any{"id": "UPPER", "sans": []string{"dns:x.local"}}, 400, "invalid_request"},
		{"reserved id", "POST", "/v1/certs", map[string]any{"id": "server", "sans": []string{"dns:x.local"}}, 409, "reserved_id"},
		{"unknown cert", "GET", "/v1/certs/nothing", nil, 404, "not_found"},
		{"revoke unknown", "DELETE", "/v1/certs/nothing", nil, 404, "not_found"},
		{"revoke no id", "POST", "/v1/revoke", map[string]any{}, 400, "invalid_request"},
		{"bad reason", "POST", "/v1/revoke", map[string]any{"id": "x", "reason": "nope"}, 400, "invalid_request"},
	}
	for _, tc := range cases {
		status, raw := e.call(t, tc.method, tc.path, tc.body, "tok")
		if status != tc.want {
			t.Errorf("%s: %s %s = %d, want %d (%s)", tc.name, tc.method, tc.path, status, tc.want, raw)
			continue
		}
		if code := errCode(t, raw); code != tc.code {
			t.Errorf("%s: error code = %q, want %q", tc.name, code, tc.code)
		}
	}

	// A duplicate id conflicts, and the message says what to do about it.
	if status, raw := e.call(t, "POST", "/v1/certs", map[string]any{"id": "dup", "sans": []string{"dns:dup.local"}}, "tok"); status != 201 {
		t.Fatalf("first issue = %d (%s)", status, raw)
	}
	status, raw := e.call(t, "POST", "/v1/certs", map[string]any{"id": "dup", "sans": []string{"dns:dup.local"}}, "tok")
	if status != http.StatusConflict {
		t.Errorf("duplicate = %d, want 409", status)
	}
	if errCode(t, raw) != "already_exists" {
		t.Errorf("error code = %q, want already_exists", errCode(t, raw))
	}
}

func TestCRLRefreshEndpoint(t *testing.T) {
	e := newEnv(t, "tok")

	_, raw := e.call(t, "GET", "/v1/crl", nil, "tok")
	before := decode(t, raw)["crl"].(map[string]any)

	status, raw := e.call(t, "POST", "/v1/crl/refresh", nil, "tok")
	if status != 200 {
		t.Fatalf("POST /v1/crl/refresh = %d (%s)", status, raw)
	}
	after := decode(t, raw)["crl"].(map[string]any)
	if fmt.Sprint(after["number"]) == fmt.Sprint(before["number"]) {
		t.Error("refreshing the CRL did not increase its number")
	}
}

func TestCAInfoEndpoint(t *testing.T) {
	e := newEnv(t, "tok")

	if status, raw := e.call(t, "POST", "/v1/certs", map[string]any{"id": "one", "sans": []string{"dns:one.local"}}, "tok"); status != 201 {
		t.Fatalf("issue = %d (%s)", status, raw)
	}
	status, raw := e.call(t, "GET", "/v1/ca", nil, "tok")
	if status != 200 {
		t.Fatalf("GET /v1/ca = %d (%s)", status, raw)
	}
	out := decode(t, raw)
	root, ok := out["root"].(map[string]any)
	if !ok || root["subject"] == "" {
		t.Fatalf("no root summary in %s", raw)
	}
	counts, ok := out["certs"].(map[string]any)
	if !ok || counts["total"] == nil {
		t.Errorf("no certificate counts in %s", raw)
	}
	cfg, ok := out["config"].(map[string]any)
	if !ok {
		t.Fatal("no config in the response")
	}
	if v, exists := cfg["token"]; exists && v != "" && v != nil {
		t.Error("GET /v1/ca leaked the API token")
	}
	if out["crl_url"] != "http://localhost:19080/crl.der" {
		t.Errorf("crl_url = %v, want the DER list the certificates point at", out["crl_url"])
	}
	if out["crl_pem_url"] != "http://localhost:19080/crl.pem" {
		t.Errorf("crl_pem_url = %v", out["crl_pem_url"])
	}
}

func TestMethodNotAllowed(t *testing.T) {
	e := newEnv(t, "tok")
	// The mux registers GET /ca.pem only: a POST must not be served.
	if status, _ := e.call(t, "POST", "/ca.pem", nil, "tok"); status != http.StatusMethodNotAllowed && status != http.StatusNotFound {
		t.Errorf("POST /ca.pem = %d, want 405/404", status)
	}
}

// ---------------------------------------------------------------- helpers

func parsePEM(t *testing.T, s string) *pem.Block {
	t.Helper()
	blk, _ := pem.Decode([]byte(s))
	if blk == nil {
		t.Fatalf("not PEM: %q", s)
	}
	return blk
}

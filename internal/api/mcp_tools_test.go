package api_test

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"minissl/internal/ca"
)

// ------------------------------------------------------------------ workflow

// The whole lifecycle, over MCP, with the PEM checked by an independent parser:
// the CA workflow the endpoint exists to expose.
func TestMCPCertificateLifecycle(t *testing.T) {
	e := newEnv(t, "tok")

	// Issue: the default bundle is the public half.
	out := e.mcpToolOK(t, "cert_issue", `{"sans":["dns:mcp.local","ip:127.0.0.1"],"id":"mcp.local","lifetime":"30d"}`)
	cert := out["cert"].(map[string]any)
	id, serial := cert["id"].(string), cert["serial"].(string)
	if id != "mcp.local" || serial == "" {
		t.Fatalf("issued %v", cert)
	}
	if cert["status"] != "active" || cert["kind"] != "leaf" {
		t.Errorf("new certificate = %v", cert)
	}
	if cert["cn"] != "mcp.local" {
		t.Errorf("cn = %v, want the first SAN", cert["cn"])
	}
	if len(cert["sans"].([]any)) != 2 {
		t.Errorf("sans = %v", cert["sans"])
	}
	certPEM, _ := out["cert_pem"].(string)
	chainPEM, _ := out["chain_pem"].(string)
	if certPEM == "" || chainPEM == "" {
		t.Fatal("the default bundle is not the certificate and the chain")
	}
	if _, exists := out["key_pem"]; exists {
		t.Error("issuing served a private key nobody asked for")
	}
	if _, exists := out["ca_pem"]; exists {
		t.Error("issuing served the root nobody asked for")
	}
	leaf := verifyLeaf(t, e, certPEM)
	if strings.ToUpper(leaf.SerialNumber.Text(16)) != serial {
		t.Errorf("the served certificate is serial %s, the record says %s", leaf.SerialNumber.Text(16), serial)
	}
	if chain := countPEMBlocks(t, chainPEM); chain != 2 {
		t.Errorf("the chain carries %d certificates, want the leaf and the root", chain)
	}
	if crl, ok := out["crl"].(map[string]any); !ok || crl["url"] == "" {
		t.Errorf("issuing reported no CRL: %v", out["crl"])
	}

	// List: the new certificate is there, active, first.
	list := e.mcpToolOK(t, "cert_list", `{"status":"active"}`)
	certs := list["certs"].([]any)
	if list["total"].(float64) < 1 || len(certs) == 0 {
		t.Fatalf("the list is empty: %v", list)
	}
	if certs[0].(map[string]any)["id"] != "mcp.local" {
		t.Errorf("the first record is %v", certs[0])
	}

	// Get: metadata only by default.
	got := e.mcpToolOK(t, "cert_get", `{"id":"mcp.local"}`)
	for _, pem := range []string{"cert_pem", "key_pem", "chain_pem", "ca_pem"} {
		if _, exists := got[pem]; exists {
			t.Errorf("a plain cert_get served %s", pem)
		}
	}
	if got["cert"].(map[string]any)["serial"] != serial {
		t.Error("cert_get returned another serial")
	}

	// Get with every selection.
	got = e.mcpToolOK(t, "cert_get", `{"id":"mcp.local","include":["cert","key","chain","ca"]}`)
	keyPEM, _ := got["key_pem"].(string)
	if keyPEM == "" || got["cert_pem"] == "" || got["chain_pem"] == "" || got["ca_pem"] == "" {
		t.Fatal("a full include served less than it was asked to")
	}
	assertKeyMatchesCertificate(t, keyPEM, got["cert_pem"].(string))

	// Renew: a new serial, the same key, the old serial superseded.
	renewed := e.mcpToolOK(t, "cert_renew", `{"id":"mcp.local","lifetime":"60d","include":["key"]}`)
	newSerial := renewed["cert"].(map[string]any)["serial"].(string)
	if newSerial == serial {
		t.Error("renewal kept the serial")
	}
	if renewed["key_pem"].(string) != keyPEM {
		t.Error("renewal replaced the client's key")
	}
	if !crlHasSerial(t, e, serial) {
		t.Error("the superseded serial is not on the CRL")
	}
	if !crlHasSerial(t, e, newSerial) == false && crlHasSerial(t, e, newSerial) {
		t.Error("the live serial is on the CRL before any revocation")
	}

	// Revoke: the serial goes on the list, the record says revoked and why.
	revoked := e.mcpToolOK(t, "cert_revoke", `{"id":"mcp.local","reason":"keyCompromise"}`)
	cert = revoked["cert"].(map[string]any)
	if cert["status"] != "revoked" {
		t.Errorf("status = %v", cert["status"])
	}
	if cert["reason"] != "keyCompromise" || cert["reason_code"].(float64) != 1 {
		t.Errorf("reason = %v / %v", cert["reason"], cert["reason_code"])
	}
	if cert["revoked_at"] == "" || cert["revoked_at"] == nil {
		t.Error("a revoked record carries no revocation time")
	}
	if !crlHasSerial(t, e, newSerial) {
		t.Error("the revocation is not on the CRL")
	}
	crl := revoked["crl"].(map[string]any)
	if crl["pem_url"] == "" || !strings.HasSuffix(crl["url"].(string), "/crl.der") {
		t.Errorf("crl = %v, want the DER distribution point and the PEM route", crl)
	}

	// Unrevoke: the live serial comes off, the superseded one stays.
	unrevoked := e.mcpToolOK(t, "cert_unrevoke", `{"id":"mcp.local"}`)
	if unrevoked["cert"].(map[string]any)["status"] != "active" {
		t.Error("unrevoke left the record revoked")
	}
	if _, exists := unrevoked["cert"].(map[string]any)["reason"]; exists {
		t.Error("unrevoke left a reason on the record")
	}
	if crlHasSerial(t, e, newSerial) {
		t.Error("unrevoke left the current serial on the CRL")
	}
	if !crlHasSerial(t, e, serial) {
		t.Error("unrevoke dropped the superseded serial, which stays revoked")
	}

	// Refresh: a new number, the same list.
	before := crlNumber(t, e)
	refreshed := e.mcpToolOK(t, "crl_refresh", "")
	if got := refreshed["crl"].(map[string]any)["number"].(float64); got <= float64(before) {
		t.Errorf("refreshing left the CRL number at %v", got)
	}

	// The artifacts, and the root the leaf verifies against.
	artifact := e.mcpToolOK(t, "artifact_get", `{"name":"ca"}`)
	if artifact["name"] != "ca" || !strings.Contains(artifact["pem"].(string), "BEGIN CERTIFICATE") {
		t.Errorf("artifact_get ca = %v", artifact)
	}
	artifact = e.mcpToolOK(t, "artifact_get", `{"name":"crl"}`)
	if !strings.Contains(artifact["pem"].(string), "BEGIN X509 CRL") {
		t.Errorf("artifact_get crl = %v", artifact)
	}

	status := e.mcpToolOK(t, "ca_status", "")
	counts := status["certs"].(map[string]any)
	if counts["total"].(float64) < 1 || counts["active"].(float64) < 1 {
		t.Errorf("ca_status counts = %v", counts)
	}
	if status["ca_url"] != "http://localhost:19080/ca.pem" {
		t.Errorf("ca_url = %v", status["ca_url"])
	}
	if status["leaf_lifetime_days"].(float64) != ca.DefaultLeafLifetimeDays {
		t.Errorf("leaf_lifetime_days = %v", status["leaf_lifetime_days"])
	}
	root := status["root"].(map[string]any)
	if root["subject"] == "" || root["fingerprint"] == "" || root["expired"].(bool) {
		t.Errorf("root = %v", root)
	}
}

// The failures a model can act on, reported as an execution error inside a 200
// result: the code the REST API uses, and a message that says what to do.
func TestMCPCertificateErrors(t *testing.T) {
	e := newEnv(t, "tok")
	e.mcpToolOK(t, "cert_issue", `{"id":"one.local","sans":["dns:one.local"]}`)
	e.mcpToolOK(t, "cert_issue", `{"id":"two.local","sans":["dns:two.local"]}`)

	cases := []struct {
		name string
		tool string
		args string
		code string
		pre  [][2]string // calls that must have happened first
	}{
		{"unknown id", "cert_get", `{"id":"nothing"}`, "not_found", nil},
		{"renew unknown", "cert_renew", `{"id":"nothing"}`, "not_found", nil},
		{"revoke unknown", "cert_revoke", `{"id":"nothing"}`, "not_found", nil},
		{"unrevoke unknown", "cert_unrevoke", `{"id":"nothing"}`, "not_found", nil},
		{"no sans", "cert_issue", `{"sans":[]}`, "invalid_request", nil},
		{"bad san", "cert_issue", `{"sans":["ip:nope"]}`, "invalid_request", nil},
		{"bad id", "cert_issue", `{"sans":["dns:x.local"],"id":"UPPER"}`, "invalid_request", nil},
		{"reserved id", "cert_issue", `{"sans":["dns:x.local"],"id":"server"}`, "reserved_id", nil},
		{"zero lifetime", "cert_issue", `{"sans":["dns:x.local"],"lifetime":"0s"}`, "invalid_request", nil},
		{"negative lifetime", "cert_issue", `{"sans":["dns:x.local"],"lifetime":"-3d"}`, "invalid_request", nil},
		{"nonsense lifetime", "cert_issue", `{"sans":["dns:x.local"],"lifetime":"soon"}`, "invalid_request", nil},
		{"bad reason", "cert_revoke", `{"id":"one.local","reason":"annoyed"}`, "invalid_request", nil},
		{"duplicate id", "cert_issue", `{"sans":["dns:one.local"],"id":"one.local"}`, "already_exists", nil},
		{"revoke twice", "cert_revoke", `{"id":"one.local"}`, "already_revoked",
			[][2]string{{"cert_revoke", `{"id":"one.local"}`}}},
		{"renew revoked", "cert_renew", `{"id":"one.local"}`, "already_revoked", nil},
		{"unrevoke active", "cert_unrevoke", `{"id":"two.local"}`, "not_found", nil},
	}
	for _, tc := range cases {
		for _, call := range tc.pre {
			e.mcpTool(t, call[0], call[1])
		}
		text, isError, structured := e.mcpTool(t, tc.tool, tc.args)
		if !isError {
			t.Errorf("%s: succeeded: %v", tc.name, structured)
			continue
		}
		if structured != nil {
			t.Errorf("%s: a failed call carried structuredContent", tc.name)
		}
		if !strings.HasPrefix(text, tc.code+": ") {
			t.Errorf("%s: %q, want the text to start with %q", tc.name, text, tc.code+": ")
		}
		if len(text) > 400 {
			t.Errorf("%s: the message is long: %q", tc.name, text)
		}
	}
}

// A call the tool cannot be made of at all is a protocol error, and a call with
// a known tool and bad arguments is an execution error: the first is a client
// that has the request wrong, the second is a model that can fix its arguments.
func TestMCPCallEnvelopeVersusArguments(t *testing.T) {
	e := newEnv(t, "tok")

	// The envelope: no name, a non-object arguments, an unknown tool, and the
	// fields of a multi-round-trip call this server does not do.
	cases := []struct {
		name     string
		body     string
		mirrored string // the Mcp-Name the client mirrors, if the body names a tool
	}{
		{"no name", modernBody(`"1"`, "tools/call", `{"_meta":`+metaJSON()+`}`), ""},
		{"empty name", modernBody(`"1"`, "tools/call", `{"_meta":`+metaJSON()+`,"name":""}`), ""},
		{"name not a string", modernBody(`"1"`, "tools/call", `{"_meta":`+metaJSON()+`,"name":7}`), ""},
		{"arguments null", modernBody(`"1"`, "tools/call", `{"_meta":`+metaJSON()+`,"name":"ca_status","arguments":null}`), "ca_status"},
		{"arguments a string", modernBody(`"1"`, "tools/call", `{"_meta":`+metaJSON()+`,"name":"ca_status","arguments":"x"}`), "ca_status"},
		{"unknown tool", toolCall(`"1"`, "cert_delete", ``), "cert_delete"},
		{"task", toolCall(`"1"`, "ca_status", ``, `"task":{"ttl":1}`), "ca_status"},
		{"inputResponses", toolCall(`"1"`, "ca_status", ``, `"inputResponses":{}`), "ca_status"},
		{"requestState", toolCall(`"1"`, "ca_status", ``, `"requestState":"x"`), "ca_status"},
		{"an extra param", toolCall(`"1"`, "ca_status", ``, `"extra":1`), "ca_status"},
		{"no params", modernBody(`"1"`, "tools/call", ""), ""},
	}
	for _, tc := range cases {
		headers := map[string][]string{}
		if tc.mirrored == "" {
			headers["Mcp-Name"] = nil
		} else {
			headers["Mcp-Name"] = []string{tc.mirrored}
		}
		status, _, raw := e.mcpPost(t, "tools/call", tc.body, headers)
		r := mcpDecode(t, raw)
		if status != http.StatusBadRequest || r.Error == nil || r.Error.Code != -32602 {
			t.Errorf("%s: %d %s, want 400/-32602", tc.name, status, raw)
		}
	}

	// The arguments of a known tool: an execution error inside a 200.
	for _, tc := range []struct {
		name string
		args string
	}{
		{"unknown argument", `{"id":"x","colour":"red"}`},
		{"null id", `{"id":null}`},
		{"id not a string", `{"id":7}`},
		{"sans not an array", `{"sans":"dns:x"}`},
		{"limit not an integer", `{"limit":"many"}`},
		{"limit out of range", `{"limit":900}`},
		{"offset negative", `{"offset":-1}`},
		{"include unknown", `{"id":"x","include":["keyring"]}`},
		{"include duplicated", `{"id":"x","include":["cert","cert"]}`},
		{"include null", `{"id":"x","include":null}`},
		{"status unknown", `{"status":"maybe"}`},
		{"limit a float", `{"limit":1.5}`},
	} {
		text, isError, _ := e.mcpTool(t, "cert_list", tc.args)
		if !isError {
			t.Errorf("%s: accepted: %s", tc.name, text)
		}
	}
	// A no-argument tool takes an omitted arguments and an empty object alike.
	for _, args := range []string{"", "{}"} {
		if _, isError, _ := e.mcpTool(t, "ca_status", args); isError {
			t.Errorf("ca_status with arguments %q failed", args)
		}
	}
	// An argument object on a no-argument tool is still refused.
	if _, isError, _ := e.mcpTool(t, "ca_status", `{"id":"x"}`); !isError {
		t.Error("ca_status accepted an argument it does not declare")
	}
}

// ------------------------------------------------------------------ paging

func TestMCPCertListPaging(t *testing.T) {
	e := newEnv(t, "tok")
	for _, id := range []string{"alpha.local", "beta.local", "gamma.local", "delta.local"} {
		e.mcpToolOK(t, "cert_issue", `{"id":"`+id+`","sans":["dns:`+id+`"]}`)
	}
	e.mcpToolOK(t, "cert_revoke", `{"id":"gamma.local","reason":"superseded"}`)

	all := e.mcpToolOK(t, "cert_list", "")
	if all["total"].(float64) != 5 { // four issued plus the CA's own leaf
		t.Fatalf("total = %v, want 5", all["total"])
	}
	if all["offset"].(float64) != 0 {
		t.Errorf("offset = %v", all["offset"])
	}
	if _, exists := all["next_offset"]; exists {
		t.Errorf("a full page carries next_offset: %v", all["next_offset"])
	}
	// Active first, then revoked, each by id.
	var order []string
	for _, c := range all["certs"].([]any) {
		order = append(order, c.(map[string]any)["id"].(string))
	}
	want := []string{"alpha.local", "beta.local", "delta.local", "mcp.local", "gamma.local"}
	if strings.Join(order, ",") != strings.Join(want[:0+len(order)], ",") {
		// The CA's own leaf is the fifth record; check the relative order of the
		// ones this test created, active before revoked.
		if order[0] != "alpha.local" || order[1] != "beta.local" || order[2] != "delta.local" ||
			order[len(order)-1] != "gamma.local" {
			t.Errorf("order = %v, want the active ids by name and the revoked one last", order)
		}
	}

	page := e.mcpToolOK(t, "cert_list", `{"limit":2,"offset":1}`)
	if len(page["certs"].([]any)) != 2 || page["offset"].(float64) != 1 {
		t.Errorf("page = %v", page)
	}
	if page["next_offset"].(float64) != 3 {
		t.Errorf("next_offset = %v, want 3", page["next_offset"])
	}
	if page["total"].(float64) != 5 {
		t.Errorf("total = %v, want the whole match count", page["total"])
	}

	// Past the end: an empty array, not a missing key, and no next page.
	end := e.mcpToolOK(t, "cert_list", `{"offset":99}`)
	if certs, ok := end["certs"].([]any); !ok || len(certs) != 0 {
		t.Errorf("past the end = %v, want an empty array", end["certs"])
	}
	if _, exists := end["next_offset"]; exists {
		t.Error("the last page carries next_offset")
	}

	// The filter: status, and a substring of the id, the common name or a SAN.
	revoked := e.mcpToolOK(t, "cert_list", `{"status":"revoked"}`)
	if revoked["total"].(float64) != 1 ||
		revoked["certs"].([]any)[0].(map[string]any)["id"] != "gamma.local" {
		t.Errorf("status=revoked = %v", revoked)
	}
	active := e.mcpToolOK(t, "cert_list", `{"status":"active"}`)
	if active["total"].(float64) != 4 {
		t.Errorf("status=active total = %v", active["total"])
	}
	for _, tc := range []struct {
		query string
		want  float64
	}{
		{"alpha", 1},
		{"ALPHA", 1},
		{"  beta  ", 1},
		{"dns:gamma", 1}, // a SAN, prefix and all
		{"mcp", 0},
		{"nomatch", 0},
		{"", 5},
	} {
		got := e.mcpToolOK(t, "cert_list", `{"query":"`+tc.query+`"}`)
		if got["total"].(float64) != tc.want {
			t.Errorf("query %q: total = %v, want %v", tc.query, got["total"], tc.want)
		}
	}
	// Filtering happens before paging: a page of a filtered list is a page of
	// the matches, and total counts the matches.
	filtered := e.mcpToolOK(t, "cert_list", `{"query":"local","limit":2,"offset":2}`)
	if filtered["total"].(float64) != 5 || len(filtered["certs"].([]any)) != 2 {
		t.Errorf("filtered page = %v", filtered)
	}
}

// ------------------------------------------------------------------ keys

// The CA's own leaf key is not served, and asking for it on a renewal changes
// nothing at all: the guard runs before the serial moves and before the CRL is
// rewritten.
func TestMCPServerKeyIsNotServed(t *testing.T) {
	e := newEnv(t, "tok")

	before, err := e.ca.Get(ca.IDServer)
	if err != nil {
		t.Fatal(err)
	}
	beforeCRL := crlNumber(t, e)
	beforePEM := e.mcpToolOK(t, "cert_get", `{"id":"server","include":["cert","chain"]}`)

	text, isError, structured := e.mcpTool(t, "cert_get", `{"id":"server","include":["key"]}`)
	if !isError || !strings.HasPrefix(text, "forbidden: ") {
		t.Fatalf("cert_get server key = %q (%v)", text, structured)
	}
	if strings.Contains(text, "PRIVATE KEY") {
		t.Error("the refusal carries a key")
	}

	text, isError, _ = e.mcpTool(t, "cert_renew", `{"id":"server","include":["key"]}`)
	if !isError || !strings.HasPrefix(text, "forbidden: ") {
		t.Fatalf("cert_renew server key = %q", text)
	}
	after, err := e.ca.Get(ca.IDServer)
	if err != nil {
		t.Fatal(err)
	}
	if after.Serial != before.Serial {
		t.Error("the refused renewal moved the serial")
	}
	if crlNumber(t, e) != beforeCRL {
		t.Error("the refused renewal rewrote the CRL")
	}
	afterPEM := e.mcpToolOK(t, "cert_get", `{"id":"server","include":["cert","chain"]}`)
	if afterPEM["cert_pem"] != beforePEM["cert_pem"] {
		t.Error("the refused renewal replaced the certificate")
	}

	// The public half of the CA's own leaf is served, as the REST API serves it.
	full := e.mcpToolOK(t, "cert_get", `{"id":"server","include":["cert","chain","ca"]}`)
	if !strings.Contains(full["cert_pem"].(string), "BEGIN CERTIFICATE") {
		t.Error("the server leaf certificate is not served")
	}
	if full["kind"] != nil {
		t.Error("the projection carries a kind at the top level")
	}
	if full["cert"].(map[string]any)["kind"] != "server" {
		t.Error("the record does not say it is the server's leaf")
	}
	// A renewal that asks for nothing sensitive keeps working.
	renewed := e.mcpToolOK(t, "cert_renew", `{"id":"server","lifetime":"10d"}`)
	if renewed["cert"].(map[string]any)["serial"] == before.Serial {
		t.Error("the server renewal was refused as well")
	}
	if _, exists := renewed["key_pem"]; exists {
		t.Error("the server renewal served a key")
	}
}

// Nothing sensitive is in an answer, and nothing sensitive is in the log.
func TestMCPSensitiveMaterial(t *testing.T) {
	var logs strings.Builder
	c, srv, ts := newLoggingEnv(t, "super-secret-token", &logs)
	e := &env{ca: c, srv: srv, ts: ts, token: "super-secret-token"}

	out := e.mcpToolOK(t, "cert_issue", `{"sans":["dns:leak.local"],"id":"leak.local","include":["cert","key","chain","ca"]}`)
	if !strings.Contains(out["key_pem"].(string), "PRIVATE KEY") {
		t.Error("the client key the call asked for is missing")
	}
	calls := []string{
		`{"name":"ca"}`, `{"name":"crl"}`, `{"id":"leak.local","include":["cert","key","chain","ca"]}`,
		`{"id":"server","include":["cert","chain","ca"]}`, `{"id":"server","include":["key"]}`,
		`{"id":"nothing"}`, `{"limit":1,"offset":0}`,
	}
	for _, args := range calls {
		for _, tool := range []string{"artifact_get", "cert_get", "cert_list"} {
			if tool == "artifact_get" && !strings.HasPrefix(args, `{"name"`) {
				continue
			}
			if tool == "cert_list" && !strings.HasPrefix(args, `{"limit"`) {
				continue
			}
			if tool == "cert_get" && (strings.HasPrefix(args, `{"name"`) || strings.HasPrefix(args, `{"limit"`)) {
				continue
			}
			text, _, structured := e.mcpTool(t, tool, args)
			// The client's own key is the one thing a call may ask for by name:
			// everything else that is secret has to be absent.
			for _, blob := range []string{text, fmt.Sprint(structured)} {
				for _, forbidden := range []string{
					"super-secret-token", "ca.key", e.ca.Dir, "/state/", "clients/leak.local",
				} {
					if strings.Contains(blob, forbidden) {
						t.Errorf("%s %s leaked %q", tool, args, forbidden)
					}
				}
				if !strings.Contains(args, `"key"`) && strings.Contains(blob, "PRIVATE KEY") {
					t.Errorf("%s %s served a private key nobody asked for", tool, args)
				}
			}
		}
	}
	for _, tool := range []string{"ca_status", "crl_refresh"} {
		text, _, structured := e.mcpTool(t, tool, "")
		for _, blob := range []string{text, fmt.Sprint(structured)} {
			for _, forbidden := range []string{"super-secret-token", "ca.key", "PRIVATE KEY", e.ca.Dir} {
				if strings.Contains(blob, forbidden) {
					t.Errorf("%s leaked %q", tool, forbidden)
				}
			}
		}
	}

	// The log names the request, not its contents: no token, no PEM, no
	// arguments.
	line := logs.String()
	for _, forbidden := range []string{"super-secret-token", "PRIVATE KEY", "BEGIN CERTIFICATE", "leak.local"} {
		if strings.Contains(line, forbidden) {
			t.Errorf("the log carries %q", forbidden)
		}
	}
	if !strings.Contains(line, "/v1/mcp") {
		t.Error("the endpoint logged no request at all")
	}
}

// A client directory missing a file the call did not ask for is still readable:
// the guard is the selection, not the state of the disk.
func TestMCPUnrequestedFilesAreNotRead(t *testing.T) {
	e := newEnv(t, "tok")
	e.mcpToolOK(t, "cert_issue", `{"sans":["dns:partial.local"],"id":"partial.local"}`)
	dir := e.ca.ClientDir("partial.local")
	if err := os.Remove(filepath.Join(dir, ca.FileKey)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, ca.FileChain)); err != nil {
		t.Fatal(err)
	}

	got := e.mcpToolOK(t, "cert_get", `{"id":"partial.local","include":["cert","ca"]}`)
	if !strings.Contains(got["cert_pem"].(string), "BEGIN CERTIFICATE") ||
		!strings.Contains(got["ca_pem"].(string), "BEGIN CERTIFICATE") {
		t.Error("the public read failed with the key gone")
	}
	metadata := e.mcpToolOK(t, "cert_get", `{"id":"partial.local"}`)
	if metadata["cert"].(map[string]any)["id"] != "partial.local" {
		t.Error("the metadata read failed with the key gone")
	}
	text, isError, _ := e.mcpTool(t, "cert_get", `{"id":"partial.local","include":["key"]}`)
	if !isError || !strings.HasPrefix(text, "not_found: ") {
		t.Errorf("reading the missing key = %q (%v)", text, isError)
	}
}

// A read that returns a record and a certificate must return the two of the same
// certificate, however much renewal is going on next to it. That is what reading
// under the state lock buys, and it is checked by racing it.
func TestMCPConcurrentReadMatchesSerial(t *testing.T) {
	e := newEnv(t, "tok")
	e.mcpToolOK(t, "cert_issue", `{"sans":["dns:racy.local"],"id":"racy.local"}`)

	// A second handle on the same state directory: the CA the API is not using.
	other, err := ca.Open(e.ca.Dir)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := other.Renew("racy.local", 24*365*time.Hour); err != nil &&
					!strings.Contains(err.Error(), "revoked") {
					t.Errorf("renew: %v", err)
					return
				}
			}
		}()
	}
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := 0; n < 12; n++ {
				out := e.mcpToolRetry(t, "cert_get", `{"id":"racy.local","include":["cert"]}`)
				if out == nil {
					return
				}
				cert := out["cert"].(map[string]any)
				leaf := parseLeaf(t, out["cert_pem"].(string))
				if got := strings.ToUpper(leaf.SerialNumber.Text(16)); got != cert["serial"] {
					t.Errorf("the record says %v, the served certificate is %s", cert["serial"], got)
					break
				}
			}
		}()
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		close(stop)
	}()
	wg.Wait()
}

// ------------------------------------------------------------------ schemas

// The advertised schemas describe the answers: every successful result is
// checked against the outputSchema the tool publishes, and every accepted
// argument set against the inputSchema. A schema that lies about an answer is
// worse than no schema, because a client validates against it.
func TestMCPSchemasDescribeTheAnswers(t *testing.T) {
	e := newEnv(t, "tok")
	issued := e.mcpToolOK(t, "cert_issue", `{"sans":["dns:schema.local"],"id":"schema.local"}`)
	id := issued["cert"].(map[string]any)["id"].(string)

	calls := []struct {
		tool string
		args string
	}{
		{"ca_status", ""},
		{"artifact_get", `{"name":"ca"}`},
		{"artifact_get", `{"name":"crl"}`},
		{"cert_list", `{"status":"active","limit":2,"offset":0}`},
		{"cert_list", `{"offset":99}`},
		{"cert_get", `{"id":"` + id + `"}`},
		{"cert_get", `{"id":"` + id + `","include":["cert","key","chain","ca"]}`},
		{"cert_issue", `{"sans":["dns:second.local"],"lifetime":"7d"}`},
		{"cert_renew", `{"id":"` + id + `","include":["cert","chain","ca"]}`},
		{"cert_revoke", `{"id":"second.local","reason":"keyCompromise"}`},
		{"cert_unrevoke", `{"id":"second.local"}`},
		{"crl_refresh", ""},
	}

	schemas := map[string]map[string]any{}
	tools := e.mcpOK(t, "tools/list", modernCall(`"l"`, "tools/list")).Result["tools"].([]any)
	for _, raw := range tools {
		tool := raw.(map[string]any)
		schemas[tool["name"].(string)] = map[string]any{
			"input":  tool["inputSchema"].(map[string]any),
			"output": tool["outputSchema"].(map[string]any),
		}
	}
	if len(schemas) != 9 {
		t.Fatalf("%d tools advertised", len(schemas))
	}

	for _, tc := range calls {
		out := e.mcpToolOK(t, tc.tool, tc.args)
		declared := schemas[tc.tool]
		if problems := schemaProblems(declared["output"].(map[string]any), out, "structuredContent"); problems != nil {
			t.Errorf("%s %s: the answer does not fit the outputSchema:%s", tc.tool, tc.args,
				strings.Join(problems, "\n  "))
		}
		args := map[string]any{}
		if tc.args != "" {
			if err := json.Unmarshal([]byte(tc.args), &args); err != nil {
				t.Fatal(err)
			}
		}
		if problems := schemaProblems(declared["input"].(map[string]any), args, "arguments"); problems != nil {
			t.Errorf("%s %s: the accepted arguments do not fit the inputSchema:%s", tc.tool, tc.args,
				strings.Join(problems, "\n  "))
		}
	}
}

// schemaProblems checks a value against the subset of JSON Schema the advertised
// schemas use: type, properties, required, additionalProperties, items, enum,
// minItems, maxItems, uniqueItems, minimum, maximum. Enough to catch a schema
// that does not describe the answer, and small enough to read.
func schemaProblems(schema map[string]any, value any, path string) []string {
	if schema == nil {
		return []string{path + ": no schema"}
	}
	var out []string
	check := func(format string, args ...any) {
		out = append(out, fmt.Sprintf(format, args...))
	}

	if want, ok := schema["type"].(string); ok {
		switch want {
		case "object":
			if _, ok := value.(map[string]any); !ok {
				check("%s: %T is not an object", path, value)
				return out
			}
		case "array":
			if _, ok := value.([]any); !ok {
				check("%s: %T is not an array", path, value)
				return out
			}
		case "string":
			if _, ok := value.(string); !ok {
				check("%s: %T is not a string", path, value)
				return out
			}
		case "integer":
			f, ok := value.(float64)
			if !ok || f != float64(int64(f)) {
				check("%s: %v is not an integer", path, value)
				return out
			}
		case "number":
			if _, ok := value.(float64); !ok {
				check("%s: %T is not a number", path, value)
				return out
			}
		case "boolean":
			if _, ok := value.(bool); !ok {
				check("%s: %T is not a boolean", path, value)
				return out
			}
		}
	}
	if enum, ok := schema["enum"].([]any); ok {
		found := false
		for _, option := range enum {
			if fmt.Sprint(option) == fmt.Sprint(value) {
				found = true
			}
		}
		if !found {
			check("%s: %v is not in %v", path, value, enum)
		}
	}
	switch v := value.(type) {
	case map[string]any:
		props, _ := schema["properties"].(map[string]any)
		for _, name := range stringList(schema["required"]) {
			if _, ok := v[name]; !ok {
				check("%s.%s is required and missing", path, name)
			}
		}
		if extra, ok := schema["additionalProperties"].(bool); ok && !extra {
			for name := range v {
				if _, declared := props[name]; !declared {
					check("%s.%s is not declared by the schema", path, name)
				}
			}
		}
		for name, sub := range props {
			child, ok := v[name]
			if !ok {
				continue
			}
			subSchema, _ := sub.(map[string]any)
			out = append(out, schemaProblems(subSchema, child, path+"."+name)...)
		}
	case []any:
		if min, ok := schema["minItems"].(float64); ok && float64(len(v)) < min {
			check("%s: %d items, want at least %v", path, len(v), min)
		}
		if max, ok := schema["maxItems"].(float64); ok && float64(len(v)) > max {
			check("%s: %d items, want at most %v", path, len(v), max)
		}
		if unique, ok := schema["uniqueItems"].(bool); ok && unique {
			seen := map[string]bool{}
			for _, item := range v {
				key := fmt.Sprint(item)
				if seen[key] {
					check("%s: %v appears twice", path, item)
				}
				seen[key] = true
			}
		}
		if items, ok := schema["items"].(map[string]any); ok {
			for i, item := range v {
				out = append(out, schemaProblems(items, item, fmt.Sprintf("%s[%d]", path, i))...)
			}
		}
	case float64:
		if min, ok := schema["minimum"].(float64); ok && v < min {
			check("%s: %v is below %v", path, v, min)
		}
		if max, ok := schema["maximum"].(float64); ok && v > max {
			check("%s: %v is above %v", path, v, max)
		}
	}
	return out
}

func stringList(v any) []string {
	raw, _ := v.([]any)
	var out []string
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// ------------------------------------------------------------------ helpers

// mcpTool calls a tool and reports the outcome, without failing the test on a
// tool execution error: the fixtures that are about the failures.
func (e *env) mcpTool(t *testing.T, tool, arguments string) (text string, isError bool, structured map[string]any) {
	t.Helper()
	r := e.mcpCall(t, "tools/call", toolCall(`"call-1"`, tool, arguments),
		map[string][]string{"Mcp-Name": {tool}})
	return r.tool(t)
}

// mcpToolRetry calls a tool, waiting out the endpoint's own limit: a test that
// reads in parallel is exactly the traffic the limit exists for, and it has to
// be able to tell a refused call from a wrong answer.
func (e *env) mcpToolRetry(t *testing.T, tool, arguments string) map[string]any {
	t.Helper()
	for attempt := 0; attempt < 200; attempt++ {
		status, _, raw := e.mcpPost(t, "tools/call", toolCall(`"racy"`, tool, arguments),
			map[string][]string{"Mcp-Name": {tool}})
		if status == http.StatusTooManyRequests {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if status != http.StatusOK {
			t.Errorf("POST %s = %d: %s", mcpPath, status, raw)
			return nil
		}
		r := mcpDecode(t, raw)
		if r.Error != nil {
			t.Errorf("%s answered with an error: %s", tool, r.Error.Message)
			return nil
		}
		structured, _ := r.Result["structuredContent"].(map[string]any)
		return structured
	}
	return nil
}

func verifyLeaf(t *testing.T, e *env, certPEM string) *x509.Certificate {
	t.Helper()
	leaf := parseLeaf(t, certPEM)
	root, err := e.ca.Root()
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatalf("the served certificate does not verify against the root: %v", err)
	}
	return leaf
}

func parseLeaf(t *testing.T, s string) *x509.Certificate {
	t.Helper()
	blk, _ := pem.Decode([]byte(s))
	if blk == nil || blk.Type != "CERTIFICATE" {
		t.Fatalf("not a certificate PEM: %.60s", s)
	}
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return crt
}

func countPEMBlocks(t *testing.T, s string) int {
	t.Helper()
	n := 0
	rest := []byte(s)
	for {
		blk, next := pem.Decode(rest)
		if blk == nil {
			return n
		}
		n++
		rest = next
	}
}

func assertKeyMatchesCertificate(t *testing.T, keyPEM, certPEM string) {
	t.Helper()
	blk, _ := pem.Decode([]byte(keyPEM))
	if blk == nil || blk.Type != "PRIVATE KEY" {
		t.Fatalf("the served key is not a PRIVATE KEY PEM: %.40s", keyPEM)
	}
	key, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("the served key is a %T", key)
	}
	if !ec.PublicKey.Equal(parseLeaf(t, certPEM).PublicKey) {
		t.Error("the served key does not match the served certificate")
	}
}

// crlHasSerial reads the published list and reports whether a serial is on it.
func crlHasSerial(t *testing.T, e *env, serial string) bool {
	t.Helper()
	rl, err := e.ca.ParseCRL()
	if err != nil {
		t.Fatal(err)
	}
	want, ok := new(big.Int).SetString(serial, 16)
	if !ok {
		t.Fatalf("bad serial %q", serial)
	}
	for _, entry := range rl.RevokedCertificateEntries {
		if entry.SerialNumber.Cmp(want) == 0 {
			return true
		}
	}
	return false
}

func crlNumber(t *testing.T, e *env) int64 {
	t.Helper()
	info, err := e.ca.CurrentCRLInfo()
	if err != nil {
		t.Fatal(err)
	}
	return info.Number
}

// ------------------------------------------------------------------ arguments

// An argument that is present and empty is not an argument that is absent, and a
// null element of an array is not an empty string: both ask for something the
// server cannot honour, and issuing anyway would be a mutation the caller did
// not ask for. Each case is checked twice — the answer, and that the CA holds no
// certificate afterwards.
func TestMCPArgumentsThatMustNotIssue(t *testing.T) {
	e := newEnv(t, "tok")
	cases := []struct{ name, args string }{
		{"empty lifetime", `{"id":"ghost.local","sans":["dns:ghost.local"],"lifetime":""}`},
		{"blank lifetime", `{"id":"ghost.local","sans":["dns:ghost.local"],"lifetime":"   "}`},
		{"null lifetime", `{"id":"ghost.local","sans":["dns:ghost.local"],"lifetime":null}`},
		{"lifetime not a string", `{"id":"ghost.local","sans":["dns:ghost.local"],"lifetime":30}`},
		{"null san", `{"id":"ghost.local","sans":["dns:ghost.local",null]}`},
		{"empty san", `{"id":"ghost.local","sans":["dns:ghost.local",""]}`},
		{"blank san", `{"id":"ghost.local","sans":["   "]}`},
		{"number among sans", `{"id":"ghost.local","sans":["dns:ghost.local",5]}`},
		{"sans not an array", `{"id":"ghost.local","sans":"dns:ghost.local"}`},
		{"null among include", `{"id":"ghost.local","sans":["dns:ghost.local"],"include":["cert",null]}`},
		{"number among include", `{"id":"ghost.local","sans":["dns:ghost.local"],"include":[1]}`},
	}
	for _, tc := range cases {
		text, isError, structured := e.mcpTool(t, "cert_issue", tc.args)
		if isError {
			if !strings.HasPrefix(text, "invalid_request: ") {
				t.Errorf("%s: %q, want the text to start with %q", tc.name, text, "invalid_request: ")
			}
			if structured != nil {
				t.Errorf("%s: a refused call carried structuredContent", tc.name)
			}
		} else {
			t.Errorf("%s: the call succeeded: %v", tc.name, structured)
		}
		if _, err := e.ca.Get("ghost.local"); err == nil {
			t.Errorf("%s: the certificate was issued anyway", tc.name)
		}
	}

	// The positive control: an omitted lifetime is the only way to ask for the
	// configured default, and it still works.
	out := e.mcpToolOK(t, "cert_issue", `{"id":"default.local","sans":["dns:default.local"]}`)
	cert := out["cert"].(map[string]any)
	rec, err := e.ca.Get("default.local")
	if err != nil {
		t.Fatalf("the omitted lifetime issued nothing: %v", err)
	}
	if cert["id"] != "default.local" || rec.NotBefore.IsZero() {
		t.Errorf("issued %v", cert)
	}
	if days := time.Until(rec.NotAfter).Hours() / 24; days < 30 {
		t.Errorf("the default lifetime is %.1f days, want the configured default", days)
	}
}

// ------------------------------------------------------------------ advice

// The advice a refused call carries is the interface an agent acts on. A renewal
// of a revoked certificate must not send the caller to cert_unrevoke: renewal
// re-signs with the private key that is already deployed, so un-revoking puts a
// key that was revoked for a reason back in service.
func TestMCPRevocationGuidance(t *testing.T) {
	e := newEnv(t, "tok")
	e.mcpToolOK(t, "cert_issue", `{"id":"active.local","sans":["dns:active.local"]}`)
	e.mcpToolOK(t, "cert_issue", `{"id":"gone.local","sans":["dns:gone.local"]}`)
	e.mcpToolOK(t, "cert_revoke", `{"id":"gone.local","reason":"keyCompromise"}`)

	cases := []struct {
		name        string
		tool, args  string
		code        string
		must        []string
		mustNotCall string
	}{
		{
			name: "renew a revoked certificate", tool: "cert_renew", args: `{"id":"gone.local"}`,
			code: "already_revoked",
			// It has to name the way out: a replacement, under a new id, with
			// the fresh key cert_issue generates.
			must:        []string{"cert_issue", "key"},
			mustNotCall: "cert_unrevoke",
		},
		{
			name: "revoke it twice", tool: "cert_revoke", args: `{"id":"gone.local"}`,
			code:        "already_revoked",
			must:        []string{"already revoked", "cert_get"},
			mustNotCall: "cert_unrevoke",
		},
		{
			name: "unrevoke an active certificate", tool: "cert_unrevoke", args: `{"id":"active.local"}`,
			code: "not_found",
			// The certificate is there; what is missing is the revocation, and
			// "no certificate with this id" would say the opposite.
			must: []string{"active", "CRL"},
		},
	}
	for _, tc := range cases {
		text, isError, _ := e.mcpTool(t, tc.tool, tc.args)
		if !isError {
			t.Errorf("%s: the call succeeded", tc.name)
			continue
		}
		if !strings.HasPrefix(text, tc.code+": ") {
			t.Errorf("%s: %q, want the text to start with %q", tc.name, text, tc.code+": ")
		}
		for _, want := range tc.must {
			if !strings.Contains(text, want) {
				t.Errorf("%s: %q does not say %q", tc.name, text, want)
			}
		}
		if tc.mustNotCall != "" && strings.Contains(text, tc.mustNotCall) {
			t.Errorf("%s: %q tells the agent to call %s", tc.name, text, tc.mustNotCall)
		}
	}

	// The revoked certificate is still revoked, and the active one untouched:
	// refused advice must not have changed the state on its way to being refused.
	for _, id := range []string{"gone.local", "active.local"} {
		rec, err := e.ca.Get(id)
		if err != nil {
			t.Fatal(err)
		}
		want := ca.StatusRevoked
		if id == "active.local" {
			want = ca.StatusActive
		}
		if rec.Status != want {
			t.Errorf("%s is %s, want %s", id, rec.Status, want)
		}
	}
}

// What the tools advertise has to match what include does: it replaces the
// default, so an agent that reads "on top of" and asks for ["key"] gets a private
// key and no certificate.
func TestMCPToolDescriptionsSayIncludeReplaces(t *testing.T) {
	r := newEnv(t, "tok").mcpOK(t, "tools/list", modernCall(`"1"`, "tools/list"))
	tools, _ := r.Result["tools"].([]any)
	if len(tools) != 9 {
		t.Fatalf("%d tools", len(tools))
	}
	for _, raw := range tools {
		tool, _ := raw.(map[string]any)
		name, _ := tool["name"].(string)
		desc, _ := tool["description"].(string)
		for _, phrase := range []string{"extra PEM", "on top of"} {
			if strings.Contains(desc, phrase) {
				t.Errorf("%s: the description says %q, which is not what include does: %s", name, phrase, desc)
			}
		}
		props, _ := tool["inputSchema"].(map[string]any)["properties"].(map[string]any)
		include, ok := props["include"].(map[string]any)
		if !ok {
			continue
		}
		text, _ := include["description"].(string)
		if !strings.Contains(text, "in place of the default") {
			t.Errorf("%s: include says %q, which does not say it replaces the default", name, text)
		}
		for _, phrase := range []string{"on top of", "to add", "extra"} {
			if strings.Contains(text, phrase) {
				t.Errorf("%s: include says %q: %s", name, phrase, text)
			}
		}
	}
}

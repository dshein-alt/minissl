package api

// The nine certificate-administration tools the MCP endpoint serves.
//
// One registry holds each tool's descriptor and its implementation, so the list
// a client is given and the call a client makes cannot drift apart. The order is
// the advertised order, and it is stable: a client that caches the list, and an
// LLM whose prompt is cached, both depend on the tools arriving in the same
// sequence every time.
//
// Every tool talks to internal/ca directly. Nothing here opens a path, runs a
// shell, or reads a file the CA has not named: the selectors are the fixed file
// names of a leaf bundle, chosen by the tool, never by the caller.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"minissl/internal/ca"
)

// mcpTool is one tool: what the client is told about it, and what runs when it
// is called.
type mcpTool struct {
	name   string
	desc   string
	input  map[string]any
	output map[string]any
	ann    map[string]any
	run    func(*Server, *mcpArgs) mcpOutcome
}

// mcpOutcome is the outcome of one call: the structured content and the summary
// line, or the code and the fixed message of an execution error.
type mcpOutcome struct {
	structured any
	text       string
	code       string
	message    string
}

func mcpOK(structured any, text string) mcpOutcome {
	return mcpOutcome{structured: structured, text: text}
}

// mcpFailf reports an execution error: the code the REST layer uses for the
// same failure, and a message that says what to do next.
func mcpFailf(code, format string, v ...any) mcpOutcome {
	return mcpOutcome{code: code, message: fmt.Sprintf(format, v...)}
}

func (o mcpOutcome) isError() bool { return o.code != "" }

// line is the one text block of a tool result: the summary of a success, the
// "code: message" of a failure.
func (o mcpOutcome) line() string {
	if o.isError() {
		return o.code + ": " + o.message
	}
	return o.text
}

// ------------------------------------------------------------------ registry

// mcpRegistry is the whole tool set, in the order tools/list returns it.
var mcpRegistry = []mcpTool{
	{
		name:  "ca_status",
		desc:  "Report the CA: its root certificate, its certificate counts, the lifetime new leaves get, the public URLs and the current CRL.",
		input: schemaObj(map[string]any{}),
		output: schemaObj(map[string]any{
			"root":               mcpRootSchema,
			"certs":              mcpCountsSchema,
			"leaf_lifetime_days": map[string]any{"type": "integer"},
			"public_url":         map[string]any{"type": "string"},
			"ca_url":             map[string]any{"type": "string"},
			"crl":                mcpCRLSchema,
		}, "root", "certs", "leaf_lifetime_days", "public_url", "ca_url", "crl"),
		ann: mcpAnn(true, false, true),
		run: mcpCAStatus,
	},
	{
		name: "artifact_get",
		desc: "Return one public artifact of the CA as PEM: the root certificate (ca) or the revocation list (crl). Reading the list refreshes it when it is stale or its file is missing, so the call can write to the CA state.",
		input: schemaObj(map[string]any{
			"name": schemaEnum("Which artifact to read", "ca", "crl"),
		}, "name"),
		output: schemaObj(map[string]any{
			"name": schemaEnum("Which artifact was read", "ca", "crl"),
			"url":  map[string]any{"type": "string"},
			"pem":  map[string]any{"type": "string"},
		}, "name", "url", "pem"),
		ann: mcpAnn(false, false, false),
		run: mcpArtifactGet,
	},
	{
		name: "cert_list",
		desc: "List certificates, filtered by status and by a substring of the id, the common name or a subject alternative name. Active certificates come first, then revoked, each by id.",
		input: schemaObj(map[string]any{
			"status": schemaEnum("Which records to keep (default all)", "all", "active", "revoked"),
			"query":  map[string]any{"type": "string", "description": "Case-insensitive substring of the id, the common name or any SAN"},
			"limit":  schemaIntRange("Page size, 1 to 200 (default 50)", 1, 200),
			"offset": schemaIntRange("Records to skip, 0 and up (default 0)", 0, 2147483647),
		}),
		output: schemaObj(map[string]any{
			"certs":       map[string]any{"type": "array", "items": mcpCertSummarySchema},
			"total":       map[string]any{"type": "integer"},
			"offset":      map[string]any{"type": "integer"},
			"next_offset": map[string]any{"type": "integer"},
		}, "certs", "total", "offset"),
		ann: mcpAnn(true, false, true),
		run: mcpCertList,
	},
	{
		name: "cert_get",
		desc: "Read one certificate: its record, and the PEM bodies named in include, which replaces the default of none. Requesting key returns the client's own private key, which is sensitive material; the key of the CA's own leaf is never served.",
		input: schemaObj(map[string]any{
			"id":      map[string]any{"type": "string", "description": "The certificate id, exactly as the CA stores it"},
			"include": mcpIncludeSchema("PEM bodies to return, in place of the default (none)"),
		}, "id"),
		output: mcpBundleSchema(true),
		ann:    mcpAnn(true, false, true),
		run:    mcpCertGet,
	},
	{
		name: "cert_issue",
		desc: "Issue a leaf certificate: the CA generates the key pair, signs the certificate and stores the bundle. Returns the certificate and the chain by default; include replaces that default with the PEM bodies it names, key being the new private key, which is sensitive material. A blank id is derived from the first SAN.",
		input: schemaObj(map[string]any{
			"sans":     mcpSANsSchema,
			"id":       map[string]any{"type": "string", "description": "Directory name under the CA; blank derives it from the first SAN"},
			"cn":       map[string]any{"type": "string", "description": "Common name; blank takes the first SAN"},
			"lifetime": mcpLifetimeSchema,
			"include":  mcpIncludeSchema("PEM bodies to return, in place of the default (cert and chain)"),
		}, "sans"),
		output: mcpBundleSchema(true),
		ann:    mcpAnn(false, false, false),
		run:    mcpCertIssue,
	},
	{
		name: "cert_renew",
		desc: "Renew a certificate: the same key and names, a new serial and a new validity. The old serial goes on the CRL with reason superseded, so the previous certificate stops verifying as soon as a client picks the list up. include replaces the default of cert and chain with the PEM bodies it names; key is sensitive material and is never served for the CA's own leaf. A revoked certificate cannot be renewed: issue a replacement under a new id.",
		input: schemaObj(map[string]any{
			"id":       map[string]any{"type": "string", "description": "The certificate id to renew"},
			"lifetime": mcpLifetimeSchema,
			"include":  mcpIncludeSchema("PEM bodies to return, in place of the default (cert and chain)"),
		}, "id"),
		output: mcpBundleSchema(true),
		ann:    mcpAnn(false, true, false),
		run:    mcpCertRenew,
	},
	{
		name: "cert_revoke",
		desc: "Revoke a certificate and publish a new CRL naming its serial. The key, certificate and chain stay on disk: revocation is a CRL entry, never a deletion.",
		input: schemaObj(map[string]any{
			"id":     map[string]any{"type": "string", "description": "The certificate id to revoke"},
			"reason": map[string]any{"type": "string", "description": "RFC 5280 reason name, e.g. keyCompromise (default unspecified)"},
		}, "id"),
		output: schemaObj(map[string]any{
			"cert": mcpCertDetailSchema,
			"crl":  mcpCRLSchema,
		}, "cert", "crl"),
		ann: mcpAnn(false, true, false),
		run: mcpCertRevoke,
	},
	{
		name: "cert_unrevoke",
		desc: "Take a certificate off the CRL again, leaving the superseded serials on it. The record goes back to active.",
		input: schemaObj(map[string]any{
			"id": map[string]any{"type": "string", "description": "The certificate id to remove from the CRL"},
		}, "id"),
		output: schemaObj(map[string]any{
			"cert": mcpCertDetailSchema,
			"crl":  mcpCRLSchema,
		}, "cert", "crl"),
		ann: mcpAnn(false, true, false),
		run: mcpCertUnrevoke,
	},
	{
		name:   "crl_refresh",
		desc:   "Regenerate the CRL now, raising its number, and report it. The server also refreshes the list hourly and on every revocation.",
		input:  schemaObj(map[string]any{}),
		output: schemaObj(map[string]any{"crl": mcpCRLSchema}, "crl"),
		ann:    mcpAnn(false, false, false),
		run:    mcpCRLRefresh,
	},
}

// mcpToolByName finds a tool by its exact name.
func (s *Server) mcpToolByName(name string) *mcpTool {
	for i := range mcpRegistry {
		if mcpRegistry[i].name == name {
			return &mcpRegistry[i]
		}
	}
	return nil
}

// mcpToolList renders the descriptors: the advertised set is the registry, in
// the registry's order, with no cursor and no paging.
func (s *Server) mcpToolList() []map[string]any {
	out := make([]map[string]any, 0, len(mcpRegistry))
	for i := range mcpRegistry {
		t := mcpRegistry[i]
		out = append(out, map[string]any{
			"name":         t.name,
			"description":  t.desc,
			"inputSchema":  t.input,
			"outputSchema": t.output,
			"annotations":  t.ann,
		})
	}
	return out
}

// mcpAnn renders the four annotations. They advise a host about confirmation;
// every authorization decision stays in the server.
func mcpAnn(readOnly, destructive, idempotent bool) map[string]any {
	return map[string]any{
		"readOnlyHint":    readOnly,
		"destructiveHint": destructive,
		"idempotentHint":  idempotent,
		"openWorldHint":   false,
	}
}

// ------------------------------------------------------------------ schemas

func schemaObj(props map[string]any, required ...string) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	out := map[string]any{"type": "object", "additionalProperties": false, "properties": props}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}

func schemaEnum(desc string, values ...string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": values}
}

func schemaIntRange(desc string, min, max int) map[string]any {
	return map[string]any{"type": "integer", "description": desc, "minimum": min, "maximum": max}
}

var mcpSANsSchema = map[string]any{
	"type":        "array",
	"description": "Subject alternative names: \"dns:api.local\", \"ip:127.0.0.1\", \"email:a@b\", \"uri:https://x\"; a bare name is guessed as DNS, a bare IP literal as an IP",
	"items":       map[string]any{"type": "string"},
	"minItems":    1,
}

var mcpLifetimeSchema = map[string]any{
	"type":        "string",
	"description": "Validity, e.g. 30d, 2w, 720h, 825 (a bare number is days); omit the member to take the configured leaf lifetime",
}

func mcpIncludeSchema(desc string) map[string]any {
	return map[string]any{
		"type":        "array",
		"description": desc,
		"items":       schemaEnum("Which PEM body to return", "cert", "key", "chain", "ca"),
		"maxItems":    4,
		"uniqueItems": true,
	}
}

var mcpCertSummarySchema = schemaObj(map[string]any{
	"id":        map[string]any{"type": "string"},
	"kind":      schemaEnum("leaf for an ordinary certificate, server for the CA's own TLS leaf", "leaf", "server"),
	"status":    schemaEnum("active or revoked", "active", "revoked"),
	"sans":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
	"not_after": map[string]any{"type": "string", "format": "date-time"},
	"expired":   map[string]any{"type": "boolean"},
}, "id", "kind", "status", "sans", "not_after", "expired")

var mcpCertDetailSchema = func() map[string]any {
	props := map[string]any{
		"cn":          map[string]any{"type": "string"},
		"serial":      map[string]any{"type": "string"},
		"fingerprint": map[string]any{"type": "string"},
		"issued_at":   map[string]any{"type": "string", "format": "date-time"},
		"not_before":  map[string]any{"type": "string", "format": "date-time"},
		"revoked_at":  map[string]any{"type": "string", "format": "date-time"},
		"reason":      map[string]any{"type": "string"},
		"reason_code": map[string]any{"type": "integer"},
	}
	for k, v := range mcpCertSummarySchema["properties"].(map[string]any) {
		props[k] = v
	}
	return schemaObj(props,
		"id", "kind", "status", "sans", "not_after", "expired",
		"cn", "serial", "fingerprint", "issued_at", "not_before")
}()

var mcpRootSchema = schemaObj(map[string]any{
	"subject":     map[string]any{"type": "string"},
	"fingerprint": map[string]any{"type": "string"},
	"serial":      map[string]any{"type": "string"},
	"not_before":  map[string]any{"type": "string", "format": "date-time"},
	"not_after":   map[string]any{"type": "string", "format": "date-time"},
	"expired":     map[string]any{"type": "boolean"},
}, "subject", "fingerprint", "serial", "not_before", "not_after", "expired")

var mcpCountsSchema = schemaObj(map[string]any{
	"active":  map[string]any{"type": "integer"},
	"revoked": map[string]any{"type": "integer"},
	"total":   map[string]any{"type": "integer"},
}, "active", "revoked", "total")

var mcpCRLSchema = schemaObj(map[string]any{
	"number":      map[string]any{"type": "integer"},
	"last_update": map[string]any{"type": "string", "format": "date-time"},
	"next_update": map[string]any{"type": "string", "format": "date-time"},
	"revoked":     map[string]any{"type": "integer"},
	"stale":       map[string]any{"type": "boolean"},
	"url":         map[string]any{"type": "string", "description": "The DER distribution point the certificates advertise"},
	"pem_url":     map[string]any{"type": "string", "description": "The same list in PEM form"},
}, "number", "last_update", "next_update", "revoked", "stale", "url", "pem_url")

// mcpBundleSchema is the shape cert_get, cert_issue and cert_renew answer with:
// the record, the PEM bodies the call asked for, and the CRL of a mutation.
func mcpBundleSchema(withCRL bool) map[string]any {
	props := map[string]any{
		"cert":      mcpCertDetailSchema,
		"cert_pem":  map[string]any{"type": "string"},
		"key_pem":   map[string]any{"type": "string"},
		"chain_pem": map[string]any{"type": "string"},
		"ca_pem":    map[string]any{"type": "string"},
	}
	required := []string{"cert"}
	if withCRL {
		props["crl"] = mcpCRLSchema
	}
	return schemaObj(props, required...)
}

// ------------------------------------------------------------------ arguments

// mcpArgs reads the arguments of one call. Names are matched case-sensitively,
// an explicit null is invalid for every declared argument (it is not the same
// thing as an omission), and a field the schema does not declare is refused.
type mcpArgs struct {
	m    map[string]json.RawMessage
	seen map[string]bool
	err  string
}

func newMCPArgs(raw json.RawMessage) *mcpArgs {
	a := &mcpArgs{seen: map[string]bool{}}
	if len(raw) > 0 {
		var m map[string]json.RawMessage
		if json.Unmarshal(raw, &m) == nil {
			a.m = m
		}
	}
	return a
}

func (a *mcpArgs) failf(format string, v ...any) {
	if a.err == "" {
		a.err = fmt.Sprintf(format, v...)
	}
}

func (a *mcpArgs) take(name string) (json.RawMessage, bool) {
	raw, ok := a.m[name]
	if ok {
		a.seen[name] = true
	}
	return raw, ok
}

// finish refuses a field no argument of this tool declares, and reports the
// first complaint the reader collected.
func (a *mcpArgs) finish(declared ...string) bool {
	known := map[string]bool{}
	for _, name := range declared {
		known[name] = true
	}
	for name := range a.m {
		if !known[name] {
			a.failf("unknown argument %q", name)
			break
		}
	}
	return a.err == ""
}

func (a *mcpArgs) outcome() mcpOutcome {
	return mcpFailf("invalid_request", "%s", a.err)
}

func mcpIsNull(raw json.RawMessage) bool {
	return string(strings.TrimSpace(string(raw))) == "null"
}

// str reads a string argument. required refuses an omission; def is the value of
// an omission that is allowed.
func (a *mcpArgs) str(name string, required bool, def string) string {
	raw, ok := a.take(name)
	if !ok {
		if required {
			a.failf("%s is required", name)
		}
		return def
	}
	if mcpIsNull(raw) {
		a.failf("%s may not be null; omit it to leave it unset", name)
		return def
	}
	var v string
	if json.Unmarshal(raw, &v) != nil {
		a.failf("%s must be a string", name)
		return def
	}
	return v
}

// strs reads an array-of-strings argument. Every element is checked on its own:
// a null decodes into "" without complaint, and the CA drops an empty name, so
// an element that is not a string has to be refused here rather than vanish from
// the certificate later.
func (a *mcpArgs) strs(name string, required bool, minItems int) []string {
	raw, ok := a.take(name)
	if !ok {
		if required {
			a.failf("%s is required", name)
		}
		return nil
	}
	if mcpIsNull(raw) {
		a.failf("%s may not be null; omit it to leave it unset", name)
		return nil
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		a.failf("%s must be an array of strings", name)
		return nil
	}
	if len(items) < minItems {
		a.failf("%s needs at least %d value(s)", name, minItems)
		return nil
	}
	out := make([]string, 0, len(items))
	for i, item := range items {
		if !mcpIsString(item) {
			a.failf("%s[%d] must be a string", name, i)
			return nil
		}
		var v string
		if json.Unmarshal(item, &v) != nil {
			a.failf("%s[%d] must be a string", name, i)
			return nil
		}
		if strings.TrimSpace(v) == "" {
			a.failf("%s[%d] is empty; name a value or drop the element", name, i)
			return nil
		}
		out = append(out, v)
	}
	return out
}

// mcpIsString reports a JSON string literal. null decodes into "" without
// complaint, and it is not a string.
func mcpIsString(raw json.RawMessage) bool {
	s := bytes.TrimSpace(raw)
	return len(s) > 0 && s[0] == '"'
}

// intv reads an integer argument in decimal notation, within a range.
func (a *mcpArgs) intv(name string, def, min, max int) int {
	raw, ok := a.take(name)
	if !ok {
		return def
	}
	if mcpIsNull(raw) {
		a.failf("%s may not be null; omit it to leave it unset", name)
		return def
	}
	s := strings.TrimSpace(string(raw))
	n, err := fmt.Sscanf(s, "%d", new(int))
	_ = n
	if err != nil || !mcpIsIntegerLiteral(s) {
		a.failf("%s must be an integer", name)
		return def
	}
	var v int
	if _, err := fmt.Sscanf(s, "%d", &v); err != nil {
		a.failf("%s must be an integer", name)
		return def
	}
	if v < min || v > max {
		a.failf("%s must be between %d and %d", name, min, max)
		return def
	}
	return v
}

func mcpIsIntegerLiteral(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '-' && i == 0 {
			continue
		}
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// include reads the include argument: unique names of PEM bodies. An omission
// takes the default the tool documents; a value the call sends replaces it, and
// does not add to it.
func (a *mcpArgs) include(desc string, def []string) []string {
	raw, ok := a.take("include")
	if !ok {
		return def
	}
	if mcpIsNull(raw) {
		a.failf("include may not be null; omit it to take the default")
		return def
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		a.failf("include must be an array of strings")
		return def
	}
	if len(items) > 4 {
		a.failf("include takes at most 4 values")
		return def
	}
	v := make([]string, 0, len(items))
	for i, item := range items {
		if !mcpIsString(item) {
			a.failf("include[%d] must be one of cert, key, chain, ca", i)
			return def
		}
		var want string
		if json.Unmarshal(item, &want) != nil {
			a.failf("include[%d] must be one of cert, key, chain, ca", i)
			return def
		}
		switch want {
		case "cert", "key", "chain", "ca":
		default:
			a.failf("include does not take %q (cert, key, chain, ca)", want)
			return def
		}
		if slices.Contains(v, want) {
			a.failf("include lists %q twice", want)
			return def
		}
		v = append(v, want)
	}
	return v
}

func mcpWants(include []string, want string) bool {
	for _, v := range include {
		if v == want {
			return true
		}
	}
	return false
}

// mcpLifetime reads the lifetime argument: a positive duration, or zero for the
// configured default. Omitting the member is the only way to ask for the
// default: a blank, a zero, a negative value or a null is refused here, before
// anything is written, because a call that silently took the configured lifetime
// would issue a certificate for longer than its caller meant to ask.
func (a *mcpArgs) lifetime() (time.Duration, bool) {
	raw, ok := a.take("lifetime")
	if !ok {
		return 0, true // omitted: the configured default
	}
	if mcpIsNull(raw) {
		a.failf("lifetime may not be null; omit it to take the configured default")
		return 0, false
	}
	var text string
	if json.Unmarshal(raw, &text) != nil {
		a.failf("lifetime must be a string")
		return 0, false
	}
	if strings.TrimSpace(text) == "" {
		a.failf(`lifetime is empty: omit it for the configured default, or name a duration such as "30d"`)
		return 0, false
	}
	d, err := ca.ParseDuration(text)
	if err != nil {
		a.failf("lifetime: %v", err)
		return 0, false
	}
	if d <= 0 {
		a.failf("lifetime must be positive, e.g. 30d, 2w, 720h")
		return 0, false
	}
	return d, true
}

// ------------------------------------------------------------------ views

func mcpTime(t time.Time) string { return t.UTC().Format(time.RFC3339) }

type mcpCertSummary struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"`
	Status   string   `json:"status"`
	SANs     []string `json:"sans"`
	NotAfter string   `json:"not_after"`
	Expired  bool     `json:"expired"`
}

type mcpCertDetail struct {
	mcpCertSummary
	CN          string `json:"cn"`
	Serial      string `json:"serial"`
	Fingerprint string `json:"fingerprint"`
	IssuedAt    string `json:"issued_at"`
	NotBefore   string `json:"not_before"`
	RevokedAt   string `json:"revoked_at,omitempty"`
	Reason      string `json:"reason,omitempty"`
	ReasonCode  *int   `json:"reason_code,omitempty"`
}

type mcpRootView struct {
	Subject     string `json:"subject"`
	Fingerprint string `json:"fingerprint"`
	Serial      string `json:"serial"`
	NotBefore   string `json:"not_before"`
	NotAfter    string `json:"not_after"`
	Expired     bool   `json:"expired"`
}

type mcpCounts struct {
	Active  int `json:"active"`
	Revoked int `json:"revoked"`
	Total   int `json:"total"`
}

type mcpCRLView struct {
	Number     int64  `json:"number"`
	LastUpdate string `json:"last_update"`
	NextUpdate string `json:"next_update"`
	Revoked    int    `json:"revoked"`
	Stale      bool   `json:"stale"`
	URL        string `json:"url"`
	PEMURL     string `json:"pem_url"`
}

// mcpBundle is the answer of cert_get, cert_issue and cert_renew: the record,
// and only the PEM bodies the call asked for.
type mcpBundle struct {
	Cert     mcpCertDetail `json:"cert"`
	CertPEM  string        `json:"cert_pem,omitempty"`
	KeyPEM   string        `json:"key_pem,omitempty"`
	ChainPEM string        `json:"chain_pem,omitempty"`
	CAPem    string        `json:"ca_pem,omitempty"`
	CRL      *mcpCRLView   `json:"crl,omitempty"`
}

type mcpRevoked struct {
	Cert mcpCertDetail `json:"cert"`
	CRL  mcpCRLView    `json:"crl"`
}

type mcpStatus struct {
	Root             mcpRootView `json:"root"`
	Certs            mcpCounts   `json:"certs"`
	LeafLifetimeDays int         `json:"leaf_lifetime_days"`
	PublicURL        string      `json:"public_url"`
	CAURL            string      `json:"ca_url"`
	CRL              mcpCRLView  `json:"crl"`
}

type mcpArtifact struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	PEM  string `json:"pem"`
}

type mcpList struct {
	Certs      []mcpCertSummary `json:"certs"`
	Total      int              `json:"total"`
	Offset     int              `json:"offset"`
	NextOffset *int             `json:"next_offset,omitempty"`
}

func mcpSummaryOf(r *ca.Record, now time.Time) mcpCertSummary {
	sans := r.SANs
	if sans == nil {
		sans = []string{}
	}
	return mcpCertSummary{
		ID:       r.ID,
		Kind:     string(r.Kind),
		Status:   string(r.Status),
		SANs:     append([]string(nil), sans...),
		NotAfter: mcpTime(r.NotAfter),
		Expired:  now.After(r.NotAfter),
	}
}

func mcpDetailOf(r *ca.Record, now time.Time) mcpCertDetail {
	d := mcpCertDetail{mcpCertSummary: mcpSummaryOf(r, now),
		CN: r.CN, Serial: r.Serial, Fingerprint: r.Fingerprint,
		IssuedAt: mcpTime(r.IssuedAt), NotBefore: mcpTime(r.NotBefore)}
	if r.RevokedAt != nil {
		d.RevokedAt = mcpTime(*r.RevokedAt)
	}
	// A revocation names a reason and a code together: the name is for the
	// reader, the code is the one that went on the CRL, and code 0 is a real
	// reason (unspecified), not an absence.
	if r.Reason != "" || r.ReasonCode != 0 {
		d.Reason = ca.ReasonName(r.ReasonCode)
		code := r.ReasonCode
		d.ReasonCode = &code
	}
	return d
}

func mcpCRLViewOf(info *ca.CRLInfo) mcpCRLView {
	if info == nil {
		return mcpCRLView{}
	}
	return mcpCRLView{
		Number:     info.Number,
		LastUpdate: mcpTime(info.LastUpdate),
		NextUpdate: mcpTime(info.NextUpdate),
		Revoked:    info.Revoked,
		Stale:      info.Stale,
		URL:        info.URL,
		PEMURL:     info.PEMURL,
	}
}

func mcpRootViewOf(info ca.RootInfo) mcpRootView {
	return mcpRootView{
		Subject:     info.Subject,
		Fingerprint: info.Fingerprint,
		Serial:      info.Serial,
		NotBefore:   mcpTime(info.NotBefore),
		NotAfter:    mcpTime(info.NotAfter),
		Expired:     info.Expired,
	}
}

// ------------------------------------------------------------------ errors

// mcpFixedMessages answers each statusFor code with one sentence that says what
// to do. The CA's own text names files, ids and paths; a tool answer carries the
// code and the next step, and nothing else.
var mcpFixedMessages = map[string]string{
	"not_found":          "No certificate with this id. Call cert_list to see the ids the CA knows.",
	"already_exists":     "Choose another ID or call cert_renew to extend the existing certificate.",
	"already_revoked":    "This certificate is already revoked, so the CRL already lists it; nothing changed.",
	"reserved_id":        "This id belongs to the CA itself. Choose another id.",
	"ca_not_initialized": "The CA has no root certificate. Run minissl ca init before calling this tool.",
	"ca_expired":         "The root certificate has expired. Replace it before issuing anything.",
	"forbidden":          "The private key of the CA's own certificate is not served.",
	"invalid_request":    "The CA rejected the request. Check the arguments against the tool's schema.",
}

// mcpToolMessages answers a code with the advice the operation calls for, where
// the answer keyed by the code alone would be wrong. The one that matters is a
// renewal of a revoked certificate: it must not send the agent to cert_unrevoke,
// because renewal re-signs with the private key that is already deployed, and
// taking a certificate off the CRL puts a key that was revoked for a reason back
// in service. The advice there is a replacement issued under a new id, with the
// fresh key cert_issue generates.
var mcpToolMessages = map[string]map[string]string{
	"cert_renew": {
		"already_revoked": "A revoked certificate cannot be renewed: renewal re-signs with the same private key. Issue a replacement under a new id with cert_issue, which generates a fresh key pair.",
	},
	"cert_revoke": {
		"already_revoked": "This certificate is already revoked and the CRL already lists its serial; nothing changed. Call cert_get to see when it was revoked and why.",
	},
	"cert_unrevoke": {
		// Unrevoke of an active certificate is a not_found from the CA, and the
		// certificate is there: what is missing is a revocation.
		"not_found": "No revoked certificate with this id: it is active, so it is not on the CRL, or the id is unknown. Call cert_get to see its status.",
	},
}

// mcpCAError maps a CA error onto one of those fixed answers. The mapping is
// statusFor's, so a tool and the REST endpoint agree on what a failure is
// called; the message is not the CA's, so no path, id or internal text of the
// server reaches a client.
func mcpCAError(err error) mcpOutcome {
	return mcpCAErrorTool("", err)
}

// mcpCAErrorTool is mcpCAError from a named tool, so a code whose advice depends
// on the operation gives the advice for that operation.
func mcpCAErrorTool(tool string, err error) mcpOutcome {
	if errors.Is(err, ca.ErrServerKeyForbidden) {
		return mcpFailf("forbidden", "%s", mcpFixedMessages["forbidden"])
	}
	_, code := statusFor(err)
	message, ok := mcpFixedMessages[code]
	if !ok {
		message = mcpFixedMessages["invalid_request"]
	}
	if byCode, ok := mcpToolMessages[tool]; ok {
		if m, ok := byCode[code]; ok {
			message = m
		}
	}
	return mcpFailf(code, "%s", message)
}

// mcpBadArg refuses an argument the caller can fix.
func mcpBadArg(format string, v ...any) mcpOutcome {
	return mcpFailf("invalid_request", format, v...)
}

// ------------------------------------------------------------------ tools

func mcpCAStatus(s *Server, a *mcpArgs) mcpOutcome {
	if !a.finish() {
		return a.outcome()
	}
	root, err := s.ca.RootInfo()
	if err != nil {
		return mcpCAError(err)
	}
	certs, err := s.ca.List()
	if err != nil {
		return mcpCAError(err)
	}
	info, err := s.ca.CurrentCRLInfo()
	if err != nil {
		return mcpCAError(err)
	}
	counts := mcpCounts{Total: len(certs)}
	for _, c := range certs {
		if c.Status == ca.StatusRevoked {
			counts.Revoked++
		} else {
			counts.Active++
		}
	}
	crl := mcpCRLViewOf(info)
	out := mcpStatus{
		Root:             mcpRootViewOf(root),
		Certs:            counts,
		LeafLifetimeDays: s.ca.Config().LeafLifetimeDays,
		PublicURL:        s.publicURL,
		CAURL:            s.publicURL + "/ca.pem",
		CRL:              crl,
	}
	return mcpOK(out, fmt.Sprintf("CA %s: %d certificate(s), %d active, %d revoked; CRL #%d with %d entry(s)",
		root.Subject, counts.Total, counts.Active, counts.Revoked, crl.Number, crl.Revoked))
}

func mcpArtifactGet(s *Server, a *mcpArgs) mcpOutcome {
	name := a.str("name", true, "")
	if !a.finish("name") {
		return a.outcome()
	}
	switch name {
	case "ca":
		raw, err := s.ca.RootPEM()
		if err != nil {
			return mcpCAError(err)
		}
		url := s.publicURL + "/ca.pem"
		return mcpOK(mcpArtifact{Name: name, URL: url, PEM: string(raw)},
			fmt.Sprintf("Served the root certificate as PEM from %s.", url))
	case "crl":
		raw, err := s.ca.CRLPEM()
		if err != nil {
			return mcpCAError(err)
		}
		url := s.publicURL + "/crl.pem"
		return mcpOK(mcpArtifact{Name: name, URL: url, PEM: string(raw)},
			fmt.Sprintf("Served the revocation list as PEM from %s.", url))
	default:
		return mcpBadArg(`name must be "ca" or "crl"`)
	}
}

func mcpCertList(s *Server, a *mcpArgs) mcpOutcome {
	status := a.str("status", false, "all")
	query := a.str("query", false, "")
	limit := a.intv("limit", 50, 1, 200)
	offset := a.intv("offset", 0, 0, 2147483647)
	if !a.finish("status", "query", "limit", "offset") {
		return a.outcome()
	}
	if status != "all" && status != "active" && status != "revoked" {
		return mcpBadArg(`status must be "all", "active" or "revoked"`)
	}
	certs, err := s.ca.List()
	if err != nil {
		return mcpCAError(err)
	}
	// One clock reading for the whole page: a page whose expired flags come from
	// two instants can call one certificate expired and its neighbour, signed a
	// second later, not.
	now := time.Now()
	needle := strings.ToLower(strings.TrimSpace(query))

	var matched []*ca.Record
	for _, r := range certs {
		switch status {
		case "active":
			if r.Status != ca.StatusActive {
				continue
			}
		case "revoked":
			if r.Status != ca.StatusRevoked {
				continue
			}
		}
		if !mcpMatches(r, needle) {
			continue
		}
		matched = append(matched, r)
	}

	out := mcpList{Total: len(matched), Offset: offset, Certs: []mcpCertSummary{}}
	for i := offset; i < len(matched) && i < offset+limit; i++ {
		out.Certs = append(out.Certs, mcpSummaryOf(matched[i], now))
	}
	if offset+len(out.Certs) < len(matched) {
		next := offset + len(out.Certs)
		out.NextOffset = &next
	}
	return mcpOK(out, fmt.Sprintf("%d of %d certificate(s), from offset %d.",
		len(out.Certs), out.Total, out.Offset))
}

// mcpMatches is the filter: a case-insensitive substring of the id, the common
// name or any single SAN. An empty query matches everything.
func mcpMatches(r *ca.Record, needle string) bool {
	if needle == "" {
		return true
	}
	if strings.Contains(strings.ToLower(r.ID), needle) || strings.Contains(strings.ToLower(r.CN), needle) {
		return true
	}
	for _, san := range r.SANs {
		if strings.Contains(strings.ToLower(san), needle) {
			return true
		}
	}
	return false
}

func mcpCertGet(s *Server, a *mcpArgs) mcpOutcome {
	id := a.str("id", true, "")
	include := a.include("", nil)
	if !a.finish("id", "include") {
		return a.outcome()
	}
	rec, mat, err := s.ca.ReadLeafMaterial(id, ca.LeafMaterialOptions{
		Cert:  mcpWants(include, "cert"),
		Key:   mcpWants(include, "key"),
		Chain: mcpWants(include, "chain"),
	})
	if err != nil {
		return mcpCAError(err)
	}
	out := mcpBundle{Cert: mcpDetailOf(rec, time.Now())}
	if mcpWants(include, "cert") {
		out.CertPEM = string(mat.CertPEM)
	}
	if mcpWants(include, "chain") {
		out.ChainPEM = string(mat.ChainPEM)
	}
	if mcpWants(include, "key") {
		out.KeyPEM = string(mat.KeyPEM)
	}
	if mcpWants(include, "ca") {
		raw, err := s.ca.RootPEM()
		if err != nil {
			return mcpCAError(err)
		}
		out.CAPem = string(raw)
	}
	mcpDropServerKey(&out, rec.ID, rec.Kind)
	return mcpOK(out, fmt.Sprintf("Certificate %s is %s, serial %s, expires %s.",
		rec.ID, out.Cert.Status, rec.Serial, out.Cert.NotAfter))
}

// mcpDropServerKey is the last line of the key guard: a projection that cannot
// carry the CA's own leaf key, whatever reached it. The reader refuses that key
// by id and by kind, and so does the answer.
func mcpDropServerKey(out *mcpBundle, id string, kind ca.Kind) {
	if id == ca.IDServer || kind == ca.KindServer {
		out.KeyPEM = ""
	}
}

func mcpCertIssue(s *Server, a *mcpArgs) mcpOutcome {
	sans := a.strs("sans", true, 1)
	id := a.str("id", false, "")
	cn := a.str("cn", false, "")
	lifetime, ok := a.lifetime()
	include := a.include("", []string{"cert", "chain"})
	if !a.finish("sans", "id", "cn", "lifetime", "include") {
		return a.outcome()
	}
	if a.err != "" {
		return a.outcome()
	}
	if !ok {
		return mcpBadArg("%s", a.err)
	}
	// The root is read before the mutation: a read that fails afterwards would
	// report a failure over a certificate the CA has already signed and stored.
	var rootPEM []byte
	if mcpWants(include, "ca") {
		raw, err := s.ca.RootPEM()
		if err != nil {
			return mcpCAError(err)
		}
		rootPEM = raw
	}
	res, err := s.ca.Issue(ca.IssueRequest{ID: id, CN: cn, SANs: sans, Lifetime: lifetime})
	if err != nil {
		return mcpCAError(err)
	}
	out := mcpBundle{Cert: mcpDetailOf(&res.Record, time.Now())}
	if mcpWants(include, "cert") {
		out.CertPEM = string(res.CertPEM)
	}
	if mcpWants(include, "chain") {
		out.ChainPEM = string(res.ChainPEM)
	}
	if mcpWants(include, "key") {
		out.KeyPEM = string(res.KeyPEM)
	}
	if mcpWants(include, "ca") {
		out.CAPem = string(rootPEM)
	}
	if res.CRL != nil {
		crl := mcpCRLViewOf(res.CRL)
		out.CRL = &crl
	}
	return mcpOK(out, fmt.Sprintf("Issued certificate %s with serial %s, valid until %s.",
		res.Record.ID, res.Record.Serial, out.Cert.NotAfter))
}

func mcpCertRenew(s *Server, a *mcpArgs) mcpOutcome {
	id := a.str("id", true, "")
	lifetime, ok := a.lifetime()
	include := a.include("", []string{"cert", "chain"})
	if !a.finish("id", "lifetime", "include") {
		return a.outcome()
	}
	if a.err != "" {
		return a.outcome()
	}
	if !ok {
		return mcpBadArg("%s", a.err)
	}
	// The record is read first, so that renewing the CA's own leaf with a key
	// selection is refused before the serial moves and the CRL changes: a
	// refusal that arrived after the mutation would report a failure over a
	// renewal the CA has already published.
	rec, _, err := s.ca.ReadLeafMaterial(id, ca.LeafMaterialOptions{})
	if err != nil {
		return mcpCAErrorTool("cert_renew", err)
	}
	if mcpWants(include, "key") && (rec.ID == ca.IDServer || rec.Kind == ca.KindServer) {
		return mcpCAErrorTool("cert_renew", ca.ErrServerKeyForbidden)
	}
	var rootPEM []byte
	if mcpWants(include, "ca") {
		raw, err := s.ca.RootPEM()
		if err != nil {
			return mcpCAErrorTool("cert_renew", err)
		}
		rootPEM = raw
	}
	res, err := s.ca.Renew(id, lifetime)
	if err != nil {
		return mcpCAErrorTool("cert_renew", err)
	}
	out := mcpBundle{Cert: mcpDetailOf(&res.Record, time.Now())}
	if mcpWants(include, "cert") {
		out.CertPEM = string(res.CertPEM)
	}
	if mcpWants(include, "chain") {
		out.ChainPEM = string(res.ChainPEM)
	}
	if mcpWants(include, "key") {
		out.KeyPEM = string(res.KeyPEM)
	}
	if mcpWants(include, "ca") {
		out.CAPem = string(rootPEM)
	}
	if res.CRL != nil {
		crl := mcpCRLViewOf(res.CRL)
		out.CRL = &crl
	}
	mcpDropServerKey(&out, res.Record.ID, res.Record.Kind)
	return mcpOK(out, fmt.Sprintf("Renewed certificate %s: serial %s, valid until %s; the previous serial is on the CRL, superseded.",
		res.Record.ID, res.Record.Serial, out.Cert.NotAfter))
}

func mcpCertRevoke(s *Server, a *mcpArgs) mcpOutcome {
	id := a.str("id", true, "")
	reason := a.str("reason", false, "")
	if !a.finish("id", "reason") {
		return a.outcome()
	}
	rec, info, err := s.ca.Revoke(id, reason)
	if err != nil {
		return mcpCAErrorTool("cert_revoke", err)
	}
	crl := mcpCRLViewOf(info)
	return mcpOK(mcpRevoked{Cert: mcpDetailOf(rec, time.Now()), CRL: crl},
		fmt.Sprintf("Revoked certificate %s (serial %s); CRL #%d now lists %d entry(s).",
			rec.ID, rec.Serial, crl.Number, crl.Revoked))
}

func mcpCertUnrevoke(s *Server, a *mcpArgs) mcpOutcome {
	id := a.str("id", true, "")
	if !a.finish("id") {
		return a.outcome()
	}
	rec, info, err := s.ca.Unrevoke(id)
	if err != nil {
		return mcpCAErrorTool("cert_unrevoke", err)
	}
	crl := mcpCRLViewOf(info)
	return mcpOK(mcpRevoked{Cert: mcpDetailOf(rec, time.Now()), CRL: crl},
		fmt.Sprintf("Certificate %s is off the CRL again; CRL #%d now lists %d entry(s).",
			rec.ID, crl.Number, crl.Revoked))
}

func mcpCRLRefresh(s *Server, a *mcpArgs) mcpOutcome {
	if !a.finish() {
		return a.outcome()
	}
	info, err := s.ca.RefreshCRL()
	if err != nil {
		return mcpCAError(err)
	}
	crl := mcpCRLViewOf(info)
	return mcpOK(map[string]any{"crl": crl},
		fmt.Sprintf("Regenerated the CRL: number %d, %d entry(s), next update %s.",
			crl.Number, crl.Revoked, crl.NextUpdate))
}

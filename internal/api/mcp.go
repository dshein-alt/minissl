package api

// The MCP endpoint: POST /v1/mcp, the Model Context Protocol over Streamable
// HTTP.
//
// One endpoint, the same bearer token as the rest of /v1, and the same CA
// underneath. Two wire revisions are served side by side: the per-request
// metadata form of 2026-07-28, where every POST carries its own protocol
// version and capabilities, and the initialize-era form of 2025-11-25, where a
// client shakes hands first. A client from either era gets a protocol it
// recognises, and the server keeps no state between two POSTs.
//
// Tools only, and synchronously: no sessions, no SSE, no resources, no prompts,
// no subscriptions, no background jobs. The endpoint answers a request with one
// JSON object, and the answer is built in full before the first header is
// committed, so a failure mid-serialization can still be reported as a protocol
// error rather than as a truncated 200.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// The two revisions this endpoint serves, newest first: the order
// server/discover advertises them in, and the order of a fallback probe.
const (
	mcpRevModern = "2026-07-28"
	mcpRevLegacy = "2025-11-25"
)

var mcpVersions = []string{mcpRevModern, mcpRevLegacy}

// JSON-RPC and protocol error codes. -32020 and -32022 are allocated by the
// specification; -32600 to -32603 and -32700 are JSON-RPC's own.
const (
	mcpCodeParse     = -32700
	mcpCodeInvalid   = -32600
	mcpCodeNoMethod  = -32601
	mcpCodeBadParams = -32602
	mcpCodeInternal  = -32603
	mcpCodeHeader    = -32020
	mcpCodeVersion   = -32022
)

// _meta keys of the modern revision.
const (
	metaVersion      = "io.modelcontextprotocol/protocolVersion"
	metaClientInfo   = "io.modelcontextprotocol/clientInfo"
	metaCapabilities = "io.modelcontextprotocol/clientCapabilities"
	metaServerInfo   = "io.modelcontextprotocol/serverInfo"
)

// mcpMaxDepth bounds the nesting of a request body. A tool takes a flat object;
// the depth is a limit on a hostile document, not on a useful one.
const mcpMaxDepth = 32

// ------------------------------------------------------------------ endpoint

// mcpGuard wraps the endpoint with the two checks that outrank everything else:
// Cache-Control on every answer, and the Origin check that stops a DNS-rebinding
// browser. A rejected origin is refused before the method and the token are
// considered, because the request that has to be stopped is exactly the one a
// logged-in browser can sign with a token the user already holds.
func (s *Server) mcpGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !s.originAllowed(r) {
			writeErr(w, http.StatusForbidden, "invalid_origin",
				"the Origin header is not an origin of this server")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// handleMCP serves exactly one JSON-RPC message per POST.
func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	// Recognisably modern traffic is decided from the headers, before the body
	// is read: it chooses the shape of an error reply to a message that never
	// parsed.
	modern := mcpModernHints(r)

	contentTypes := r.Header.Values("Content-Type")
	if len(contentTypes) != 1 || !mcpIsJSON(contentTypes[0]) {
		writeErr(w, http.StatusUnsupportedMediaType, "unsupported_media_type",
			"the MCP endpoint takes a JSON body: send one Content-Type: application/json header")
		return
	}
	if enc := strings.TrimSpace(mcpHeader(r, "Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
		writeErr(w, http.StatusUnsupportedMediaType, "unsupported_media_type",
			"the MCP endpoint reads an uncompressed body: send Content-Encoding: identity")
		return
	}
	if !mcpAcceptAllowsJSON(mcpHeader(r, "Accept")) {
		writeErr(w, http.StatusNotAcceptable, "not_acceptable",
			"the MCP endpoint answers with application/json: send an Accept that permits it")
		return
	}

	// The whole body is read under a hard cap, so an overflow is an answer and
	// not a truncated document that a decoder would happily accept a prefix of.
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var over *http.MaxBytesError
		if errors.As(err, &over) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request_too_large",
				"the request body is larger than %d bytes", maxBody)
			return
		}
		s.mcpFail(w, r, nil, mcpErr{Code: mcpCodeParse, Message: "Parse error", status: http.StatusBadRequest}, modern)
		return
	}

	env, perr := mcpParseEnvelope(raw)
	if perr != nil {
		s.mcpFail(w, r, perr.id, perr.body, modern)
		return
	}
	if mcpClassify(r, env) {
		s.mcpModern(w, r, env)
		return
	}
	s.mcpLegacy(w, r, env)
}

// originAllowed answers the Origin check. An absent header is a client with no
// origin to declare (a native MCP client, curl, a server-to-server call) and is
// allowed; a present one has to be an origin of this server itself.
//
// Two sources make an origin this server's own: the public URL the operator
// configured, which is the answer behind a reverse proxy, and — when the
// connection really is local — the loopback name and port the request arrived
// on. Host, Forwarded and X-Forwarded-* are never consulted: a request can put
// anything in them, and the whole point of the check is to refuse a request that
// lies about where it was aimed.
func (s *Server) originAllowed(r *http.Request) bool {
	values := r.Header.Values("Origin")
	if len(values) == 0 {
		return true
	}
	// One header, one origin: a repeated header or a comma-joined list is a
	// request that names more than one origin, and only one of them can be
	// this server's.
	if len(values) != 1 {
		return false
	}
	got, ok := mcpOrigin(values[0])
	if !ok {
		return false
	}
	for _, want := range s.allowedOrigins(r) {
		if got == want {
			return true
		}
	}
	return false
}

// allowedOrigins is the set an Origin has to be in: the configured public origin
// and, for a request that arrived on a loopback address, the local names of the
// port it arrived on.
func (s *Server) allowedOrigins(r *http.Request) []string {
	var out []string
	// The operator's own URL is read for its origin, not validated as a header:
	// a public_url of https://ca.example/pki is a server mounted behind a path
	// prefix, and the browser at https://ca.example has to be allowed to reach it.
	if o, ok := mcpPublicOrigin(s.publicURL); ok {
		out = append(out, o)
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if ta, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok && ta.IP.IsLoopback() {
		// The listener's own address, which the net/http server puts in the
		// context: not the Host header, which the client chose.
		for _, host := range []string{"localhost", "127.0.0.1", "::1", ta.IP.String()} {
			if o, ok := mcpOrigin(scheme + "://" + mcpHostPort(host, ":"+strconv.Itoa(ta.Port))); ok {
				out = append(out, o)
			}
		}
	}
	return out
}

// mcpOrigin normalises an origin a client sent: lower-case scheme and host, a
// canonical IP literal, no default port. It refuses anything that is not a bare
// http(s) origin — the literal "null", an empty value, a comma-joined list, user
// info, a path (including the bare "/"), a query, a fragment, an IPv6 zone, an
// invalid host, and a port that is empty, not a number, or outside 1-65535.
func mcpOrigin(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" || strings.ContainsAny(raw, ",@?#") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	return mcpOriginOf(u, true)
}

// mcpPublicOrigin is the origin of the configured public URL. It is read for its
// origin and nothing else: the URL is the operator's, it may name the path the
// server is mounted behind (https://ca.example/pki), and refusing such a value
// would silently drop the one origin a deployment behind a proxy depends on.
func mcpPublicOrigin(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	return mcpOriginOf(u, false)
}

// mcpOriginOf is the origin of a parsed URL: lower-case scheme and host, a
// canonical IP literal, no default port. strict is true for a value a client
// sent, where a path, a query, a fragment or user info is a claim about an
// origin that is not one; for the operator's own URL those parts are the mount
// point, and the origin is all that is taken.
func mcpOriginOf(u *url.URL, strict bool) (string, bool) {
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	if u.User != nil || u.Opaque != "" {
		return "", false
	}
	if strict && (u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "") {
		return "", false
	}
	host := u.Host
	if host == "" || strings.Contains(host, "%") {
		return "", false // no host, or an IPv6 zone: a zone is not part of an origin
	}
	port := ""
	if h, p, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = h
		n, err := strconv.Atoi(p)
		if p == "" || err != nil || n < 1 || n > 65535 {
			return "", false
		}
		defaultPort := 80
		if scheme == "https" {
			defaultPort = 443
		}
		if n != defaultPort {
			port = ":" + strconv.Itoa(n)
		}
	}
	host = strings.ToLower(host)
	// An IPv6 literal arrives bracketed when there is no port to separate it
	// from, and bare when SplitHostPort took the port: the brackets are not part
	// of the host, and leaving them in spells an origin no client can name.
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String() // the canonical spelling of a literal, so ::1 and 0:0:0:0:0:0:0:1 agree
	}
	if host == "" {
		return "", false
	}
	return scheme + "://" + mcpHostPort(host, port), true
}

// mcpHostPort writes a host the way an origin does: an IPv6 literal in brackets.
// port is "" or ":NNNN".
func mcpHostPort(host, port string) string {
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return host + port
}

// ------------------------------------------------------------------ envelope

// mcpEnvelope is one validated JSON-RPC request or notification. The id stays
// raw JSON, so a numeric id keeps the digits the client sent.
type mcpEnvelope struct {
	id        json.RawMessage
	hasID     bool
	method    string
	hasParams bool
	params    map[string]json.RawMessage
	hasMeta   bool
	meta      map[string]json.RawMessage
}

// mcpFailure is a protocol error with the HTTP status it is answered with.
type mcpFailure struct {
	id   json.RawMessage
	body mcpErr
}

func mcpEnvelopeFail(id json.RawMessage, code int, status int, message string) *mcpFailure {
	return &mcpFailure{id: id, body: mcpErr{Code: code, Message: message, status: status}}
}

// mcpParseEnvelope decodes one JSON-RPC message with the checks the protocol
// asks for and the ones a server needs: one value, one object, the exact
// protocol field names, no duplicate member at any depth, no client response,
// and an id that is a string or a decimal integer.
func mcpParseEnvelope(raw []byte) (*mcpEnvelope, *mcpFailure) {
	const badRequest = http.StatusBadRequest
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, mcpEnvelopeFail(nil, mcpCodeParse, badRequest, "Parse error: empty body")
	}
	if !utf8.Valid(raw) {
		return nil, mcpEnvelopeFail(nil, mcpCodeParse, badRequest, "Parse error: the body is not UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, mcpEnvelopeFail(nil, mcpCodeParse, badRequest, "Parse error: malformed JSON")
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		// A batch, an array, a bare value: the protocol carries one message per
		// POST, and a batch has no id this server could answer to.
		return nil, mcpEnvelopeFail(nil, mcpCodeInvalid, badRequest,
			"Invalid request: expected one JSON-RPC object")
	}

	env := &mcpEnvelope{}
	seen := map[string]bool{}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return nil, mcpEnvelopeFail(env.id, mcpCodeParse, badRequest, "Parse error: malformed JSON")
		}
		name, ok := key.(string)
		if !ok {
			return nil, mcpEnvelopeFail(env.id, mcpCodeParse, badRequest, "Parse error: malformed JSON")
		}
		if seen[name] {
			return nil, mcpEnvelopeFail(env.id, mcpCodeInvalid, badRequest,
				"Invalid request: duplicate member "+name)
		}
		seen[name] = true
		switch name {
		case "jsonrpc":
			v, perr := mcpDecodeString(dec, env.id, "jsonrpc")
			if perr != nil {
				return nil, perr
			}
			if v != "2.0" {
				return nil, mcpEnvelopeFail(env.id, mcpCodeInvalid, badRequest,
					`Invalid request: jsonrpc must be "2.0"`)
			}
		case "id":
			var v json.RawMessage
			if err := dec.Decode(&v); err != nil {
				return nil, mcpEnvelopeFail(env.id, mcpCodeParse, badRequest, "Parse error: malformed JSON")
			}
			if !mcpValidID(v) {
				return nil, mcpEnvelopeFail(nil, mcpCodeInvalid, badRequest,
					"Invalid request: the id must be a string or an integer")
			}
			env.id, env.hasID = v, true
		case "method":
			v, perr := mcpDecodeString(dec, env.id, "method")
			if perr != nil {
				return nil, perr
			}
			env.method = v
		case "params":
			// The value is taken as the bytes between the two stream offsets, so
			// that the same bytes can be walked for a duplicate member at any
			// depth and then decoded: a decoder consumes a value once, and a
			// message is refused or dispatched whole.
			start := dec.InputOffset()
			var v json.RawMessage
			if err := dec.Decode(&v); err != nil {
				return nil, mcpEnvelopeFail(env.id, mcpCodeParse, badRequest, "Parse error: malformed JSON")
			}
			// The stream sits between the key and the value, so the span starts
			// at the separator between them.
			span := bytes.TrimLeft(raw[start:dec.InputOffset()], " \t\r\n:")
			if len(span) == 0 || span[0] != '{' {
				// null, a string, an array: params is an object or absent, and a
				// null is not an empty object.
				return nil, mcpEnvelopeFail(env.id, mcpCodeInvalid, badRequest,
					"Invalid request: params must be an object")
			}
			if err := mcpCheckValue(span); err != nil {
				return nil, mcpEnvelopeFail(env.id, mcpCodeInvalid, badRequest, err.Error())
			}
			var members map[string]json.RawMessage
			if err := json.Unmarshal(v, &members); err != nil {
				return nil, mcpEnvelopeFail(env.id, mcpCodeInvalid, badRequest,
					"Invalid request: params must be an object")
			}
			env.params, env.hasParams = members, true
			if meta, ok := members["_meta"]; ok {
				var m map[string]json.RawMessage
				if err := json.Unmarshal(meta, &m); err == nil {
					env.meta, env.hasMeta = m, true
				}
			}
		default:
			// Includes a client response (result, error) and every field the
			// envelope does not define. Protocol field names are case-sensitive,
			// so "Method" lands here as well.
			return nil, mcpEnvelopeFail(env.id, mcpCodeInvalid, badRequest,
				"Invalid request: unexpected field "+name)
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, mcpEnvelopeFail(env.id, mcpCodeParse, badRequest, "Parse error: malformed JSON")
	}
	if dec.More() {
		return nil, mcpEnvelopeFail(env.id, mcpCodeParse, badRequest, "Parse error: trailing data after the message")
	}
	if !seen["jsonrpc"] {
		return nil, mcpEnvelopeFail(env.id, mcpCodeInvalid, badRequest,
			`Invalid request: jsonrpc must be "2.0"`)
	}
	if env.method == "" {
		return nil, mcpEnvelopeFail(env.id, mcpCodeInvalid, badRequest,
			"Invalid request: method must be a non-empty string")
	}
	return env, nil
}

// mcpDecodeString reads one string field of the envelope. A body that stops
// mid-value is a parse error; a value that is not a string is an invalid
// request, which is a different thing and gets a different code.
func mcpDecodeString(dec *json.Decoder, id json.RawMessage, name string) (string, *mcpFailure) {
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return "", mcpEnvelopeFail(id, mcpCodeParse, http.StatusBadRequest, "Parse error: malformed JSON")
	}
	if s := bytes.TrimSpace(raw); len(s) == 0 || s[0] != '"' {
		return "", mcpEnvelopeFail(id, mcpCodeInvalid, http.StatusBadRequest,
			"Invalid request: "+name+" must be a string")
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", mcpEnvelopeFail(id, mcpCodeParse, http.StatusBadRequest, "Parse error: malformed JSON")
	}
	return v, nil
}

// mcpCheckValue walks one JSON value for the members it must not carry.
func mcpCheckValue(raw []byte) error {
	return mcpScanValue(json.NewDecoder(bytes.NewReader(raw)), 0)
}

// mcpScanValue consumes one value of the stream, rejecting a duplicate member
// name at any depth and a document nested deeper than the limit.
func mcpScanValue(dec *json.Decoder, depth int) error {
	if depth > mcpMaxDepth {
		return errors.New("Invalid request: the body is nested too deeply")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("Parse error: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			k, err := dec.Token()
			if err != nil {
				return fmt.Errorf("Parse error: %w", err)
			}
			name, ok := k.(string)
			if !ok {
				return errors.New("Invalid request: malformed JSON")
			}
			if seen[name] {
				return fmt.Errorf("Invalid request: duplicate member %q", name)
			}
			seen[name] = true
			if err := mcpScanValue(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := mcpScanValue(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("Invalid request: malformed JSON")
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("Parse error: %w", err)
	}
	return nil
}

// mcpValidID reports a JSON-RPC id: a string, or an integer in decimal notation.
// null, a fraction, an exponent, a boolean, an array and an object are not ids,
// and MCP forbids null in particular.
func mcpValidID(raw json.RawMessage) bool {
	s := string(bytes.TrimSpace(raw))
	if s == "" {
		return false
	}
	if s[0] == '"' {
		var v string
		return json.Unmarshal(raw, &v) == nil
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

// ------------------------------------------------------------------ revision

// mcpModernHints reports traffic that can only be modern, from the headers
// alone: the mirrored metadata headers, or a version header naming a revision
// from the per-request era. Presence counts, including an explicit empty value.
func mcpModernHints(r *http.Request) bool {
	for _, h := range []string{"Mcp-Method", "Mcp-Name"} {
		if len(r.Header.Values(h)) > 0 {
			return true
		}
	}
	for _, v := range r.Header.Values("Mcp-Protocol-Version") {
		if mcpVersionAtLeast(v, mcpRevModern) {
			return true
		}
	}
	return false
}

// mcpVersionAtLeast compares two YYYY-MM-DD revisions.
func mcpVersionAtLeast(v, min string) bool {
	if !mcpIsVersion(v) {
		return false
	}
	// The revisions are fixed-width dates, so the ordering of the strings is the
	// ordering of the days.
	return v >= min
}

func mcpIsVersion(v string) bool {
	if len(v) != len("2026-07-28") {
		return false
	}
	for i, c := range v {
		switch i {
		case 4, 7:
			if c != '-' {
				return false
			}
		default:
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// mcpClassify picks the revision of a validated envelope. The modern markers are
// the headers, the discovery method, and the per-request metadata in the body;
// anything else is handled as legacy, which is the revision that predates all
// three.
func mcpClassify(r *http.Request, env *mcpEnvelope) bool {
	if env.method == "server/discover" {
		return true
	}
	if mcpModernHints(r) {
		return true
	}
	if !env.hasMeta {
		return false
	}
	for _, k := range []string{metaVersion, metaCapabilities, metaClientInfo} {
		if _, ok := env.meta[k]; ok {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ modern

func (s *Server) mcpModern(w http.ResponseWriter, r *http.Request, env *mcpEnvelope) {
	if !env.hasID {
		// This revision defines no client-to-server notification over Streamable
		// HTTP: closing the response is the cancellation signal, and there is
		// nothing to accept. A notification POST is a bad request with no body.
		s.mcpWrite(w, http.StatusBadRequest, nil)
		return
	}

	vers := r.Header.Values("Mcp-Protocol-Version")
	methods := r.Header.Values("Mcp-Method")
	if len(vers) != 1 || len(methods) != 1 {
		s.mcpFail(w, r, env.id, mcpErr{Code: mcpCodeHeader, status: http.StatusBadRequest, Message: "exactly one MCP-Protocol-Version header and one Mcp-Method header are required"}, true)
		return
	}

	bodyVersion, ok := mcpMetaString(env.meta, metaVersion)
	if !ok || bodyVersion == "" {
		s.mcpBadParams(w, r, env, true, "params._meta "+metaVersion+" must be a non-empty string")
		return
	}
	if _, ok := mcpMetaObject(env.meta, metaCapabilities); !ok {
		s.mcpBadParams(w, r, env, true, "params._meta "+metaCapabilities+" must be an object")
		return
	}
	if _, present := env.meta[metaClientInfo]; present {
		info, ok := mcpMetaObject(env.meta, metaClientInfo)
		if !ok {
			s.mcpBadParams(w, r, env, true, "params._meta "+metaClientInfo+" must be an object")
			return
		}
		var name, version string
		if raw, ok := info["name"]; ok {
			_ = json.Unmarshal(raw, &name)
		}
		if raw, ok := info["version"]; ok {
			_ = json.Unmarshal(raw, &version)
		}
		if name == "" || version == "" {
			s.mcpBadParams(w, r, env, true,
				"params._meta "+metaClientInfo+" needs a non-empty name and version")
			return
		}
	}

	if vers[0] != bodyVersion {
		s.mcpFail(w, r, env.id, mcpErr{Code: mcpCodeHeader, status: http.StatusBadRequest, Message: "Header mismatch: MCP-Protocol-Version does not match the body"}, true)
		return
	}
	if bodyVersion == mcpRevLegacy {
		// 2025-11-25 shakes hands with initialize; it has no per-request
		// envelope to carry.
		s.mcpBadParams(w, r, env, true,
			"protocol version "+mcpRevLegacy+" uses the initialize envelope, not per-request metadata")
		return
	}
	if bodyVersion != mcpRevModern {
		s.mcpFail(w, r, env.id, mcpErr{
			Code: mcpCodeVersion, status: http.StatusBadRequest,
			Message: "Unsupported protocol version",
			Data:    map[string]any{"supported": mcpVersions, "requested": bodyVersion},
		}, true)
		return
	}
	if methods[0] != env.method {
		s.mcpFail(w, r, env.id, mcpErr{Code: mcpCodeHeader, status: http.StatusBadRequest, Message: "Header mismatch: Mcp-Method does not match the body"}, true)
		return
	}

	// The mirrored name: the body is the authority, and the header has to agree
	// with it, so that a gateway routing on the name and this server acting on
	// the name cannot be told different things.
	if mirrored, isMirrored := mcpMirroredField(env); isMirrored {
		if mirrored == "" {
			s.mcpBadParams(w, r, env, true, "params.name must be a non-empty string")
			return
		}
		names := r.Header.Values("Mcp-Name")
		if len(names) != 1 {
			s.mcpFail(w, r, env.id, mcpErr{Code: mcpCodeHeader, status: http.StatusBadRequest, Message: "Header mismatch: exactly one Mcp-Name header is required for this method"}, true)
			return
		}
		want, ok := mcpDecodeSentinel(names[0])
		if !ok {
			s.mcpFail(w, r, env.id, mcpErr{Code: mcpCodeHeader, status: http.StatusBadRequest, Message: "Header mismatch: Mcp-Name is malformed"}, true)
			return
		}
		if want != mirrored {
			s.mcpFail(w, r, env.id, mcpErr{Code: mcpCodeHeader, status: http.StatusBadRequest, Message: "Header mismatch: Mcp-Name does not match the body"}, true)
			return
		}
	}

	switch env.method {
	case "server/discover":
		if !mcpOnlyMeta(env) {
			s.mcpBadParams(w, r, env, true, "server/discover takes only _meta")
			return
		}
		s.mcpResult(w, r, env.id, map[string]any{
			"supportedVersions": mcpVersions,
			"capabilities":      map[string]any{"tools": map[string]any{}},
		}, true)
	case "tools/list":
		if !mcpListParams(env) {
			s.mcpBadParams(w, r, env, true, "tools/list takes only _meta; the server issues no cursor")
			return
		}
		s.mcpResult(w, r, env.id, map[string]any{"tools": s.mcpToolList()}, true)
	case "tools/call":
		s.mcpCall(w, r, env, true)
	default:
		// A modern server distinguishes "no such method" from "no such endpoint"
		// by the status: 404 with -32601 is this endpoint, refusing a method.
		s.mcpFail(w, r, env.id, mcpErr{Code: mcpCodeNoMethod, status: http.StatusNotFound, Message: "Method not found: " + env.method}, true)
	}
}

// mcpMirroredField returns the body field the Mcp-Name header mirrors for this
// method, and whether the method mirrors a name at all. An empty string with
// true means the field is present and not a usable name.
func mcpMirroredField(env *mcpEnvelope) (string, bool) {
	var key string
	switch env.method {
	case "tools/call", "prompts/get":
		key = "name"
	case "resources/read":
		key = "uri"
	default:
		return "", false
	}
	raw, ok := env.params[key]
	if !ok {
		return "", true
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", true
	}
	return v, true
}

// mcpDecodeSentinel reads an Mcp-Name header, which a client may carry as
// =?base64?{base64}?= when the name is not plain ASCII.
func mcpDecodeSentinel(v string) (string, bool) {
	const (
		prefix = "=?base64?"
		suffix = "?="
	)
	if strings.HasPrefix(v, prefix) && strings.HasSuffix(v, suffix) && len(v) >= len(prefix)+len(suffix) {
		raw, err := base64.StdEncoding.DecodeString(v[len(prefix) : len(v)-len(suffix)])
		if err != nil {
			return "", false
		}
		return string(raw), true
	}
	// A plain value has to be printable ASCII to be a header value at all.
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] == 0x7f {
			return "", false
		}
	}
	return v, true
}

// ------------------------------------------------------------------ legacy

func (s *Server) mcpLegacy(w http.ResponseWriter, r *http.Request, env *mcpEnvelope) {
	vers := r.Header.Values("Mcp-Protocol-Version")
	if env.method == "initialize" {
		// The handshake is the one legacy request that may arrive with no
		// version header at all: a client of the era sends it bare.
		if len(vers) > 1 || (len(vers) == 1 && vers[0] != mcpRevLegacy) {
			s.mcpLegacyVersion(w, r, env)
			return
		}
		if !env.hasID {
			s.mcpWrite(w, http.StatusBadRequest, nil)
			return
		}
		if !mcpInitializeParams(env) {
			s.mcpBadParams(w, r, env, false,
				"initialize needs params.protocolVersion, params.capabilities and params.clientInfo{name,version}")
			return
		}
		// The counteroffer: this server speaks 2025-11-25 and says so even when
		// the client proposed something else, which is how the era negotiates.
		s.mcpResult(w, r, env.id, map[string]any{
			"protocolVersion": mcpRevLegacy,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      s.mcpIdentity(),
		}, false)
		return
	}

	// Every POST after the handshake names the revision it is speaking. The one
	// exception is the handshake notification with no header at all: a client
	// sends it before it has settled on the header, it asks for no result, and
	// refusing it would break a handshake that is unambiguously 2025-11-25. A
	// header that is present has to name this revision and name it once: a client
	// that declares 2026-07-28, or two revisions at once, is not speaking legacy
	// and is not answered as though it were.
	if len(vers) == 0 && env.method == "notifications/initialized" && !env.hasID {
		// The handshake notification: accepted, and answered with no body.
	} else if len(vers) != 1 || vers[0] != mcpRevLegacy {
		s.mcpLegacyVersion(w, r, env)
		return
	}

	switch env.method {
	case "notifications/initialized":
		if env.hasID {
			s.mcpNoMethod(w, r, env, false)
			return
		}
		if !mcpOnlyMeta(env) {
			s.mcpWrite(w, http.StatusBadRequest, nil)
			return
		}
		s.mcpWrite(w, http.StatusAccepted, nil)
	case "ping":
		if !env.hasID {
			s.mcpWrite(w, http.StatusBadRequest, nil)
			return
		}
		if !mcpOnlyMeta(env) {
			s.mcpBadParams(w, r, env, false, "ping takes only _meta")
			return
		}
		s.mcpResult(w, r, env.id, map[string]any{}, false)
	case "tools/list":
		if !env.hasID {
			s.mcpWrite(w, http.StatusBadRequest, nil)
			return
		}
		if !mcpListParams(env) {
			s.mcpBadParams(w, r, env, false, "tools/list takes only _meta; the server issues no cursor")
			return
		}
		s.mcpResult(w, r, env.id, map[string]any{"tools": s.mcpToolList()}, false)
	case "tools/call":
		if !env.hasID {
			s.mcpWrite(w, http.StatusBadRequest, nil)
			return
		}
		s.mcpCall(w, r, env, false)
	default:
		if env.hasID {
			s.mcpNoMethod(w, r, env, false)
			return
		}
		// A notification this server has no use for: refused, with no body to
		// answer to.
		s.mcpWrite(w, http.StatusBadRequest, nil)
	}
}

func (s *Server) mcpLegacyVersion(w http.ResponseWriter, r *http.Request, env *mcpEnvelope) {
	e := mcpErr{Code: mcpCodeBadParams, status: http.StatusBadRequest, Message: "the MCP-Protocol-Version header must name " + mcpRevLegacy}
	if !env.hasID {
		// Nothing to answer to: the status stands on its own.
		s.mcpWrite(w, http.StatusBadRequest, nil)
		return
	}
	s.mcpFail(w, r, env.id, e, false)
}

func (s *Server) mcpNoMethod(w http.ResponseWriter, r *http.Request, env *mcpEnvelope, modern bool) {
	status := http.StatusOK
	if modern {
		status = http.StatusNotFound
	}
	s.mcpFail(w, r, env.id, mcpErr{Code: mcpCodeNoMethod, status: status, Message: "Method not found: " + env.method}, modern)
}

func mcpInitializeParams(env *mcpEnvelope) bool {
	if !env.hasParams {
		return false
	}
	var pv string
	if raw, ok := env.params["protocolVersion"]; ok {
		if json.Unmarshal(raw, &pv) != nil || pv == "" {
			return false
		}
	} else {
		return false
	}
	if !mcpIsObject(env.params["capabilities"]) {
		return false
	}
	if raw, present := env.params["_meta"]; present && !mcpIsObject(raw) {
		return false
	}
	raw, ok := env.params["clientInfo"]
	if !ok {
		return false
	}
	var info struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(raw, &info) != nil {
		return false
	}
	return info.Name != "" && info.Version != ""
}

// mcpOnlyMeta accepts absent params, or an object whose only member is an object
// _meta.
func mcpOnlyMeta(env *mcpEnvelope) bool {
	if !env.hasParams {
		return true
	}
	for k, raw := range env.params {
		if k != "_meta" || !mcpIsObject(raw) {
			return false
		}
	}
	return true
}

// mcpListParams is mcpOnlyMeta plus the cursor a client may send: this server
// issues none, so a cursor is a parameter it cannot honour.
func mcpListParams(env *mcpEnvelope) bool {
	if !env.hasParams {
		return true
	}
	if _, ok := env.params["cursor"]; ok {
		return false
	}
	return mcpOnlyMeta(env)
}

// ------------------------------------------------------------------ dispatch

// mcpCall runs one tools/call. The order is the one the protocol asks for: the
// envelope first (a protocol error, which a model cannot fix), then the tool
// lookup, then the rate limit, then the arguments (an execution error, which it
// can). Nothing runs before the last check has passed.
func (s *Server) mcpCall(w http.ResponseWriter, r *http.Request, env *mcpEnvelope, modern bool) {
	if !env.hasParams {
		s.mcpBadParams(w, r, env, modern, "tools/call needs params.name")
		return
	}
	for _, k := range []string{"task", "inputResponses", "requestState"} {
		if _, ok := env.params[k]; ok {
			s.mcpBadParams(w, r, env, modern, "tools/call does not take "+k)
			return
		}
	}
	var name string
	if raw, ok := env.params["name"]; ok {
		if json.Unmarshal(raw, &name) != nil || name == "" {
			s.mcpBadParams(w, r, env, modern, "params.name must be a non-empty string")
			return
		}
	} else {
		s.mcpBadParams(w, r, env, modern, "params.name is required")
		return
	}
	argsRaw, hasArgs := env.params["arguments"]
	if hasArgs && !mcpIsObject(argsRaw) {
		// A present arguments that is not an object — null included — is a
		// malformed call, not a call with no arguments.
		s.mcpBadParams(w, r, env, modern, "params.arguments must be an object")
		return
	}
	if raw, present := env.params["_meta"]; present && !mcpIsObject(raw) {
		s.mcpBadParams(w, r, env, modern, "params._meta must be an object")
		return
	}
	for k := range env.params {
		switch k {
		case "name", "arguments", "_meta":
		default:
			s.mcpBadParams(w, r, env, modern, "tools/call does not take "+k)
			return
		}
	}

	tool := s.mcpToolByName(name)
	if tool == nil {
		s.mcpFail(w, r, env.id, mcpErr{
			Code: mcpCodeBadParams, status: mcpStatusLegacy(!modern, http.StatusBadRequest),
			Message: "Unknown tool: " + name,
		}, modern)
		return
	}
	if !s.mcpTokens.allow(s.mcpNow()) {
		w.Header().Set("Retry-After", "1")
		writeErr(w, http.StatusTooManyRequests, "rate_limited",
			"the MCP endpoint takes %d tool calls per second; wait a moment and retry", mcpRefillPerSec)
		return
	}

	out := tool.run(s, newMCPArgs(argsRaw))
	result := map[string]any{
		"content": []map[string]any{{"type": "text", "text": out.line()}},
		"isError": out.isError(),
	}
	if !out.isError() {
		result["structuredContent"] = out.structured
	}
	s.mcpResult(w, r, env.id, result, modern)
}

// mcpStatusLegacy is the status of a protocol error: the modern revision reports
// a protocol failure with its HTTP status, the legacy one reports it inside a
// 200, because that revision has no mapping from a JSON-RPC error to a status.
func mcpStatusLegacy(legacy bool, modern int) int {
	if legacy {
		return http.StatusOK
	}
	return modern
}

func (s *Server) mcpBadParams(w http.ResponseWriter, r *http.Request, env *mcpEnvelope, modern bool, message string) {
	s.mcpFail(w, r, env.id, mcpErr{
		Code: mcpCodeBadParams, status: mcpStatusLegacy(!modern, http.StatusBadRequest),
		Message: message,
	}, modern)
}

// ------------------------------------------------------------------ replies

// mcpErr is a JSON-RPC error, with the HTTP status it is answered with and the
// optional data the specification attaches to it.
type mcpErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
	status  int
}

type mcpReply struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *mcpErr         `json:"error,omitempty"`
}

// mcpResult answers a request with a result. The modern revision labels every
// result with its type and its server identity, so a client can tell a complete
// answer from an input-required one, and can tell who answered, without any
// prior connection state to remember.
func (s *Server) mcpResult(w http.ResponseWriter, r *http.Request, id json.RawMessage, payload map[string]any, modern bool) {
	var result any = payload
	if modern {
		full := map[string]any{
			"resultType": "complete",
			"_meta":      map[string]any{metaServerInfo: s.mcpIdentity()},
		}
		for k, v := range payload {
			full[k] = v
		}
		result = full
	}
	body, err := json.Marshal(mcpReply{JSONRPC: "2.0", ID: mcpReplyID(id, modern), Result: result})
	if err != nil {
		s.mcpFail(w, r, id, mcpErr{Code: mcpCodeInternal, Message: "Internal error", status: http.StatusInternalServerError}, modern)
		return
	}
	s.mcpWrite(w, http.StatusOK, body)
}

func (s *Server) mcpFail(w http.ResponseWriter, r *http.Request, id json.RawMessage, e mcpErr, modern bool) {
	if e.status == 0 {
		e.status = http.StatusBadRequest
	}
	body, err := json.Marshal(mcpReply{JSONRPC: "2.0", ID: mcpReplyID(id, modern), Error: &e})
	if err != nil {
		body = []byte(`{"jsonrpc":"2.0","error":{"code":-32603,"message":"Internal error"}}`)
		s.mcpWrite(w, http.StatusInternalServerError, body)
		return
	}
	s.mcpWrite(w, e.status, body)
}

// mcpReplyID is the id of a reply: the request's, when there is one. A modern
// server omits the id of a message it could not read, because the revision
// forbids null; a legacy reply carries the null JSON-RPC asks for.
func mcpReplyID(id json.RawMessage, modern bool) json.RawMessage {
	if len(id) > 0 {
		return id
	}
	if modern {
		return nil
	}
	return json.RawMessage("null")
}

// mcpWrite commits the response. The body is built before this is called, so
// the status and the headers are known; an empty body carries no content type.
func (s *Server) mcpWrite(w http.ResponseWriter, status int, body []byte) {
	if len(body) == 0 {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// mcpIdentity is the server's self-reported name and version. It is display
// data, not a credential: the specification says a client must not decide
// anything with it.
func (s *Server) mcpIdentity() map[string]any {
	return map[string]any{"name": "minissl", "version": buildVersion()}
}

// ------------------------------------------------------------------ helpers

func mcpMetaString(meta map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := meta[key]
	if !ok {
		return "", false
	}
	var v string
	if json.Unmarshal(raw, &v) != nil {
		return "", false
	}
	return v, true
}

// mcpMetaObject reads a metadata member that has to be an object. null decodes
// into a nil map without complaint and is not one: the metadata this endpoint
// reads names a set of capabilities, and a null is a malformed value, not an
// empty one.
func mcpMetaObject(meta map[string]json.RawMessage, key string) (map[string]json.RawMessage, bool) {
	raw, ok := meta[key]
	if !ok {
		return nil, false
	}
	if !mcpIsObject(raw) {
		return nil, false
	}
	var v map[string]json.RawMessage
	if json.Unmarshal(raw, &v) != nil {
		return nil, false
	}
	return v, true
}

// mcpIsObject reports an object literal. null decodes into a nil map without
// complaint, and it is not an object: an arguments member that is present has to
// be one, which is what makes a null arguments a malformed call rather than an
// empty one.
func mcpIsObject(raw json.RawMessage) bool {
	s := bytes.TrimSpace(raw)
	return len(s) > 0 && s[0] == '{'
}

// mcpHeader combines the field lines of a list-valued HTTP header in order.
func mcpHeader(r *http.Request, name string) string {
	return strings.Join(r.Header.Values(name), ",")
}

// mcpIsJSON accepts application/json with an optional UTF-8 charset.
func mcpIsJSON(ct string) bool {
	media, params, err := mime.ParseMediaType(ct)
	if err != nil || media != "application/json" {
		return false
	}
	charset, present := params["charset"]
	return !present || strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "utf8")
}

// mcpAcceptAllowsJSON reads an Accept header the way HTTP says to: the most
// specific media range wins, and a q of zero excludes the range it is on. An
// absent header is a client that asks for nothing in particular.
func mcpAcceptAllowsJSON(h string) bool {
	if strings.TrimSpace(h) == "" {
		return true
	}
	// The ranges that cover application/json, ranked by specificity: the most
	// specific one decides, and a q of zero on it excludes the type even when a
	// broader range further along would have taken it. "text/html,
	// application/json;q=0" says no to JSON, and "*/*, application/json;q=0"
	// says no to JSON in particular.
	best, bestQ := -1, 0.0
	for _, part := range strings.Split(h, ",") {
		media, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		media = strings.ToLower(strings.TrimSpace(media))
		spec := 0
		switch media {
		case "application/json":
			spec = 3
		case "application/*":
			spec = 2
		case "*/*":
			spec = 1
		default:
			continue // a range that does not cover application/json
		}
		q := 1.0
		for _, p := range strings.Split(params, ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(p), "=")
			if strings.EqualFold(strings.TrimSpace(k), "q") {
				if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
					q = f
				}
			}
		}
		if spec > best {
			best, bestQ = spec, q
		}
	}
	return best > 0 && bestQ > 0
}

// ------------------------------------------------------------------ rate limit

const (
	mcpBurst        = 20
	mcpRefillPerSec = 10
)

// mcpBucket is the token bucket in front of tools/call: a burst of 20 calls,
// refilled at 10 a second. It belongs to the Server, so the two listeners share
// it: behind them is one CA, one credential and one disk, and the limit is about
// that work, not about which socket it arrived on.
type mcpBucket struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
}

func newMCPBucket(at time.Time) *mcpBucket {
	return &mcpBucket{tokens: mcpBurst, last: at}
}

// allow spends one token at time t and reports whether the call may proceed.
// The clock is an argument, so the refill is checked by a test that names two
// instants, not by a test that sleeps.
func (b *mcpBucket) allow(t time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if d := t.Sub(b.last).Seconds(); d > 0 {
		b.tokens += d * mcpRefillPerSec
		if b.tokens > mcpBurst {
			b.tokens = mcpBurst
		}
		b.last = t
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// available reports the tokens on hand, for the tests that watch the bucket
// drain and refill.
func (b *mcpBucket) available() float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tokens
}

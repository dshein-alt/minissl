package api

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"minissl/internal/ca"
)

// certView is the JSON view of one certificate record.
type certView struct {
	*ca.Record
	Expired bool `json:"expired"`
}

func viewOf(r *ca.Record) certView {
	return certView{Record: r, Expired: time.Now().After(r.NotAfter)}
}

type issueRequest struct {
	ID           string   `json:"id"`
	CN           string   `json:"cn"`
	SANs         []string `json:"sans"`
	SAN          []string `json:"san"`
	LifetimeDays int      `json:"lifetime_days"`
	Lifetime     string   `json:"lifetime"`
}

type revokeRequest struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

type renewRequest struct {
	LifetimeDays int    `json:"lifetime_days"`
	Lifetime     string `json:"lifetime"`
}

// issueResponse carries the new certificate and its key: the caller of POST
// /v1/certs is the client that owns the key pair.
type issueResponse struct {
	certView
	CertPEM  string      `json:"cert_pem"`
	KeyPEM   string      `json:"key_pem"`
	ChainPEM string      `json:"chain_pem"`
	CAPem    string      `json:"ca_pem"`
	CRL      *ca.CRLInfo `json:"crl,omitempty"`
}

// ---------------------------------------------------------------- public

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"name":    "minissl",
		"version": buildVersion(),
		"public": []string{
			"GET  /ca.pem    root CA certificate, PEM (install this on clients)",
			"GET  /crl.der   certificate revocation list, DER (the CRL Distribution Point of a leaf)",
			"GET  /crl.pem   certificate revocation list, PEM",
			"GET  /healthz   liveness",
		},
		"authenticated": []string{
			"GET    /v1                  this index",
			"GET    /v1/ca               root certificate summary",
			"GET    /v1/certs            list certificates",
			"POST   /v1/certs            issue a certificate",
			"GET    /v1/certs/{id}       certificate detail (?include=cert,chain,key)",
			"DELETE /v1/certs/{id}       revoke a certificate (?reason=keyCompromise)",
			"POST   /v1/certs/{id}/renew renew a certificate",
			"POST   /v1/revoke           revoke by body {id, reason}",
			"POST   /v1/unrevoke         remove a certificate from the CRL",
			"GET    /v1/crl              CRL summary",
			"POST   /v1/crl/refresh      regenerate the CRL",
			"POST   /v1/mcp              MCP endpoint (Streamable HTTP, tools): 2026-07-28 and 2025-11-25",
		},
		"auth": "Authorization: Bearer <token>",
		"ui":   s.uiIndex(),
	})
}

// uiIndex points at the browser interface, when it is enabled: a client that
// reads the index should find the human door as well as the machine one.
func (s *Server) uiIndex() any {
	if s.web == nil {
		return "disabled"
	}
	return map[string]any{
		"path":  "/", // the interface holds the root; this index is on /v1
		"login": "POST /login with form field token=<api token>",
		"auth":  "the same bearer token, as a form or an Authorization header",
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	root, err := s.ca.RootInfo()
	if err != nil {
		fail(w, err)
		return
	}
	info, _ := s.ca.CurrentCRLInfo()
	out := map[string]any{
		"status":  "ok",
		"time":    time.Now().UTC().Format(time.RFC3339),
		"version": buildVersion(),
		"ca":      root.Subject,
		"uptime":  time.Since(s.startedAt).Truncate(time.Second).String(),
	}
	if info != nil {
		out["crl_number"] = info.Number
		out["crl_next_update"] = info.NextUpdate
		out["crl_stale"] = info.Stale
	}
	writeJSON(w, http.StatusOK, out)
}

// handleCAPem serves the root certificate for distribution and installation.
// It is public on purpose: a CA certificate is public data, and the whole
// point of this endpoint is that a new machine installs the root with one curl.
func (s *Server) handleCAPem(w http.ResponseWriter, r *http.Request) {
	raw, err := s.ca.RootPEM()
	if err != nil {
		fail(w, err)
		return
	}
	// The ETag is the root fingerprint: a client that already holds this root
	// gets a 304 and skips the download.
	if root, err := s.ca.RootInfo(); err == nil {
		etag := `"` + strings.ToLower(strings.ReplaceAll(root.Fingerprint, ":", "")) + `"`
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Content-Disposition", `attachment; filename="ca.pem"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// handleCRLPEM serves the current CRL in PEM form.
func (s *Server) handleCRLPEM(w http.ResponseWriter, r *http.Request) {
	raw, err := s.ca.CRLPEM()
	if err != nil {
		fail(w, err)
		return
	}
	s.crlETag(w)
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "public, max-age=60")
	w.Header().Set("Content-Disposition", `attachment; filename="crl.pem"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// handleCRLDER serves the CRL in DER form, the encoding a CRL Distribution
// Point in a certificate points at.
func (s *Server) handleCRLDER(w http.ResponseWriter, r *http.Request) {
	raw, err := s.ca.CRLDER()
	if err != nil {
		fail(w, err)
		return
	}
	s.crlETag(w)
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", "public, max-age=60")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// crlETag lets a client cache the list under its CRL number: a new CRL is a
// new ETag, so a revocation is visible as soon as it is published.
func (s *Server) crlETag(w http.ResponseWriter) {
	info, err := s.ca.CurrentCRLInfo()
	if err != nil {
		return
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d/%s", info.Number, info.LastUpdate)))
	w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:8])+`"`)
}

// ---------------------------------------------------------------- /v1/ca

func (s *Server) handleCAInfo(w http.ResponseWriter, r *http.Request) {
	root, err := s.ca.RootInfo()
	if err != nil {
		fail(w, err)
		return
	}
	info, err := s.ca.CurrentCRLInfo()
	if err != nil {
		fail(w, err)
		return
	}
	certs, err := s.ca.List()
	if err != nil {
		fail(w, err)
		return
	}
	active, revoked := 0, 0
	for _, c := range certs {
		if c.Status == ca.StatusRevoked {
			revoked++
		} else {
			active++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"root":       root,
		"crl":        info,
		"certs":      map[string]int{"active": active, "revoked": revoked, "total": len(certs)},
		"public_url": s.publicURL,
		// crl_url is the CRL Distribution Point the certificates advertise, so it
		// is the DER one: RFC 5280 §4.2.1.13 wants DER at an HTTP point. The PEM
		// copy is named next to it for the clients that want to read the list.
		"crl_url":     s.publicURL + "/" + ca.FileCRLDER,
		"crl_pem_url": s.publicURL + "/" + ca.FileCRLPEM,
		"config":      s.ca.Config(),
	})
}

// ---------------------------------------------------------------- /v1/certs

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	certs, err := s.ca.List()
	if err != nil {
		fail(w, err)
		return
	}
	views := make([]certView, 0, len(certs))
	for _, c := range certs {
		views = append(views, viewOf(c))
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(views), "certs": views})
}

func (s *Server) handleIssue(w http.ResponseWriter, r *http.Request) {
	var req issueRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "%v", err)
		return
	}
	sans := append(append([]string(nil), req.SANs...), req.SAN...)
	if len(sans) == 0 {
		writeErr(w, http.StatusBadRequest, "invalid_request", "sans is required, e.g. {\"sans\":[\"dns:api.local\",\"ip:127.0.0.1\"]}")
		return
	}
	lifetime, err := parseLifetime(req.Lifetime, req.LifetimeDays)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "%v", err)
		return
	}
	res, err := s.ca.Issue(ca.IssueRequest{ID: req.ID, CN: req.CN, SANs: sans, Lifetime: lifetime})
	if err != nil {
		fail(w, err)
		return
	}
	caPEM, _ := s.ca.RootPEM()
	writeJSON(w, http.StatusCreated, issueResponse{
		certView: viewOf(&res.Record),
		CertPEM:  string(res.CertPEM),
		KeyPEM:   string(res.KeyPEM),
		ChainPEM: string(res.ChainPEM),
		CAPem:    string(caPEM),
		CRL:      res.CRL,
	})
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, err := s.ca.Get(id)
	if err != nil {
		fail(w, err)
		return
	}
	out := map[string]any{"cert": viewOf(rec)}
	for _, want := range splitQuery(r.URL.Query().Get("include")) {
		keyPEM, certPEM, chainPEM, err := s.ca.Bundle(id)
		if err != nil {
			fail(w, err)
			return
		}
		switch want {
		case "cert":
			out["cert_pem"] = string(certPEM)
		case "chain":
			out["chain_pem"] = string(chainPEM)
		case "key":
			if rec.Kind == ca.KindServer {
				// CA-side key material: the API refuses the CA's own TLS leaf key
				// exactly as the interface does, so the guarantee in the README
				// holds for both. The root key has no route at all.
				writeErr(w, http.StatusForbidden, "forbidden", "the private key of the CA's own certificate is not served")
				return
			}
			out["key_pem"] = string(keyPEM)
		case "ca":
			caPEM, err := s.ca.RootPEM()
			if err != nil {
				fail(w, err)
				return
			}
			out["ca_pem"] = string(caPEM)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	rec, info, err := s.ca.Revoke(id, r.URL.Query().Get("reason"))
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cert": viewOf(rec), "crl": info})
}

// handleRevokeBody is the POST alias of DELETE /v1/certs/{id}: revoking from a
// one-line curl is common enough to be worth the duplicate.
func (s *Server) handleRevokeBody(w http.ResponseWriter, r *http.Request) {
	var req revokeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "%v", err)
		return
	}
	if strings.TrimSpace(req.ID) == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", `id is required, e.g. {"id":"api.local","reason":"keyCompromise"}`)
		return
	}
	rec, info, err := s.ca.Revoke(req.ID, req.Reason)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cert": viewOf(rec), "crl": info})
}

func (s *Server) handleUnrevoke(w http.ResponseWriter, r *http.Request) {
	var req revokeRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "%v", err)
		return
	}
	if strings.TrimSpace(req.ID) == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", `id is required, e.g. {"id":"api.local"}`)
		return
	}
	rec, info, err := s.ca.Unrevoke(req.ID)
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cert": viewOf(rec), "crl": info})
}

func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req renewRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "%v", err)
		return
	}
	lifetime, err := parseLifetime(req.Lifetime, req.LifetimeDays)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "%v", err)
		return
	}
	res, err := s.ca.Renew(id, lifetime)
	if err != nil {
		fail(w, err)
		return
	}
	keyPEM := res.KeyPEM
	if res.Record.Kind == ca.KindServer {
		keyPEM = nil // the CA's own leaf key is not served, see handleGet
	}
	caPEM, _ := s.ca.RootPEM()
	writeJSON(w, http.StatusOK, issueResponse{
		certView: viewOf(&res.Record),
		CertPEM:  string(res.CertPEM),
		KeyPEM:   string(keyPEM),
		ChainPEM: string(res.ChainPEM),
		CAPem:    string(caPEM),
		CRL:      res.CRL,
	})
}

// ---------------------------------------------------------------- /v1/crl

func (s *Server) handleCRLInfo(w http.ResponseWriter, r *http.Request) {
	info, err := s.ca.CurrentCRLInfo()
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"crl": info, "revoked": s.revokedSerials()})
}

func (s *Server) handleCRLRefresh(w http.ResponseWriter, r *http.Request) {
	info, err := s.ca.RefreshCRL()
	if err != nil {
		fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"crl": info, "revoked": s.revokedSerials()})
}

// revokedSerials renders the CRL entries for the API responses.
func (s *Server) revokedSerials() []map[string]any {
	rl, err := s.ca.ParseCRL()
	if err != nil {
		return nil
	}
	out := make([]map[string]any, 0, len(rl.RevokedCertificateEntries))
	for _, e := range rl.RevokedCertificateEntries {
		code := e.ReasonCode
		out = append(out, map[string]any{
			"serial":    strings.ToUpper(e.SerialNumber.Text(16)),
			"at":        e.RevocationTime,
			"reason":    ca.ReasonName(code),
			"reason_id": code,
		})
	}
	return out
}

// ---------------------------------------------------------------- helpers

// parseLifetime accepts "lifetime" ("825d", "720h", bare number = days) or the
// integer "lifetime_days", the latter being friendlier in JSON.
func parseLifetime(text string, days int) (time.Duration, error) {
	if strings.TrimSpace(text) != "" {
		return ca.ParseDuration(text)
	}
	if days > 0 {
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return 0, nil
}

func splitQuery(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(strings.ToLower(p)); p != "" {
			out = append(out, p)
		}
	}
	return out
}

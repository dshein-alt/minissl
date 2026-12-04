package web

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/subtle"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"minissl/internal/ca"
)

// revokeReasons are the RFC 5280 reasons a leaf can be revoked for;
// removeFromCRL is what unrevoking reports, so it is not offered here.
var revokeReasons = []string{
	"unspecified", "keyCompromise", "caCompromise", "affiliationChanged",
	"superseded", "cessationOfOperation", "certificateHold",
	"privilegeWithdrawn", "aaCompromise",
}

// apiEndpoints is the API surface, listed on the status page: the interface is
// a view of the API, not a second implementation of it.
var apiEndpoints = []string{
	"GET    /ca.pem",
	"GET    /crl.pem",
	"GET    /crl.der",
	"GET    /healthz",
	"GET    /v1",
	"GET    /v1/ca",
	"GET    /v1/certs",
	"POST   /v1/certs",
	"GET    /v1/certs/{id}",
	"DELETE /v1/certs/{id}",
	"POST   /v1/certs/{id}/renew",
	"POST   /v1/revoke",
	"POST   /v1/unrevoke",
	"GET    /v1/crl",
	"POST   /v1/crl/refresh",
}

// ---------------------------------------------------------------- login

func (h *Handler) handleLoginForm(w http.ResponseWriter, r *http.Request) {
	h.renderLogin(w, r, http.StatusOK, "")
}

// handleLogin accepts the bearer token from a form and answers with a session
// cookie: the same credential the API takes in a header.
func (h *Handler) handleLogin(w http.ResponseWriter, r *http.Request) {
	limitBody(w, r)
	want := h.wantedToken()
	if want == "" {
		h.render(w, r, http.StatusServiceUnavailable, "login", pageData{
			Title: "Log in",
			Err:   "This server has no API token, so it refuses to sign anything. Set one with `minissl token` and restart.",
		})
		return
	}
	got := r.PostFormValue("token")
	if !equalToken(got, want) {
		// Slow the guesser down a little and say nothing about why: the same
		// answer for "no such token" and "wrong token".
		time.Sleep(250 * time.Millisecond)
		h.log.Warn("web login rejected", "remote", r.RemoteAddr)
		h.renderLogin(w, r, http.StatusUnauthorized, "That is not the API token.")
		return
	}
	s := newSession(h.signingKey(want))
	h.setCookie(w, r, s)
	h.log.Info("web login", "remote", r.RemoteAddr)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (h *Handler) handleLogout(w http.ResponseWriter, r *http.Request, _ *session) {
	h.clearCookie(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (h *Handler) renderLogin(w http.ResponseWriter, r *http.Request, status int, msg string) {
	h.render(w, r, status, "login", pageData{Title: "Log in", Err: msg})
}

func equalToken(got, want string) bool {
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// ---------------------------------------------------------------- overview

type overviewData struct {
	Root      ca.RootInfo
	CRL       *ca.CRLInfo
	Active    int
	Revoked   int
	Total     int
	Expiring  int
	Expired   int
	Server    *certRow
	PublicURL string
	Version   string
	Uptime    string
	AuthState string
}

func (h *Handler) handleOverview(w http.ResponseWriter, r *http.Request, s *session) {
	root, err := h.ca.RootInfo()
	if err != nil {
		h.fail(w, r, s, err)
		return
	}
	info, err := h.ca.CurrentCRLInfo()
	if err != nil {
		h.fail(w, r, s, err)
		return
	}
	recs, err := h.ca.List()
	if err != nil {
		h.fail(w, r, s, err)
		return
	}
	d := overviewData{Root: root, CRL: info, Total: len(recs), Version: h.opts.Version,
		Uptime:    time.Since(h.start).Truncate(time.Second).String(),
		AuthState: h.authState(), PublicURL: h.opts.PublicURL}
	var server *certRow
	for _, rec := range recs {
		switch rec.Status {
		case ca.StatusRevoked:
			d.Revoked++
		default:
			d.Active++
			if rec.Expired(time.Now()) {
				d.Expired++
			} else if time.Until(rec.NotAfter) < 30*24*time.Hour {
				d.Expiring++
			}
		}
		if rec.Kind == ca.KindServer {
			row := rowOf(rec)
			server = &row
		}
	}
	d.Server = server
	h.render(w, r, http.StatusOK, "overview", h.page2(s, "Overview", d))
}

// ---------------------------------------------------------------- root CA

type caPageData struct {
	Info     ca.RootInfo
	PEM      string
	Issuer   string
	SigAlg   string
	PubKey   string
	KeyUsage string
	Path     string
	Names    string
	Days     string
}

func (h *Handler) handleCA(w http.ResponseWriter, r *http.Request, s *session) {
	info, err := h.ca.RootInfo()
	if err != nil {
		h.fail(w, r, s, err)
		return
	}
	raw, err := h.ca.RootPEM()
	if err != nil {
		h.fail(w, r, s, err)
		return
	}
	d := caPageData{Info: info, PEM: string(raw), Days: fmtDays(info.NotAfter)}
	if crt, err := h.ca.Root(); err == nil {
		d.Issuer = crt.Issuer.String()
		d.SigAlg = crt.SignatureAlgorithm.String()
		d.PubKey = publicKeyString(crt)
		d.KeyUsage = keyUsageString(crt.KeyUsage)
		d.Names = strings.Join(crt.DNSNames, ", ")
		d.Path = info.Path
	}
	h.render(w, r, http.StatusOK, "ca", h.page2(s, "Root CA", d))
}

// ---------------------------------------------------------------- certificates

type certsData struct {
	Rows     []certRow
	Active   int
	Revoked  int
	Total    int
	Expiring int
	Expired  int
}

func (h *Handler) handleCerts(w http.ResponseWriter, r *http.Request, s *session) {
	recs, err := h.ca.List()
	if err != nil {
		h.fail(w, r, s, err)
		return
	}
	rows := rowsOf(recs)
	d := certsData{Rows: rows, Total: len(rows)}
	for _, row := range rows {
		switch row.Status {
		case ca.StatusRevoked:
			d.Revoked++
		default:
			d.Active++
			if row.Expired {
				d.Expired++
			} else if row.Expiring {
				d.Expiring++
			}
		}
	}
	h.render(w, r, http.StatusOK, "certs", h.page2(s, "Certificates", d))
}

type certPageData struct {
	Row      certRow
	KeyPEM   string
	CertPEM  string
	ChainPEM string
	CAPem    string
	Reasons  []string
	Files    []fileLink
}

// fileLink is one downloadable PEM file of a certificate.
type fileLink struct {
	Name string
	Href string
	Note string
}

// filesOf lists the PEM files of one certificate. The CA's own leaf is CA-side
// material, so it offers its certificate and the chain and never a private key:
// the keys this interface serves are the keys of the clients that asked for a
// certificate. The root key is not on this list at all and is never served.
func filesOf(rec *ca.Record) []fileLink {
	base := Prefix + "/certs/" + url.PathEscape(rec.ID) + "/file/"
	files := []fileLink{
		{Name: "cert.pem", Href: base + "cert.pem", Note: "the leaf certificate"},
	}
	if rec.Kind != ca.KindServer {
		files = append(files, fileLink{Name: "key.pem", Href: base + "key.pem", Note: "its private key"})
	}
	files = append(files,
		fileLink{Name: "chain.pem", Href: base + "chain.pem", Note: "leaf + root, one file"},
		fileLink{Name: "ca.pem", Href: base + "ca.pem", Note: "the root certificate"})
	return files
}

func (h *Handler) handleCert(w http.ResponseWriter, r *http.Request, s *session) {
	rec, err := h.ca.Get(r.PathValue("id"))
	if err != nil {
		h.fail(w, r, s, err)
		return
	}
	h.renderCert(w, r, s, rec.ID, "")
}

// renderCert draws one certificate page with a flash line: the mutation
// handlers re-render the page in place, so no state travels through a redirect.
func (h *Handler) renderCert(w http.ResponseWriter, r *http.Request, s *session, id, msg string) {
	h.certPage(w, r, s, id, msg, "", http.StatusOK)
}

// renderCertFailed redraws the page of a certificate after the CA refused the
// mutation, with the status the API gives the same refusal and the CA's own
// message on the page: the caller sees why nothing changed, on the page it is
// standing on.
func (h *Handler) renderCertFailed(w http.ResponseWriter, r *http.Request, s *session, id string, cause error) {
	status, _ := statusFor(cause)
	h.certPage(w, r, s, id, "", cause.Error(), status)
}

func (h *Handler) certPage(w http.ResponseWriter, r *http.Request, s *session, id, msg, errMsg string, status int) {
	rec, err := h.ca.Get(id)
	if err != nil {
		h.fail(w, r, s, err)
		return
	}
	d := certPageData{Row: rowOf(rec), Reasons: revokeReasons, Files: filesOf(rec)}
	if keyPEM, certPEM, chainPEM, err := h.ca.Bundle(rec.ID); err == nil {
		d.CertPEM, d.ChainPEM = string(certPEM), string(chainPEM)
		if rec.Kind != ca.KindServer {
			d.KeyPEM = string(keyPEM) // the CA's own key stays on the server
		}
	}
	if caPEM, err := h.ca.RootPEM(); err == nil {
		d.CAPem = string(caPEM)
	}
	pd := h.page2(s, rec.ID, d)
	if msg != "" {
		pd = pd.withMsg(msg)
	}
	if errMsg != "" {
		pd = pd.withErr(errMsg)
	}
	h.render(w, r, status, "cert", pd)
}

// ---------------------------------------------------------------- issue

type issueFormData struct {
	Form     issueForm
	Lifetime int
	Reasons  []string
}

type issueForm struct {
	ID       string
	CN       string
	SANs     string
	Lifetime string
}

func (h *Handler) handleIssueForm(w http.ResponseWriter, r *http.Request, s *session) {
	d := issueFormData{Lifetime: h.ca.Config().LeafLifetimeDays, Reasons: revokeReasons}
	h.render(w, r, http.StatusOK, "issue", h.page2(s, "Issue a certificate", d))
}

// handleIssue is POST /certs: the same call as POST /v1/certs, and the key
// is shown once, here, as the API shows it.
func (h *Handler) handleIssue(w http.ResponseWriter, r *http.Request, s *session) {
	limitBody(w, r)
	form := issueForm{
		ID:       strings.TrimSpace(r.PostFormValue("id")),
		CN:       strings.TrimSpace(r.PostFormValue("cn")),
		SANs:     r.PostFormValue("sans"),
		Lifetime: strings.TrimSpace(r.PostFormValue("lifetime")),
	}
	sans := splitLines(form.SANs)
	if len(sans) == 0 {
		h.renderIssueError(w, r, s, form, "Give at least one subject alternative name: dns:api.local, ip:127.0.0.1, one per line.")
		return
	}
	lifetime, err := h.lifetime(form.Lifetime)
	if err != nil {
		h.renderIssueError(w, r, s, form, fmt.Sprintf("%v", err))
		return
	}
	res, err := h.ca.Issue(ca.IssueRequest{ID: form.ID, CN: form.CN, SANs: sans, Lifetime: lifetime})
	if err != nil {
		h.renderIssueError(w, r, s, form, fmt.Sprintf("%v", err))
		return
	}
	h.log.Info("web issued a certificate", "id", res.ID, "remote", r.RemoteAddr)
	h.renderResult(w, r, s, "Certificate issued", res,
		"The key pair was generated here. Download the files now: this is the only page that shows the key without a reload.")
}

func (h *Handler) renderIssueError(w http.ResponseWriter, r *http.Request, s *session, form issueForm, msg string) {
	d := issueFormData{Form: form, Lifetime: h.ca.Config().LeafLifetimeDays, Reasons: revokeReasons}
	h.render(w, r, http.StatusBadRequest, "issue",
		h.page2(s, "Issue a certificate", d).withErr(msg))
}

// resultData is the page after an issue or a renew: the record, and the PEM
// files the API returns in the same answer.
type resultData struct {
	Title    string
	Note     string
	Row      certRow
	KeyPEM   string
	CertPEM  string
	ChainPEM string
	CAPem    string
	Files    []fileLink
}

func (h *Handler) renderResult(w http.ResponseWriter, r *http.Request, s *session, title string, res *ca.IssueResult, note string) {
	d := resultData{
		Title:    title,
		Note:     note,
		Row:      rowOf(&res.Record),
		CertPEM:  string(res.CertPEM),
		ChainPEM: string(res.ChainPEM),
		Files:    filesOf(&res.Record),
	}
	if res.Kind != ca.KindServer {
		d.KeyPEM = string(res.KeyPEM) // renewing the CA's own leaf shows no key
	}
	if caPEM, err := h.ca.RootPEM(); err == nil {
		d.CAPem = string(caPEM)
	}
	h.render(w, r, http.StatusOK, "result", h.page2(s, title, d))
}

// ---------------------------------------------------------------- renew

func (h *Handler) handleRenew(w http.ResponseWriter, r *http.Request, s *session) {
	limitBody(w, r)
	id := r.PathValue("id")
	lifetime, err := h.lifetime(strings.TrimSpace(r.PostFormValue("lifetime")))
	if err != nil {
		h.renderCertFailed(w, r, s, id, err)
		return
	}
	res, err := h.ca.Renew(id, lifetime)
	if err != nil {
		h.renderCertFailed(w, r, s, id, err)
		return
	}
	h.log.Info("web renewed a certificate", "id", res.ID, "remote", r.RemoteAddr)
	h.renderResult(w, r, s, "Certificate renewed", res,
		"The old serial is on the CRL with reason superseded; the key pair is the one the client already holds.")
}

// ---------------------------------------------------------------- revoke

func (h *Handler) handleRevoke(w http.ResponseWriter, r *http.Request, s *session) {
	limitBody(w, r)
	id := r.PathValue("id")
	rec, info, err := h.ca.Revoke(id, r.PostFormValue("reason"))
	if err != nil {
		h.renderCertFailed(w, r, s, id, err)
		return
	}
	h.log.Info("web revoked a certificate", "id", rec.ID, "reason", rec.Reason, "remote", r.RemoteAddr)
	h.renderCert(w, r, s, rec.ID,
		fmt.Sprintf("Revoked for %s. CRL #%d now lists %s.", rec.Reason, info.Number, count(info.Revoked, "entry", "entries")))
}

func (h *Handler) handleUnrevoke(w http.ResponseWriter, r *http.Request, s *session) {
	limitBody(w, r)
	id := r.PathValue("id")
	rec, info, err := h.ca.Unrevoke(id)
	if err != nil {
		h.renderCertFailed(w, r, s, id, err)
		return
	}
	h.log.Info("web unrevoked a certificate", "id", rec.ID, "remote", r.RemoteAddr)
	h.renderCert(w, r, s, rec.ID,
		fmt.Sprintf("Removed from the CRL. CRL #%d now lists %s.", info.Number, count(info.Revoked, "entry", "entries")))
}

// ---------------------------------------------------------------- downloads

// handleFile serves one PEM file of a certificate. The names are a fixed set:
// a request cannot name a file, only pick one of these four.
func (h *Handler) handleFile(w http.ResponseWriter, r *http.Request, s *session) {
	id, name := r.PathValue("id"), r.PathValue("name")
	var raw []byte
	var err error
	switch name {
	case "ca.pem":
		raw, err = h.ca.RootPEM()
	case "key.pem", "cert.pem", "chain.pem":
		rec, rerr := h.ca.Get(id)
		if rerr != nil {
			err = rerr
			break
		}
		if name == "key.pem" && rec.Kind == ca.KindServer {
			h.renderError(w, r, s, http.StatusForbidden,
				"The private key of the CA's own certificate is not served. The interface offers the root certificate and the public chains; a root key never leaves the state directory (`minissl ca key` prints it, on the machine that holds it).")
			return
		}
		keyPEM, certPEM, chainPEM, berr := h.ca.Bundle(id)
		if berr != nil {
			err = berr
			break
		}
		raw = map[string][]byte{"key.pem": keyPEM, "cert.pem": certPEM, "chain.pem": chainPEM}[name]
	default:
		h.renderError(w, r, s, http.StatusBadRequest,
			fmt.Sprintf("unknown file %q: the interface serves cert.pem, key.pem, chain.pem and ca.pem", name))
		return
	}
	if err != nil {
		h.fail(w, r, s, err)
		return
	}
	if raw == nil {
		h.renderError(w, r, s, http.StatusNotFound, fmt.Sprintf("%s: nothing stored", name))
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// ---------------------------------------------------------------- CRL

type crlData struct {
	Info    *ca.CRLInfo
	Entries []crlEntry
	Active  int
	// ParseErr says the list on disk could not be read. An unreadable CRL is
	// reported as such: rendering it as an empty list would tell the reader that
	// nothing is revoked on the strength of a file that failed to parse.
	ParseErr string
}

type crlEntry struct {
	Serial string
	At     time.Time
	Reason string
	ID     string
	Href   string // the page of that certificate, empty for an unknown serial
}

func (h *Handler) handleCRL(w http.ResponseWriter, r *http.Request, s *session) {
	h.renderCRL(w, r, s, "")
}

func (h *Handler) handleCRLRefresh(w http.ResponseWriter, r *http.Request, s *session) {
	info, err := h.ca.RefreshCRL()
	if err != nil {
		h.fail(w, r, s, err)
		return
	}
	h.log.Info("web refreshed the CRL", "number", info.Number, "remote", r.RemoteAddr)
	h.renderCRL(w, r, s, fmt.Sprintf("CRL #%d regenerated at %s.", info.Number, fmtTime(info.LastUpdate)))
}

func (h *Handler) renderCRL(w http.ResponseWriter, r *http.Request, s *session, msg string) {
	info, err := h.ca.CurrentCRLInfo()
	if err != nil {
		h.fail(w, r, s, err)
		return
	}
	d := crlData{Info: info}
	if rl, err := h.ca.ParseCRL(); err != nil {
		d.ParseErr = fmt.Sprintf("The CRL on disk could not be read: %v. Its revocations are not listed below.", err)
		h.log.Warn("CRL parse failed", "err", err)
	} else {
		// Map serials back to ids where the database knows them, so the list is
		// readable: a bare serial number means nothing to a human.
		bySerial := map[string]string{}
		if recs, err := h.ca.List(); err == nil {
			for _, rec := range recs {
				bySerial[rec.Serial] = rec.ID
			}
		}
		for _, e := range rl.RevokedCertificateEntries {
			serial := strings.ToUpper(e.SerialNumber.Text(16))
			d.Entries = append(d.Entries, crlEntry{
				Serial: serial,
				At:     e.RevocationTime,
				Reason: ca.ReasonName(e.ReasonCode),
				ID:     bySerial[serial],
				Href:   certHref(bySerial[serial]),
			})
		}
	}
	d.Active = len(d.Entries)
	page := h.page2(s, "Revocation list", d)
	if d.ParseErr != "" {
		page = page.withErr(d.ParseErr) // the flash above the list, not a silent empty table
	}
	h.render(w, r, http.StatusOK, "crl", page.withMsg(msg))
}

// ---------------------------------------------------------------- status

type statusData struct {
	Version   string
	Uptime    string
	HTTPAddr  string
	HTTPSAddr string
	PublicURL string
	AuthState string
	StateDir  string
	Root      ca.RootInfo
	CRL       *ca.CRLInfo
	Config    map[string]any
	API       []string
}

func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request, s *session) {
	root, err := h.ca.RootInfo()
	if err != nil {
		h.fail(w, r, s, err)
		return
	}
	info, _ := h.ca.CurrentCRLInfo()
	cfg := h.ca.Config() // the token is redacted by the ca package
	d := statusData{
		Version:   h.opts.Version,
		Uptime:    time.Since(h.start).Truncate(time.Second).String(),
		HTTPAddr:  h.opts.HTTPAddr,
		HTTPSAddr: h.opts.HTTPSAddr,
		PublicURL: h.opts.PublicURL,
		AuthState: h.authState(),
		StateDir:  h.ca.Dir,
		Root:      root,
		CRL:       info,
		API:       apiEndpoints,
		Config: map[string]any{
			"root_cn":               cfg.RootCN,
			"public_url":            cfg.PublicURL,
			"http_addr":             cfg.HTTPAddr,
			"https_addr":            cfg.HTTPSAddr,
			"root_lifetime_days":    cfg.RootLifetimeDays,
			"leaf_lifetime_days":    cfg.LeafLifetimeDays,
			"crl_next_update_hours": cfg.CRLNextUpdateHours,
			"server_sans":           strings.Join(cfg.ServerSANs, ", "),
			"created_at":            fmtTime(cfg.CreatedAt),
			"token":                 "redacted: `minissl token` prints it",
		},
	}
	h.render(w, r, http.StatusOK, "status", h.page2(s, "Status", d))
}

func (h *Handler) authState() string {
	if h.wantedToken() == "" {
		return "no token configured: /v1 is closed (run `minissl token`)"
	}
	return "bearer token configured"
}

// ---------------------------------------------------------------- not found

func (h *Handler) handleNotFound(w http.ResponseWriter, r *http.Request) {
	h.render(w, r, http.StatusNotFound, "error", pageData{
		Title: "Not found",
		Err:   fmt.Sprintf("There is no page at %s (%s).", r.URL.Path, r.Method),
	})
}

// ---------------------------------------------------------------- helpers

// page2 wraps a page model with the shared fields.
func (h *Handler) page2(s *session, title string, data any) pageData {
	return pageData{Title: title, Auth: true, S: s, CSRF: h.csrfOf(s), Data: data}
}

// count renders a number with the plural form that reads correctly: a page that
// says "1 entries" announces itself as generated.
func count(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func (d pageData) withMsg(msg string) pageData { d.Msg = msg; return d }
func (d pageData) withErr(msg string) pageData { d.Err = msg; return d }

// lifetime parses the lifetime field: empty means the configured default.
func (h *Handler) lifetime(v string) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	return ca.ParseDuration(v)
}

// splitLines turns the SANs text area into one name per line. Nothing inside a
// line separates values: a comma is legal in a URI SAN ("uri:https://x/a,b") and
// a space is legal in a quoted mailbox ('email:"a b"@example.test'), so splitting
// on either would turn one identity into two and issue a certificate for names
// nobody asked for. Space around a line is trimmed.
func splitLines(v string) []string {
	out := make([]string, 0, 4)
	for _, line := range strings.Split(v, "\n") {
		if line = strings.TrimSpace(strings.TrimSuffix(line, "\r")); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// publicKeyString names the key of a certificate the way `openssl x509 -text`
// does: algorithm and, for an elliptic curve key, the curve.
func publicKeyString(crt *x509.Certificate) string {
	switch k := crt.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA %s, %d bits", curveName(k), k.Curve.Params().BitSize)
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d bits", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return fmt.Sprintf("%T", crt.PublicKey)
	}
}

func curveName(k *ecdsa.PublicKey) string {
	if n := k.Curve.Params().Name; n != "" {
		return n
	}
	return fmt.Sprintf("curve of %d bits", k.Curve.Params().BitSize)
}

// keyUsageString names the flags of a key usage extension the way openssl
// prints them. x509.KeyUsage has a String method as of Go 1.26; this module
// supports Go 1.24, so the flags are spelled out here.
func keyUsageString(ku x509.KeyUsage) string {
	if ku == 0 {
		return "none"
	}
	flags := []struct {
		bit  x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "digital signature"},
		{x509.KeyUsageContentCommitment, "content commitment"},
		{x509.KeyUsageKeyEncipherment, "key encipherment"},
		{x509.KeyUsageDataEncipherment, "data encipherment"},
		{x509.KeyUsageKeyAgreement, "key agreement"},
		{x509.KeyUsageCertSign, "certificate sign"},
		{x509.KeyUsageCRLSign, "CRL sign"},
		{x509.KeyUsageEncipherOnly, "encipher only"},
		{x509.KeyUsageDecipherOnly, "decipher only"},
	}
	var on []string
	for _, f := range flags {
		if ku&f.bit != 0 {
			on = append(on, f.name)
		}
	}
	return strings.Join(on, ", ")
}

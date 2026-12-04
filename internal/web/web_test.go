package web_test

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"minissl/internal/api"
	"minissl/internal/ca"
	"minissl/internal/web"
)

// env is one server with the interface mounted, driven over real HTTP so the
// cookies, the redirects and the headers a browser would see are all in play.
type env struct {
	ca     *ca.CA
	token  string
	ts     *httptest.Server
	client *http.Client
	jar    *cookiejar.Jar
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
	srv := api.New(c, api.Options{Token: token, Web: true})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &env{
		ca:    c,
		token: token,
		ts:    ts,
		jar:   jar,
		// Redirects are not followed: the tests read the 303 and its Set-Cookie.
		client: &http.Client{
			Jar:           jar,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// do sends one request with the session cookie of a previous login, and returns
// the status, the body and the response.
func (e *env) do(t *testing.T, method, path string, form url.Values) (int, string, *http.Response) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, e.ts.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(raw), resp
}

func (e *env) get(t *testing.T, path string) (int, string) {
	t.Helper()
	status, body, _ := e.do(t, "GET", path, nil)
	return status, body
}

// bearer gets a page with the API token in a header, the scripted way in: no
// cookie, so no CSRF value is needed.
func (e *env) bearer(t *testing.T, method, path string, form url.Values) (int, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, e.ts.URL+path, body)
	if err != nil {
		t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	req.Header.Set("Authorization", "Bearer "+e.token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

// login posts the token to the login form.
func (e *env) login(t *testing.T, token string) (int, *http.Response) {
	t.Helper()
	status, _, resp := e.do(t, "POST", "/login", url.Values{"token": {token}})
	return status, resp
}

// mustLogin logs in and fails the test if the token is refused.
func (e *env) mustLogin(t *testing.T) {
	t.Helper()
	if status, _ := e.login(t, e.token); status != http.StatusSeeOther {
		t.Fatalf("login: status %d, want 303", status)
	}
}

// form reads the two values a page carries for the form that posts to action:
// the per-session _csrf and the single-use _form, with the caller's own fields
// merged in. Every mutation a session performs goes through it, as a browser
// does: a post without them is refused.
func (e *env) form(t *testing.T, page, action string, extra url.Values) url.Values {
	t.Helper()
	status, body := e.get(t, page)
	if status != http.StatusOK {
		t.Fatalf("GET %s: status %d", page, status)
	}
	csrf := regexp.MustCompile(`name="_csrf" value="([0-9a-f]+)"`).FindStringSubmatch(body)
	if csrf == nil {
		t.Fatalf("no csrf value in %s", page)
	}
	v := url.Values{"_csrf": {csrf[1]}}
	want := "|" + action + "|"
	for _, m := range regexp.MustCompile(`name="_form" value="([^"]+)"`).FindAllStringSubmatch(body, -1) {
		if strings.Contains(m[1], want) {
			v.Set("_form", m[1])
			break
		}
	}
	if !v.Has("_form") {
		t.Fatalf("no single-use form value for %s in %s", action, page)
	}
	for k, vs := range extra {
		for _, x := range vs {
			v.Add(k, x)
		}
	}
	return v
}

// csrfOf reads the per-session form value out of a page.
func (e *env) csrfOf(t *testing.T, path string) string {
	t.Helper()
	status, body := e.get(t, path)
	if status != http.StatusOK {
		t.Fatalf("GET %s: status %d", path, status)
	}
	m := regexp.MustCompile(`name="_csrf" value="([0-9a-f]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no csrf value in %s:\n%s", path, body)
	}
	return m[1]
}

// sessionTicket is the cookie value the jar holds for the interface.
func (e *env) sessionTicket(t *testing.T) string {
	t.Helper()
	u, err := url.Parse(e.ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range e.jar.Cookies(u) {
		if c.Name == "minissl_session" && c.Value != "" {
			return c.Value
		}
	}
	t.Fatal("no session cookie in the jar")
	return ""
}

func mustContain(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("page does not contain %q\n%s", w, cut(body))
		}
	}
}

func mustNotContain(t *testing.T, body string, want ...string) {
	t.Helper()
	for _, w := range want {
		if strings.Contains(body, w) {
			t.Errorf("page unexpectedly contains %q", w)
		}
	}
}

func cut(s string) string {
	if len(s) > 1200 {
		return s[:1200] + "…"
	}
	return s
}

// ---------------------------------------------------------------- login

func TestLoginPageIsOneField(t *testing.T) {
	e := newEnv(t, "tok123")
	status, body := e.get(t, "/")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	mustContain(t, body, `<form method="post" action="/login"`, `name="token"`, `type="password"`)
	mustNotContain(t, body, `<script`, `name="_csrf"`)
	if n := strings.Count(body, `<input`); n != 1 {
		t.Errorf("login form has %d inputs, want the single token field:\n%s", n, body)
	}
	// An unauthenticated page must not leak the navigation of a logged-in one.
	mustNotContain(t, body, `Log out`, `/certs/new"`)
}

func TestLoginRejectsBadToken(t *testing.T) {
	e := newEnv(t, "tok123")
	status, body, resp := e.do(t, "POST", "/login", url.Values{"token": {"wrong"}})
	if status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", status)
	}
	mustContain(t, body, "not the API token")
	for _, ck := range resp.Cookies() {
		if ck.Name == "minissl_session" && ck.Value != "" {
			t.Fatal("a rejected login set a session cookie")
		}
	}
}

func TestLoginSetsHardenedSession(t *testing.T) {
	e := newEnv(t, "tok123")
	status, resp := e.login(t, "tok123")
	if status != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303", status)
	}
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Errorf("Location = %q, want /", loc)
	}
	var ck *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == "minissl_session" {
			ck = c
		}
	}
	if ck == nil {
		t.Fatal("no session cookie")
	}
	if !ck.HttpOnly {
		t.Error("session cookie is not HttpOnly")
	}
	// Secure belongs to a request that arrived over TLS: this one is plain.
	if ck.Secure {
		t.Error("session cookie is Secure over a plain HTTP request")
	}
	if ck.SameSite != http.SameSiteStrictMode {
		t.Errorf("SameSite = %v, want Strict", ck.SameSite)
	}
	if ck.Path != "/" {
		t.Errorf("Path = %q, want /", ck.Path)
	}
	if ck.MaxAge <= 0 || ck.MaxAge > int((24*time.Hour).Seconds()) {
		t.Errorf("MaxAge = %d, want a positive lifetime of at most a day", ck.MaxAge)
	}
	if !strings.Contains(ck.Value, ".") {
		t.Errorf("ticket %q is not a signed payload", ck.Value)
	}
}

func TestSessionGatesPages(t *testing.T) {
	e := newEnv(t, "tok123")
	if status, body := e.get(t, "/certs"); status != http.StatusOK || !strings.Contains(body, "Log in") {
		t.Fatalf("unauthenticated /certs: status %d, not the login page", status)
	}
	e.mustLogin(t)
	status, body := e.get(t, "/certs")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	mustContain(t, body, "Certificates", "Log out", "/certs/new")
}

func TestTamperedTicketIsRefused(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	parts := strings.Split(e.sessionTicket(t), ".")
	if len(parts) != 5 {
		t.Fatalf("ticket has %d parts, want 5: %q", len(parts), strings.Join(parts, "."))
	}
	// Push the validity window out and keep the old signature.
	edited := parts[0] + ".1000000000.9999999999.9999999999." + parts[4]

	req, err := http.NewRequest("GET", e.ts.URL+"/certs", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "minissl_session", Value: edited})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(raw), "Log in") {
		t.Fatalf("an edited ticket was accepted:\n%s", cut(string(raw)))
	}
}

func TestNoTokenConfiguredRefusesLogin(t *testing.T) {
	c, err := ca.Init(t.TempDir(), ca.InitOptions{Token: "seed"})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetToken(""); err != nil {
		t.Fatal(err)
	}
	srv := api.New(c, api.Options{Token: "", Web: true})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, err := http.PostForm(ts.URL+"/login", url.Values{"token": {"anything"}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", resp.StatusCode)
	}
	mustContain(t, string(raw), "no API token")
}

func TestRotatedTokenIsHonoured(t *testing.T) {
	e := newEnv(t, "old-token")
	e.mustLogin(t)
	if err := e.ca.SetToken("new-token"); err != nil {
		t.Fatal(err)
	}
	if status, _ := e.login(t, "old-token"); status != http.StatusUnauthorized {
		t.Errorf("the retired token still logs in (status %d)", status)
	}
	if status, _ := e.login(t, "new-token"); status != http.StatusSeeOther {
		t.Errorf("the rotated token does not log in (status %d)", status)
	}
}

func TestLogoutClearsSession(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	status, body, resp := e.do(t, "POST", "/logout", e.form(t, "/certs", "/logout", nil))
	if status != http.StatusSeeOther {
		t.Fatalf("status = %d, want 303: %s", status, cut(body))
	}
	cleared := false
	for _, c := range resp.Cookies() {
		if c.Name == "minissl_session" && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("logout did not expire the session cookie")
	}
	if _, body := e.get(t, "/certs"); !strings.Contains(body, "Log in") {
		t.Errorf("after logout /certs is not the login page:\n%s", cut(body))
	}
}

// ---------------------------------------------------------------- csrf

func TestCookieFormsNeedCSRF(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	if _, err := issue(e.ca, "api.local"); err != nil {
		t.Fatal(err)
	}

	// A form post without the value must not change anything.
	status, body, _ := e.do(t, "POST", "/certs/api.local/revoke", url.Values{"reason": {"keyCompromise"}})
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
	mustContain(t, body, "stale")
	rec, err := e.ca.Get("api.local")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != ca.StatusActive {
		t.Fatal("a form post without a csrf value revoked the certificate")
	}

	// With the value of its own session, the same form works.
	status, body, _ = e.do(t, "POST", "/certs/api.local/revoke",
		e.form(t, "/certs/api.local", "/certs/api.local/revoke", url.Values{"reason": {"keyCompromise"}}))
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", status, cut(body))
	}
	mustContain(t, body, "Revoked for keyCompromise")
	rec, _ = e.ca.Get("api.local")
	if rec.Status != ca.StatusRevoked {
		t.Fatal("the certificate is not revoked after a signed form")
	}
}

func TestCookieIssueFormCarriesCSRF(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	status, body, _ := e.do(t, "POST", "/certs", e.form(t, "/certs/new", "/certs", url.Values{
		"id":   {"web.local"},
		"sans": {"dns:web.local\nip:127.0.0.1"},
	}))
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", status, cut(body))
	}
	mustContain(t, body, "Certificate issued", "web.local", "127.0.0.1")
	if _, err := e.ca.Get("web.local"); err != nil {
		t.Errorf("the form did not issue a certificate: %v", err)
	}
}

func TestBearerFormsSkipCSRF(t *testing.T) {
	e := newEnv(t, "tok123")
	if _, err := issue(e.ca, "api.local"); err != nil {
		t.Fatal(err)
	}
	status, body := e.bearer(t, "POST", "/certs/api.local/revoke", url.Values{"reason": {"superseded"}})
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", status, cut(body))
	}
	mustContain(t, body, "Revoked for superseded")
}

// ---------------------------------------------------------------- pages

func TestPagesRender(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	if _, err := issue(e.ca, "api.local"); err != nil {
		t.Fatal(err)
	}
	old, err := issue(e.ca, "old.local")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.ca.Revoke(old.ID, "keyCompromise"); err != nil {
		t.Fatal(err)
	}

	pages := []struct{ path, want string }{
		{"/", "Overview"},
		{"/", "minissl Local Root CA"},
		{"/", "Download ca.pem"},
		{"/", "Revocation list"},
		{"/ca", "Root CA certificate"},
		{"/ca", "Public key"},
		{"/ca", "BEGIN CERTIFICATE"},
		{"/certs", "api.local"},
		{"/certs", "old.local"},
		{"/certs", "revoked"},
		{"/certs", "active"},
		{"/certs/new", "Subject alternative names"},
		{"/certs/new", "Lifetime"},
		{"/certs/api.local", "key.pem"},
		{"/certs/api.local", "chain.pem"},
		{"/certs/api.local", "Revoke"},
		{"/certs/api.local", "Renew"},
		{"/certs/old.local", "Unrevoke"},
		{"/crl", "Certificate revocation list"},
		{"/crl", "keyCompromise"},
		{"/crl", "Download crl.pem"},
		{"/status", "Configuration"},
		{"/status", "/v1/certs"},
		{"/status", "redacted"},
	}
	for _, p := range pages {
		status, body := e.get(t, p.path)
		if status != http.StatusOK {
			t.Errorf("GET %s: status %d", p.path, status)
			continue
		}
		if !strings.Contains(body, p.want) {
			t.Errorf("GET %s does not contain %q\n%s", p.path, p.want, cut(body))
		}
	}
}

func TestStatusPageRedactsToken(t *testing.T) {
	e := newEnv(t, "super-secret-token")
	e.mustLogin(t)
	status, body := e.get(t, "/status")
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	mustNotContain(t, body, "super-secret-token")
	mustContain(t, body, "redacted")
}

func TestIssueShowsTheKeyOnce(t *testing.T) {
	e := newEnv(t, "tok123")
	status, body := e.bearer(t, "POST", "/certs", url.Values{
		"id":       {"db.local"},
		"sans":     {"dns:db.local\nip:10.0.0.9"},
		"lifetime": {"30d"},
	})
	if status != http.StatusOK {
		t.Fatalf("status = %d, body %s", status, cut(body))
	}
	mustContain(t, body, "Certificate issued", "db.local", "PRIVATE KEY", "key.pem", "10.0.0.9")
	rec, err := e.ca.Get("db.local")
	if err != nil {
		t.Fatalf("the certificate was not issued: %v", err)
	}
	if rec.NotAfter.Sub(rec.NotBefore) < 29*24*time.Hour {
		t.Errorf("lifetime %s, want about 30 days", rec.NotAfter.Sub(rec.NotBefore))
	}
}

func TestIssueValidatesForm(t *testing.T) {
	e := newEnv(t, "tok123")
	// No names at all.
	status, body := e.bearer(t, "POST", "/certs", url.Values{"id": {"x.local"}})
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", status)
	}
	mustContain(t, body, "subject alternative name")

	// A name that is not a name.
	status, body = e.bearer(t, "POST", "/certs", url.Values{"sans": {"dns:not a name!"}})
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", status)
	}
	mustContain(t, body, "Issue a certificate")

	// A duplicate id: the CA refuses it, the page says so.
	if _, err := issue(e.ca, "dup.local"); err != nil {
		t.Fatal(err)
	}
	status, body = e.bearer(t, "POST", "/certs", url.Values{"id": {"dup.local"}, "sans": {"dns:dup.local"}})
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", status)
	}
	mustContain(t, body, "already exists")
}

func TestDownloadEveryPEM(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	if _, err := issue(e.ca, "api.local"); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"cert.pem":  "BEGIN CERTIFICATE",
		"key.pem":   "PRIVATE KEY",
		"chain.pem": "BEGIN CERTIFICATE",
		"ca.pem":    "BEGIN CERTIFICATE",
	}
	var lastResp *http.Response
	for name, marker := range want {
		path := "/certs/api.local/file/" + name
		status, body, resp := e.do(t, "GET", path, nil)
		if status != http.StatusOK {
			t.Fatalf("GET %s: status %d", path, status)
		}
		if !strings.Contains(body, marker) {
			t.Errorf("GET %s: body has no %s", path, marker)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "application/x-pem-file" {
			t.Errorf("Content-Type = %q", ct)
		}
		if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, `filename="`+name+`"`) {
			t.Errorf("Content-Disposition = %q", cd)
		}
		lastResp = resp
	}
	// Private keys are served: nothing here may be cached.
	if cc := lastResp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}

	status, body := e.get(t, "/certs/api.local/file/root.key")
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", status)
	}
	mustContain(t, body, "unknown file")

	if status, _ := e.get(t, "/certs/nope.local/file/cert.pem"); status != http.StatusNotFound {
		t.Errorf("unknown id: status %d, want 404", status)
	}
}

func TestRevokeUnrevokeThroughForms(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	res, err := issue(e.ca, "api.local")
	if err != nil {
		t.Fatal(err)
	}

	// Two tabs on the page of one certificate: both forms are fresh, so the second
	// one reaches the CA, which refuses it with the status the API gives it, not
	// swallowed: 410 Gone, already_revoked.
	secondTab := e.form(t, "/certs/api.local", "/certs/api.local/revoke", url.Values{"reason": {"cessationOfOperation"}})
	status, body, _ := e.do(t, "POST", "/certs/api.local/revoke",
		e.form(t, "/certs/api.local", "/certs/api.local/revoke", url.Values{"reason": {"cessationOfOperation"}}))
	if status != http.StatusOK {
		t.Fatalf("revoke: status %d, %s", status, cut(body))
	}
	mustContain(t, body, "Revoked for cessationOfOperation", "revoked")

	// The CRL carries the serial now.
	_, crlPage := e.get(t, "/crl")
	mustContain(t, crlPage, res.Serial, "cessationOfOperation", "api.local")

	status, body, _ = e.do(t, "POST", "/certs/api.local/revoke", secondTab)
	if status != http.StatusGone {
		t.Fatalf("double revoke: status %d, want 410", status)
	}
	mustContain(t, body, "already revoked")

	status, body, _ = e.do(t, "POST", "/certs/api.local/unrevoke",
		e.form(t, "/certs/api.local", "/certs/api.local/unrevoke", nil))
	if status != http.StatusOK {
		t.Fatalf("unrevoke: status %d, %s", status, cut(body))
	}
	mustContain(t, body, "Removed from the CRL")
	rec, _ := e.ca.Get("api.local")
	if rec.Status != ca.StatusActive {
		t.Error("the certificate is still revoked after unrevoke")
	}
}

func TestRenewThroughForm(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	first, err := issue(e.ca, "api.local")
	if err != nil {
		t.Fatal(err)
	}
	status, body, _ := e.do(t, "POST", "/certs/api.local/renew",
		e.form(t, "/certs/api.local", "/certs/api.local/renew", url.Values{"lifetime": {"nonsense"}}))
	if status != http.StatusBadRequest {
		t.Fatalf("renew with a bad lifetime: status %d, want 400", status)
	}
	mustContain(t, body, "invalid duration")

	status, body, _ = e.do(t, "POST", "/certs/api.local/renew",
		e.form(t, "/certs/api.local", "/certs/api.local/renew", url.Values{"lifetime": {"45d"}}))
	if status != http.StatusOK {
		t.Fatalf("status = %d, %s", status, cut(body))
	}
	mustContain(t, body, "Certificate renewed", "PRIVATE KEY")
	rec, err := e.ca.Get("api.local")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Serial == first.Serial {
		t.Error("renew kept the serial")
	}
	if rec.NotAfter.Sub(rec.NotBefore) < 44*24*time.Hour {
		t.Errorf("renewed lifetime = %s, want about 45 days", rec.NotAfter.Sub(rec.NotBefore))
	}
	// The superseded serial is on the CRL, so the page must show it.
	_, crl := e.get(t, "/crl")
	mustContain(t, crl, first.Serial, "superseded")
}

func TestCRLRefresh(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	before, err := e.ca.CurrentCRLInfo()
	if err != nil {
		t.Fatal(err)
	}
	status, body, _ := e.do(t, "POST", "/crl/refresh", e.form(t, "/crl", "/crl/refresh", nil))
	if status != http.StatusOK {
		t.Fatalf("status = %d, %s", status, cut(body))
	}
	mustContain(t, body, "regenerated")
	after, err := e.ca.CurrentCRLInfo()
	if err != nil {
		t.Fatal(err)
	}
	if after.Number <= before.Number {
		t.Errorf("CRL number did not advance: %d -> %d", before.Number, after.Number)
	}
}

func TestCAOwnKeysAreNeverServed(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	if _, err := issue(e.ca, "api.local"); err != nil {
		t.Fatal(err)
	}
	rootKey, err := e.ca.KeyPEM()
	if err != nil {
		t.Fatal(err)
	}

	// The root CA page: the public file, and the public key inside it.
	status, ca := e.get(t, "/ca")
	if status != http.StatusOK {
		t.Fatalf("GET /ca: status %d", status)
	}
	mustContain(t, ca, "ECDSA P-256", "certificate sign", "CRL sign", "minissl Local Root CA",
		"Download ca.pem", "minissl ca key", "public data")
	mustNotContain(t, ca, "PRIVATE KEY")

	// The CA's own leaf: its certificate and the chain, never its private key.
	status, body, _ := e.do(t, "GET", "/certs/server/file/key.pem", nil)
	if status != http.StatusForbidden {
		t.Fatalf("the CA's own private key was served: status %d", status)
	}
	mustContain(t, body, "not served")
	for _, f := range []string{"cert.pem", "chain.pem", "ca.pem"} {
		if st, _ := e.get(t, "/certs/server/file/"+f); st != http.StatusOK {
			t.Errorf("GET server/file/%s: status %d, want 200", f, st)
		}
	}
	_, page := e.get(t, "/certs/server")
	mustNotContain(t, page, "key.pem", "PRIVATE KEY")
	mustContain(t, page, "cert.pem", "chain.pem", "not offered")

	// Renewing the CA's own leaf must not put a key on the result page either.
	status, body, _ = e.do(t, "POST", "/certs/server/renew",
		e.form(t, "/certs/server", "/certs/server/renew", url.Values{"lifetime": {"10d"}}))
	if status != http.StatusOK {
		t.Fatalf("renew server: status %d: %s", status, cut(body))
	}
	mustContain(t, body, "Certificate renewed")
	mustNotContain(t, body, "PRIVATE KEY")

	// The CRL is signed by the root key, so the interface publishes the signed
	// list and nothing else.
	_, crl := e.get(t, "/crl")
	mustContain(t, crl, "Download crl.pem", "Download crl.der", "no separate CRL key")
	// The point every certificate advertises is the DER one, and the page says
	// so: a client fetches that URL and hands the bytes to its CRL parser.
	mustContain(t, crl, "Distribution point", "/crl.der", "RFC 5280")
	for _, m := range regexp.MustCompile(`href="([^"]*)"`).FindAllStringSubmatch(crl, -1) {
		if strings.Contains(strings.ToLower(m[1]), "key") {
			t.Errorf("the CRL page links to a key: %s", m[1])
		}
	}
	for _, p := range []string{"/crl.pem", "/crl.der", "/ca.pem"} {
		_, served := e.get(t, p)
		if strings.Contains(served, "PRIVATE KEY") {
			t.Errorf("%s carries key material", p)
		}
	}

	// A client certificate keeps its own key: that is what a test CA is for.
	if st, _ := e.get(t, "/certs/api.local/file/key.pem"); st != http.StatusOK {
		t.Errorf("a client key.pem: status %d, want 200", st)
	}

	// No page of the interface carries the root private key.
	for _, p := range []string{"/ca", "/certs", "/certs/server", "/certs/server/file/chain.pem",
		"/certs/api.local", "/certs/api.local/file/chain.pem", "/status", "/crl", "/certs/new"} {
		_, served := e.get(t, p)
		if strings.Contains(served, strings.TrimSpace(string(rootKey))) {
			t.Errorf("%s serves the root private key", p)
		}
	}
}

// ---------------------------------------------------------------- shape

func TestNoJavaScriptAnywhere(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	if _, err := issue(e.ca, "api.local"); err != nil {
		t.Fatal(err)
	}
	paths := []string{"/", "/login", "/ca", "/certs", "/certs/new",
		"/certs/api.local", "/crl", "/status"}
	for _, p := range paths {
		status, body := e.get(t, p)
		if status != http.StatusOK {
			t.Errorf("%s: status %d", p, status)
			continue
		}
		low := strings.ToLower(body)
		for _, marker := range []string{"<script", "javascript:", "onclick=", "onload=", "onchange="} {
			if strings.Contains(low, marker) {
				t.Errorf("%s contains %q", p, marker)
			}
		}
	}
}

func TestMobileAndSecurityHeaders(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	status, body, resp := e.do(t, "GET", "/certs", nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	// A phone must get a readable layout, not a desktop page shrunk down.
	mustContain(t, body, `name="viewport" content="width=device-width, initial-scale=1"`)

	h := resp.Header
	wantCSP := "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
	if got := h.Get("Content-Security-Policy"); got != wantCSP {
		t.Errorf("Content-Security-Policy = %q, want %q", got, wantCSP)
	}
	for name, want := range map[string]string{
		"X-Frame-Options":        "DENY",
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
		"Cache-Control":          "no-store",
	} {
		if got := h.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

func TestStylesheetIsServedAndNoInlineStylesNeeded(t *testing.T) {
	e := newEnv(t, "tok123")
	status, body, resp := e.do(t, "GET", "/style.css", nil)
	if status != http.StatusOK {
		t.Fatalf("status = %d", status)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/css") {
		t.Errorf("Content-Type = %q", ct)
	}
	// The responsive rules and the touch targets the phone needs.
	mustContain(t, body, "--accent", "@media (max-width: 720px)", "pointer: coarse")
	// CSP allows styles from this origin only, so the pages must not need
	// inline style attributes.
	for _, p := range []string{"/login", "/", "/certs"} {
		_, page := e.get(t, p)
		mustNotContain(t, page, `style="`)
	}
}

func TestNotFoundIsAPage(t *testing.T) {
	e := newEnv(t, "tok123")
	status, body := e.get(t, "/nope")
	if status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", status)
	}
	mustContain(t, body, "no page at /nope")
}

// TestEveryRouteIsReachable walks one request per pattern of the interface: a
// page that answers 404 is a page the route table lost, and a path that is not
// in the table must answer with the 404 page, not with a mux default.
func TestEveryRouteIsReachable(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	if _, err := issue(e.ca, "api.local"); err != nil {
		t.Fatal(err)
	}
	steps := []struct {
		method, path string
		page         string // the page a POST form is read from
		form         url.Values
		want         int
	}{
		{"GET", "/", "", nil, 200},
		{"GET", "/login", "", nil, 200},
		{"GET", "/style.css", "", nil, 200},
		{"GET", "/favicon.svg", "", nil, 200},
		{"GET", "/ca", "", nil, 200},
		{"GET", "/certs", "", nil, 200},
		{"GET", "/certs/new", "", nil, 200},
		{"GET", "/certs/api.local", "", nil, 200},
		{"GET", "/certs/api.local/file/cert.pem", "", nil, 200},
		{"GET", "/certs/api.local/file/key.pem", "", nil, 200},
		{"GET", "/certs/api.local/file/chain.pem", "", nil, 200},
		{"GET", "/certs/api.local/file/ca.pem", "", nil, 200},
		{"GET", "/crl", "", nil, 200},
		{"GET", "/status", "", nil, 200},
		{"POST", "/certs", "/certs/new", url.Values{"id": {"x.local"}, "sans": {"dns:x.local"}}, 200},
		{"POST", "/certs/api.local/revoke", "/certs/api.local", url.Values{"reason": {"superseded"}}, 200},
		{"POST", "/certs/api.local/unrevoke", "/certs/api.local", nil, 200},
		{"POST", "/certs/api.local/renew", "/certs/api.local", url.Values{"lifetime": {"10d"}}, 200},
		{"POST", "/crl/refresh", "/crl", nil, 200},
		// A file name outside the fixed set is a bad request, not an unknown page.
		{"GET", "/certs/api.local/file/x.pem", "", nil, 400},
		// Last: it drops the session the rows above need.
		{"POST", "/logout", "/certs", nil, 303},
	}
	for _, s := range steps {
		form := s.form
		if s.method == "POST" {
			form = e.form(t, s.page, s.path, s.form)
		}
		status, body, _ := e.do(t, s.method, s.path, form)
		if status != s.want {
			t.Errorf("%s %s: status %d, want %d: %s", s.method, s.path, status, s.want, cut(body))
		}
	}

	for _, p := range []string{"/nope", "/certs/a/b/c", "/certs/api.local/nope", "/login/"} {
		status, _ := e.get(t, p)
		if status != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404", p, status)
		}
	}
}

func TestInterfaceIsMountedUnderUIOnly(t *testing.T) {
	e := newEnv(t, "tok123")
	// The API keeps its shape: / is still the JSON index, /v1 still needs the
	// bearer token, and the interface is a subtree of its own.
	status, body := e.get(t, "/")
	if status != http.StatusOK {
		t.Fatalf("GET /: status %d", status)
	}
	mustContain(t, body, "/", "Authorization: Bearer")
	if status, _ := e.get(t, "/v1/certs"); status != http.StatusUnauthorized {
		t.Errorf("GET /v1/certs without a token: status %d, want 401", status)
	}
	if status, _ := e.get(t, "/ca.pem"); status != http.StatusOK {
		t.Errorf("GET /ca.pem: status %d, want 200 (public on purpose)", status)
	}
}

// With --no-web the interface serves nothing: its pages are not routed, and the
// root goes back to being the API's JSON index.
func TestDisabledInterfaceIsNotMounted(t *testing.T) {
	c, err := ca.Init(t.TempDir(), ca.InitOptions{Token: "tok123"})
	if err != nil {
		t.Fatal(err)
	}
	srv := api.New(c, api.Options{Token: "tok123"}) // Web not set: --no-web
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	for _, p := range []string{"/certs", "/ca", "/login", "/crl"} {
		resp, err := http.Get(ts.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: status = %d, want 404 with the interface disabled", p, resp.StatusCode)
		}
	}
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "json") {
		t.Errorf("GET /: status %d, content-type %q; want the JSON index", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
}

func TestPrefixIsStable(t *testing.T) {
	if web.Prefix != "" {
		t.Errorf("Prefix = %q, want the root", web.Prefix)
	}
}

// ---------------------------------------------------------------- helpers

func issue(c *ca.CA, id string) (*ca.IssueResult, error) {
	return c.Issue(ca.IssueRequest{ID: id, SANs: []string{"dns:" + id, "ip:127.0.0.1"}})
}

// ---------------------------------------------------------------- replay

// A browser that resubmits a POST — the "resend the form?" prompt after a reload
// of a result page — carries a spent form value and is refused, so one renewal
// cannot supersede the certificate the user is holding a second time.
func TestResubmittedFormIsRefused(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	if _, err := issue(e.ca, "api.local"); err != nil {
		t.Fatal(err)
	}
	before, err := e.ca.Get("api.local")
	if err != nil {
		t.Fatal(err)
	}

	v := e.form(t, "/certs/api.local", "/certs/api.local/renew", url.Values{"lifetime": {"30d"}})
	if status, body, _ := e.do(t, "POST", "/certs/api.local/renew", v); status != http.StatusOK {
		t.Fatalf("renew: status %d: %s", status, cut(body))
	}
	first, err := e.ca.Get("api.local")
	if err != nil {
		t.Fatal(err)
	}
	if first.Serial == before.Serial {
		t.Fatal("the first renewal did not run")
	}

	// The resubmission: the same values from the same render of the page.
	status, body, _ := e.do(t, "POST", "/certs/api.local/renew", v)
	if status != http.StatusForbidden {
		t.Fatalf("resubmit: status %d, want 403: %s", status, cut(body))
	}
	mustContain(t, body, "already been used")
	again, _ := e.ca.Get("api.local")
	if again.Serial != first.Serial {
		t.Error("the resubmitted form superseded the certificate the user downloaded")
	}

	// A fresh render of the page is a fresh form, and works.
	if status, _, _ = e.do(t, "POST", "/certs/api.local/renew",
		e.form(t, "/certs/api.local", "/certs/api.local/renew", url.Values{"lifetime": {"30d"}})); status != http.StatusOK {
		t.Errorf("renew after a refusal: status %d, want 200", status)
	}

	// A value belongs to the form that minted it: the value of the revoke form
	// does not serve a CRL refresh.
	if status, _, _ := e.do(t, "POST", "/crl/refresh",
		e.form(t, "/certs/api.local", "/certs/api.local/revoke", nil)); status != http.StatusForbidden {
		t.Errorf("a form value used on another action: status %d, want 403", status)
	}

	// A bearer caller posts by hand and spends nothing: the API shape of the same
	// route is unaffected.
	for i := 0; i < 2; i++ {
		if status, _ := e.bearer(t, "POST", "/crl/refresh", nil); status != http.StatusOK {
			t.Errorf("bearer refresh %d: status %d, want 200", i, status)
		}
	}
}

// Rotating the API token ends every browser session at once: tickets are signed
// with a key derived from the token, so they stop verifying on the next request
// instead of living out the rest of their 24 hours.
func TestRotatingTheTokenEndsSessions(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	if status, body := e.get(t, "/certs"); status != http.StatusOK || !strings.Contains(body, "Log out") {
		t.Fatalf("status %d: the session does not work before the rotation", status)
	}
	if err := e.ca.SetToken("rotated"); err != nil {
		t.Fatal(err)
	}
	status, body, _ := e.do(t, "GET", "/certs", nil)
	if status == http.StatusOK && strings.Contains(body, "Log out") {
		t.Fatal("the session survived a token rotation")
	}
	if status, _ := e.login(t, "tok123"); status == http.StatusSeeOther {
		t.Error("the old token still logs a browser in")
	}
	if status, _ := e.login(t, "rotated"); status != http.StatusSeeOther {
		t.Errorf("login with the new token: status %d, want 303", status)
	}
}

// The issue form owns /certs/new, and the CA derives that same id from a
// "dns:new" name when the field is blank, so a certificate of that id is a normal
// thing to have: its page lives under the /certs/id/ alias, and the form keeps
// the address it is on.
func TestIDNewHasAnAlias(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)

	// The id is accepted, explicit or derived: the interface has no reason to
	// second-guess the CA about it.
	status, body, _ := e.do(t, "POST", "/certs",
		e.form(t, "/certs/new", "/certs", url.Values{"id": {"new"}, "sans": {"dns:new"}}))
	if status != http.StatusOK {
		t.Fatalf("issuing id new: status %d: %s", status, cut(body))
	}
	mustContain(t, body, "Certificate issued")
	if rec, err := e.ca.Get("new"); err != nil || rec.ID != "new" {
		t.Fatal("the certificate with the id new was not issued")
	}

	// The form still answers on its own address, and the certificate has a page.
	if status, body := e.get(t, "/certs/new"); status != http.StatusOK || !strings.Contains(body, "Issue a certificate") {
		t.Error("the issue form no longer answers on /certs/new")
	}
	status, body = e.get(t, "/certs/id/new")
	if status != http.StatusOK {
		t.Fatalf("GET /certs/id/new: status %d", status)
	}
	mustContain(t, body, "/certs/new/revoke") // the page's forms use the canonical route
	if _, list := e.get(t, "/certs"); !strings.Contains(list, `href="/certs/id/new"`) {
		t.Error("the list does not link the aliased certificate")
	}
	// And the form on the aliased page works.
	if status, _, _ = e.do(t, "POST", "/certs/new/revoke",
		e.form(t, "/certs/id/new", "/certs/new/revoke", url.Values{"reason": {"superseded"}})); status != http.StatusOK {
		t.Errorf("revoke through the alias: status %d, want 200", status)
	}

	// A derived id reaches the same page: a blank id with dns:new is the CA's own
	// derivation, and the interface must not be the place that loses the record.
	if _, err := issue(e.ca, "api.local"); err != nil {
		t.Fatal(err)
	}
	if _, page := e.get(t, "/certs/id/new"); !strings.Contains(page, "revoked") {
		t.Error("the aliased page does not report the revoked certificate")
	}
}

// A CRL that cannot be parsed is reported as unreadable. An empty table would
// tell the reader that nothing is revoked, on the strength of a broken file.
func TestUnreadableCRLIsNotShownAsEmpty(t *testing.T) {
	e := newEnv(t, "tok123")
	e.mustLogin(t)
	if _, err := issue(e.ca, "api.local"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.ca.Revoke("api.local", "keyCompromise"); err != nil {
		t.Fatal(err)
	}
	_, before := e.get(t, "/crl")
	mustContain(t, before, "api.local")

	if err := os.WriteFile(filepath.Join(e.ca.Dir, "crl.der"), []byte("not a CRL"), 0o644); err != nil {
		t.Fatal(err)
	}
	status, body := e.get(t, "/crl")
	if status != http.StatusOK {
		t.Fatalf("status %d, want 200 with the list reported as unreadable", status)
	}
	mustContain(t, body, "could not be read", "unknown")
	if strings.Contains(body, "The list is empty") {
		t.Error("an unreadable CRL was rendered as an empty list")
	}
	if strings.Contains(body, "cessationOfOperation") {
		t.Error("entries from an unreadable file were listed")
	}
}

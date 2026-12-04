// Package web serves the embedded browser interface of minissl: the root
// certificate, the certificate database, issuing, revocation and the CRL, as
// plain HTML forms and links.
//
// There is no JavaScript: every action is a link, a form or a page reload, so
// the interface works with scripts blocked and is readable with curl. The
// markup is generated from templates in assets/, styled by one embedded
// stylesheet.
//
// The interface is mounted at the root by the API server and shares its
// authentication. A page without scripts cannot set an Authorization header,
// so the login form posts the same bearer token the API uses; the server
// answers with a signed session cookie, and every mutating form carries a
// per-session CSRF value derived from that cookie. An Authorization header on
// / is accepted too, which keeps scripted links working.
package web

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"minissl/internal/ca"
)

//go:embed assets
var assetsFS embed.FS

// Prefix is the path the interface is mounted under: the root of the server.
// The API keeps the paths it has always had (/healthz, /ca.pem, /crl.pem,
// /crl.der, /v1/*), which ServeMux matches more specifically than "/", and its
// JSON index moves to GET /v1 while the interface holds GET /.
const Prefix = ""

// Session lifetime: 12 hours of idle time, 24 hours no matter how often the
// page is loaded. A ticket is reissued once it is past half of the idle window,
// so a session that is in use never expires under its user.
const (
	sessionCookie = "minissl_session"
	sessionIdle   = 12 * time.Hour
	sessionAbs    = 24 * time.Hour
	sessionRenew  = 6 * time.Hour
)

// issueID names the page of the issue form, /certs/new. A certificate may carry
// that id — the CA derives it from a "dns:new" name when the field is blank — so
// its page lives under the alias instead (see certHref).
const issueID = "new"

// maxForm caps a form body: a login form carries a token, an issue form a few
// hundred bytes of names.
const maxForm = 1 << 14

// Options configures the interface. Everything is optional: the addresses and
// the public URL are only reported on the status page.
type Options struct {
	Token     string // bearer token to fall back to when config.json is unreadable
	PublicURL string
	HTTPAddr  string
	HTTPSAddr string
	Version   string
	Logger    *slog.Logger
}

// Handler is the browser interface of one minissl installation.
type Handler struct {
	ca    *ca.CA
	opts  Options
	log   *slog.Logger
	key   []byte    // session signing key, lives as long as the process
	start time.Time // for the uptime on the status page
	pages map[string]*template.Template
	css   []byte
	icon  []byte

	// formMu guards the set of spent form tokens: the state that makes a
	// mutating form single-use. See checkForm.
	formMu sync.Mutex
	spent  map[string]struct{}
	order  []string
}

// New builds a Handler. Nothing is bound: the API server mounts Handler().
func New(c *ca.CA, opt Options) *Handler {
	h := &Handler{ca: c, opts: opt, log: opt.Logger, start: time.Now()}
	if h.log == nil {
		h.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	// crypto/rand.Read cannot fail as of Go 1.24: it panics rather than
	// returning an error, so there is nothing to check here.
	key := make([]byte, 32)
	rand.Read(key)
	h.key = key
	h.pages = loadTemplates(h)
	h.css = asset("assets/style.css")
	h.icon = asset("assets/favicon.svg")
	return h
}

// Handler returns the routed handler for the interface.
func (h *Handler) Handler() http.Handler {
	m := http.NewServeMux()
	rs := h.routes()
	for _, r := range rs {
		m.Handle(r.pattern, r.handler)
	}
	return h.security(h.dispatch(m, matchers(rs)))
}

// route is one page of the interface: the pattern, in the syntax ServeMux takes,
// and the handler behind it. One table drives the mux and the 404 matcher, so a
// page is added on one line and cannot be added to one half of it and forgotten
// in the other.
type route struct {
	pattern string
	handler http.Handler
}

func (h *Handler) routes() []route {
	return []route{
		{"GET /{$}", h.page(h.handleOverview)},
		{"GET /login", http.HandlerFunc(h.handleLoginForm)},
		{"POST /login", http.HandlerFunc(h.handleLogin)},
		{"POST /logout", h.action(h.handleLogout)},
		{"GET /style.css", h.handleAsset(h.css, "text/css; charset=utf-8")},
		{"GET /favicon.svg", h.handleAsset(h.icon, "image/svg+xml")},
		{"GET /ca", h.page(h.handleCA)},
		{"GET /certs", h.page(h.handleCerts)},
		{"GET /certs/new", h.page(h.handleIssueForm)},
		{"POST /certs", h.action(h.handleIssue)},
		{"GET /certs/{id}", h.page(h.handleCert)},
		// The alias of the same page: /certs/new belongs to the issue form, so a certificate
		// issued under the id "new" — legal in the database — is read here.
		{"GET /certs/id/{id}", h.page(h.handleCert)},
		{"GET /certs/{id}/file/{name}", h.page(h.handleFile)},
		{"POST /certs/{id}/revoke", h.action(h.handleRevoke)},
		{"POST /certs/{id}/unrevoke", h.action(h.handleUnrevoke)},
		{"POST /certs/{id}/renew", h.action(h.handleRenew)},
		{"GET /crl", h.page(h.handleCRL)},
		{"POST /crl/refresh", h.action(h.handleCRLRefresh)},
		{"GET /status", h.page(h.handleStatus)},
	}
}

// matchers turns the patterns into the path shapes dispatch serves, so that a
// request for anything else gets the styled 404 page.
//
// ServeMux has no hook for that: Go 1.22 added ServeMux.NotFound and Go 1.27
// removed it again. Asking the mux which pattern would match (its Handler method)
// does not work either, because that method stopped installing the path values
// PathValue reads. Matching the path here and handing the request to ServeHTTP
// keeps one code path across the versions this module supports. A path that
// exists under another method keeps the mux's own 405.
func matchers(rs []route) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(rs))
	for _, r := range rs {
		_, path, _ := strings.Cut(r.pattern, " ")
		var b strings.Builder
		b.WriteString("^")
		for _, seg := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
			b.WriteString("/")
			switch {
			case seg == "{$}":
				// The exact path: the pattern ends at this slash.
			case strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}"):
				// A wildcard segment. An id is one segment and never holds a
				// slash (see ca.validID), and so is a file name of the fixed
				// set dispatch serves.
				b.WriteString("[^/]+")
			default:
				b.WriteString(regexp.QuoteMeta(seg))
			}
		}
		b.WriteString("$")
		out = append(out, regexp.MustCompile(b.String()))
	}
	return out
}

func (h *Handler) dispatch(m *http.ServeMux, ms []*regexp.Regexp) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.EscapedPath()
		for _, re := range ms {
			if re.MatchString(p) {
				m.ServeHTTP(w, r)
				return
			}
		}
		h.handleNotFound(w, r)
	})
}

// ---------------------------------------------------------------- auth

// authKind says how a request got in.
type authKind int

const (
	authNone authKind = iota
	authSession
	authBearer
)

// webFunc is a page handler: it runs once the request is authenticated, and
// gets the session (nil when the caller authenticated with a bearer header).
type webFunc func(w http.ResponseWriter, r *http.Request, s *session)

// page gates a read.
func (h *Handler) page(fn webFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, kind := h.authenticate(w, r)
		if kind == authNone {
			h.renderLogin(w, r, http.StatusOK, "")
			return
		}
		fn(w, r, s)
	}
}

// action gates a mutation: a form that changes state must carry the CSRF value
// of its session. A bearer header needs none, because a cross-site form
// post cannot set one.
func (h *Handler) action(fn webFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, kind := h.authenticate(w, r)
		if kind == authNone {
			h.renderLogin(w, r, http.StatusUnauthorized, "Log in first, then send the form again.")
			return
		}
		if kind == authSession && !h.csrfOK(w, r, s) {
			h.log.Warn("rejected form: bad csrf value", "path", r.URL.Path, "remote", r.RemoteAddr)
			h.renderError(w, r, s, http.StatusForbidden, "The form is stale: the session changed. Open the page again and retry.")
			return
		}
		// A form is spendable once: a resubmitted POST (the browser's "resend the
		// form?" prompt) carries a spent value and stops here, so one click cannot
		// issue twice and one renewal cannot supersede what the user just downloaded.
		if kind == authSession && !h.checkForm(r, s) {
			h.log.Warn("rejected form: value already used", "path", r.URL.Path, "remote", r.RemoteAddr)
			h.renderError(w, r, s, http.StatusForbidden, "This form has already been used. Open the page again and send a fresh one.")
			return
		}
		fn(w, r, s)
	}
}

// authenticate resolves the caller from the Authorization header or the session
// cookie, reissuing a cookie that is close to its idle deadline.
func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request) (*session, authKind) {
	// One read of the configured token for the whole request: the credential a
	// caller is checked against and the key their ticket is signed with are the
	// same snapshot, so a rotation landing between the two cannot validate a
	// caller against the old token and sign them in with the new one.
	want := h.wantedToken()
	key := h.signingKey(want)
	if tok := bearerToken(r); tok != "" {
		if want != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(want)) == 1 {
			return nil, authBearer
		}
	}
	if ck, err := r.Cookie(sessionCookie); err == nil {
		if s := h.parseTicket(ck.Value, key); s != nil {
			if s.needsRenew() {
				h.setCookie(w, r, s.renewed())
			}
			return s, authSession
		}
		h.clearCookie(w) // unreadable, expired or tampered: drop it quietly
	}
	return nil, authNone
}

// wantedToken is the token that admits a caller: the one on disk, so
// `minissl token --rotate` works against a running server, falling back to the
// token the server was started with. It is the same rule the API applies.
func (h *Handler) wantedToken() string {
	if tok, ok := h.ca.CurrentToken(); ok {
		return tok
	}
	return h.opts.Token
}

// bearerToken reads the token from the Authorization header (Bearer and Token
// schemes) and from X-Minissl-Token, as the API does.
func bearerToken(r *http.Request) string {
	if v := r.Header.Get("Authorization"); v != "" {
		scheme, param, found := strings.Cut(v, " ")
		if found {
			switch strings.ToLower(scheme) {
			case "bearer", "token":
				return strings.TrimSpace(param)
			}
		}
		return strings.TrimSpace(v)
	}
	return strings.TrimSpace(r.Header.Get("X-Minissl-Token"))
}

func (h *Handler) csrfOK(w http.ResponseWriter, r *http.Request, s *session) bool {
	if s == nil {
		return false
	}
	limitBody(w, r)
	got := r.PostFormValue(csrfField)
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.csrf())) == 1
}

// ---------------------------------------------------------------- headers

// security sets the headers of every interface response: one stylesheet from
// this origin, forms to this origin, no frames, no referrer, no cache (the
// pages carry private keys) and no scripts at all.
func (h *Handler) security(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy",
			"default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) handleAsset(raw []byte, ctype string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if len(raw) == 0 {
			http.Error(w, "no such asset", http.StatusInternalServerError)
			return
		}
		sum := sha256.Sum256(raw)
		etag := `"` + hex.EncodeToString(sum[:8]) + `"`
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Type", ctype)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	}
}

// limitBody caps a form body so a flood of oversized posts cannot be buffered.
// The ResponseWriter goes to MaxBytesReader, which marks the connection to
// close once a body has gone past its limit.
func limitBody(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	}
}

func asset(name string) []byte {
	raw, err := assetsFS.ReadFile(name)
	if err != nil {
		// assets are compiled into the binary: a missing one is a build bug.
		panic(fmt.Sprintf("web: missing embedded asset %s: %v", name, err))
	}
	return raw
}

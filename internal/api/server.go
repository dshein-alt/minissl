// Package api serves the minissl HTTP and HTTPS interface.
//
// Two listeners share one handler: plain HTTP (default :19080) and HTTPS
// (default :19443) whose leaf is signed by this very CA, so a client that has
// installed ca.pem can talk to the API over TLS with no extra configuration.
//
// The public endpoints are the ones a client needs before it can authenticate:
// the root certificate and the revocation list. Everything under /v1 requires
// the bearer token.
package api

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"minissl/internal/ca"
	"minissl/internal/web"
)

// Options configures a Server.
type Options struct {
	Token     string // bearer token; empty refuses all /v1 traffic
	HTTPAddr  string // plain HTTP listener, default :19080
	HTTPSAddr string // HTTPS listener, default :19443
	Web       bool   // serve the browser interface on /
	Logger    *slog.Logger
}

// Server is one minissl API instance over one CA installation.
type Server struct {
	ca   *ca.CA
	opts Options
	log  *slog.Logger
	web  *web.Handler

	mu        sync.Mutex
	leaf      *tls.Certificate
	leafCheck time.Time
	cfgStamp  time.Time // mtime of config.json when the leaf was built
	leafStamp time.Time // mtime of the leaf's own cert.pem when it was built
	publicURL string
	startedAt time.Time
	httpAddr  string
	httpsAddr string

	mcpTokens *mcpBucket       // the tools/call limit, shared by both listeners
	mcpNow    func() time.Time // the bucket's clock, fixed by a test that watches it refill
}

// New builds a Server. Nothing is bound until Run is called.
func New(c *ca.CA, opt Options) *Server {
	s := &Server{ca: c, opts: opt, log: opt.Logger}
	if s.log == nil {
		s.log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if opt.HTTPAddr == "" {
		s.httpAddr = ca.DefaultHTTPAddr
	} else {
		s.httpAddr = opt.HTTPAddr
	}
	if opt.HTTPSAddr == "" {
		s.httpsAddr = ca.DefaultHTTPSAddr
	} else {
		s.httpsAddr = opt.HTTPSAddr
	}
	s.publicURL = strings.TrimRight(c.Config().PublicURL, "/")
	s.startedAt = time.Now()
	s.mcpTokens = newMCPBucket(s.startedAt)
	s.mcpNow = time.Now
	if opt.Web {
		s.web = web.New(c, web.Options{
			Token:     opt.Token,
			PublicURL: s.publicURL,
			HTTPAddr:  s.httpAddr,
			HTTPSAddr: s.httpsAddr,
			Version:   buildVersion(),
			Logger:    s.log,
		})
	}
	return s
}

// Run binds both listeners, keeps the CRL fresh and shuts down gracefully when
// ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	if _, err := s.ca.EnsureCRL(); err != nil {
		return fmt.Errorf("prepare CRL: %w", err)
	}
	if _, err := s.serverLeaf(); err != nil {
		return fmt.Errorf("prepare server certificate: %w", err)
	}

	h := s.Handler()

	httpSrv := &http.Server{
		Addr:              s.httpAddr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	httpsSrv := &http.Server{
		Addr:              s.httpsAddr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: s.getCertificate,
		},
	}

	httpLn, err := net.Listen("tcp", s.httpAddr)
	if err != nil {
		return fmt.Errorf("listen http on %s: %w", s.httpAddr, err)
	}
	httpsLn, err := net.Listen("tcp", s.httpsAddr)
	if err != nil {
		httpLn.Close()
		return fmt.Errorf("listen https on %s: %w", s.httpsAddr, err)
	}

	srvErr := make(chan error, 2)
	go func() { srvErr <- httpSrv.Serve(httpLn) }()
	// ServeTLS, not Serve: the listener is plain TCP and the TLS layer belongs
	// to the server, whose GetCertificate reissues the leaf as its expiry nears.
	go func() { srvErr <- httpsSrv.ServeTLS(httpsLn, "", "") }()

	go s.maintain(ctx)

	s.log.Info("serving",
		"http", "http://"+addrString(httpLn.Addr()),
		"https", "https://"+addrString(httpsLn.Addr()),
		"ca_pem", "/ca.pem",
		"crl", "/crl.der (the distribution point), /crl.pem",
		"ui", uiState(s.web != nil, httpLn.Addr()),
		"auth", s.authState())

	select {
	case <-ctx.Done():
		s.log.Info("shutting down")
	case err := <-srvErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	_ = httpsSrv.Shutdown(shutdownCtx)
	return nil
}

func addrString(a net.Addr) string {
	if ta, ok := a.(*net.TCPAddr); ok {
		host := ta.IP.String()
		if host == "<nil>" || host == "0.0.0.0" || host == "::" {
			host = "localhost"
		}
		return net.JoinHostPort(host, strconv.Itoa(ta.Port))
	}
	return a.String()
}

// uiState names the interface's URL for the startup line, or reports that it is
// switched off (--no-web).
func uiState(on bool, a net.Addr) string {
	if !on {
		return "disabled"
	}
	return "http://" + addrString(a) + web.Prefix + "/"
}

// maintain refreshes the CRL hourly and checks the server leaf daily, so a
// long-running server never serves a stale list and never lets its own leaf
// expire under a client.
func (s *Server) maintain(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.ca.EnsureCRL(); err != nil {
				s.log.Warn("crl refresh failed", "err", err)
			}
			s.mu.Lock()
			s.leafCheck = time.Time{} // force the next handshake to re-check
			s.mu.Unlock()
		}
	}
}

// serverLeaf returns the current TLS leaf, reissuing it when it is missing,
// revoked, within its renewal window, or missing a configured name.
func (s *Server) serverLeaf() (*tls.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The leaf is cached for an hour, and the cache is dropped the moment the
	// configuration changes under the server: `minissl ca san --add dns:ca.example`
	// in another shell takes effect on the next handshake, without a restart.
	//
	// The leaf file is watched as well. Renewing it — `minissl renew server`, the
	// API or the renew form — replaces the file and puts the old serial on the CRL,
	// so a cached leaf must not go on serving a serial the CRL has revoked: the
	// next handshake reloads it instead of waiting out the hour.
	stamp, stampErr := s.ca.ConfigStamp()
	certStamp, certErr := s.ca.ServerCertStamp()
	if s.leaf != nil && time.Now().Before(s.leafCheck) &&
		(stampErr == nil && stamp.Equal(s.cfgStamp)) &&
		(certErr == nil && certStamp.Equal(s.leafStamp)) {
		return s.leaf, nil
	}
	certPEM, keyPEM, err := s.ca.EnsureServerCert(30 * 24 * time.Hour)
	if err != nil {
		return nil, err
	}
	leaf, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("server leaf: %w", err)
	}
	s.leaf = &leaf
	s.leafCheck = time.Now().Add(time.Hour)
	// Recheck at the CA's renewal deadline even when it falls within the hour.
	if crt, err := x509.ParseCertificate(leaf.Certificate[0]); err == nil {
		if dl := ca.LeafRenewDeadline(crt.NotBefore, crt.NotAfter, 30*24*time.Hour); dl.Before(s.leafCheck) {
			s.leafCheck = dl
		}
	}
	s.cfgStamp = stamp
	s.leafStamp = certStamp // the stamp taken before the build, as cfgStamp is
	return s.leaf, nil
}

func (s *Server) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return s.serverLeaf()
}

func (s *Server) authState() string {
	if s.wantedToken() == "" {
		return "NO TOKEN CONFIGURED: /v1 is closed (run: minissl token)"
	}
	return "bearer token configured"
}

// Handler returns the fully routed handler, which is what the two listeners
// serve and what the tests drive.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// The public files, registered without a method so the pattern is more specific
	// than the interface's "/": GET and HEAD serve, any other method is answered
	// 405 with an Allow header, the way ServeMux does before a less specific
	// pattern shadows it.
	for _, pub := range []struct {
		path string
		h    http.HandlerFunc
	}{
		{"/healthz", s.handleHealth},
		{"/ca.pem", s.handleCAPem},
		{"/crl.pem", s.handleCRLPEM},
		{"/crl.der", s.handleCRLDER},
	} {
		mux.Handle(pub.path, onlyMethods("GET, HEAD", pub.h))
	}

	// Register the endpoints and collect their methods for the per-path JSON 405s.
	v1 := []struct {
		pattern string
		h       http.HandlerFunc
	}{
		// The endpoint index: it answers on /v1 always, and on / as well when the
		// browser interface is off, because then the interface holds nothing.
		{"GET /v1", s.handleIndex},
		{"GET /v1/ca", s.auth(s.handleCAInfo)},
		{"GET /v1/certs", s.auth(s.handleList)},
		{"POST /v1/certs", s.auth(s.handleIssue)},
		{"GET /v1/certs/{id}", s.auth(s.handleGet)},
		{"DELETE /v1/certs/{id}", s.auth(s.handleRevoke)},
		{"POST /v1/certs/{id}/renew", s.auth(s.handleRenew)},
		{"POST /v1/revoke", s.auth(s.handleRevokeBody)},
		{"POST /v1/unrevoke", s.auth(s.handleUnrevoke)},
		{"GET /v1/crl", s.auth(s.handleCRLInfo)},
		{"POST /v1/crl/refresh", s.auth(s.handleCRLRefresh)},
	}
	methods := make(map[string][]string, len(v1))
	for _, r := range v1 {
		mux.HandleFunc(r.pattern, r.h)
		method, path, _ := strings.Cut(r.pattern, " ")
		methods[path] = append(methods[path], method)
		if method == http.MethodGet {
			methods[path] = append(methods[path], http.MethodHead)
		}
	}
	// Path-only handlers let ServeMux match the same segments for 405 responses
	// as it does for the endpoints, including escapes within a segment.
	for path, allow := range methods {
		allowHeader := strings.Join(allow, ", ")
		allowText := strings.Join(allow, " or ")
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Allow", allowHeader)
			writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed",
				"%s is not allowed on %s; it takes %s", r.Method, r.URL.Path, allowText)
		})
	}
	// The MCP endpoint: one path, POST only, and the Origin check in front of
	// everything — including the method and the token, because the request worth
	// stopping is the one a rebinding browser can sign with a token the user
	// already holds. It is a route of this mux, not of the interface, so
	// `serve --no-web` keeps it.
	mux.Handle("/v1/mcp", s.mcpGuard(onlyMethods("POST", s.auth(s.handleMCP))))

	mux.HandleFunc("/v1/", func(w http.ResponseWriter, _ *http.Request) {
		writeErr(w, http.StatusNotFound, "not_found", "no such endpoint; the index is on GET /v1")
	})

	if s.web != nil {
		// The interface is a view of this API: same listeners, same token. It takes
		// the root, and every API path above is a more specific pattern to ServeMux,
		// so /healthz, /ca.pem, /crl.pem, /crl.der and /v1/* keep their shape.
		mux.Handle("/", s.web.Handler())
	} else {
		mux.HandleFunc("GET /{$}", s.handleIndex)
	}

	return s.logging(mux)
}

// onlyMethods serves the handler for the methods named in allow (a comma list as
// the header takes it) and refuses every other method with 405.
func onlyMethods(allow string, h http.HandlerFunc) http.Handler {
	ok := map[string]bool{}
	for _, m := range strings.Split(allow, ",") {
		ok[strings.TrimSpace(m)] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ok[r.Method] {
			h(w, r)
			return
		}
		w.Header().Set("Allow", allow)
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed",
			"%s is not allowed on %s", r.Method, r.URL.Path)
	})
}

// ---------------------------------------------------------------- middleware

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		want := s.wantedToken()
		if want == "" {
			writeErr(w, http.StatusServiceUnavailable, "no_token_configured",
				"the server has no API token; refusing to issue certificates. Set one with `minissl token` and restart, or pass --token")
			return
		}
		tok := bearerToken(r)
		if tok == "" {
			w.Header().Set("WWW-Authenticate", "Bearer realm=\"minissl\"")
			writeErr(w, http.StatusUnauthorized, "missing_token", "send the API token as 'Authorization: Bearer <token>'")
			return
		}
		if subtle.ConstantTimeCompare([]byte(tok), []byte(want)) != 1 {
			s.log.Warn("rejected request: bad token", "path", r.URL.Path, "remote", r.RemoteAddr)
			w.Header().Set("WWW-Authenticate", "Bearer realm=\"minissl\", error=\"invalid_token\"")
			writeErr(w, http.StatusUnauthorized, "invalid_token", "the API token is not valid")
			return
		}
		next(w, r)
	}
}

// wantedToken is the token that admits a request: the one on disk, so
// `minissl token --rotate` works against a running server, falling back to the
// token the server was started with.
func (s *Server) wantedToken() string {
	if tok, ok := s.ca.CurrentToken(); ok {
		return tok
	}
	return s.opts.Token
}

// bearerToken reads the token from the Authorization header, accepting the
// Bearer and Token schemes, and from the X-Minissl-Token header.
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

// logging records one line per request at debug level, and per mutation at info.
func (s *Server) logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(rw, r)
		level := slog.LevelDebug
		if r.Method != http.MethodGet {
			level = slog.LevelInfo
		}
		s.log.Log(context.Background(), level, "request",
			"method", r.Method, "path", r.URL.Path, "status", rw.status,
			"duration_ms", time.Since(start).Milliseconds(), "remote", r.RemoteAddr)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// ---------------------------------------------------------------- responses

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type errorBody struct {
	Error apiError `json:"error"`
}

// writeErr answers with a JSON error and the right status code.
func writeErr(w http.ResponseWriter, status int, code, format string, args ...any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(errorBody{Error: apiError{
		Code:    code,
		Message: fmt.Sprintf(format, args...),
	}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// maxBody caps a request body: issuing a certificate needs a few hundred bytes.
const maxBody = 1 << 16 // 64 KiB

func decodeJSON(r *http.Request, v any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil // an empty body means "all defaults"
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid JSON body: %w", err)
	}
	return nil
}

// statusFor maps a ca package error onto an HTTP status code.
func statusFor(err error) (int, string) {
	switch {
	case errors.Is(err, ca.ErrNotFound):
		return http.StatusNotFound, "not_found"
	case errors.Is(err, ca.ErrExists):
		return http.StatusConflict, "already_exists"
	case errors.Is(err, ca.ErrRevoked):
		return http.StatusGone, "already_revoked"
	case errors.Is(err, ca.ErrReservedID):
		return http.StatusConflict, "reserved_id"
	case errors.Is(err, ca.ErrNotInitialized):
		return http.StatusServiceUnavailable, "ca_not_initialized"
	case errors.Is(err, ca.ErrExpired):
		return http.StatusForbidden, "ca_expired"
	default:
		return http.StatusBadRequest, "invalid_request"
	}
}

func fail(w http.ResponseWriter, err error) {
	status, code := statusFor(err)
	writeErr(w, status, code, "%v", err)
}

// ---------------------------------------------------------------- misc

// buildVersion reports the module version for /healthz, best effort.
func buildVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "dev"
	}
	if bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

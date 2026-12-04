package web

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"minissl/internal/ca"
)

// csrfField is the hidden input every mutating form carries.
const csrfField = "_csrf"

// pageData is what every template sees. Data carries the page-specific model.
// S is the session, which the templates need to mint the single-use value of
// each form they render (see formToken and checkForm).
type pageData struct {
	Title string
	Path  string
	Auth  bool
	S     *session
	CSRF  string
	Msg   string
	Err   string
	Data  any
}

// pageNames are the templates in assets/, each of which defines "content";
// layout.html defines the shell and is parsed into every one of them.
var pageNames = []string{
	"overview", "ca", "certs", "cert", "issue", "result", "crl", "status",
	"login", "error",
}

func loadTemplates(h *Handler) map[string]*template.Template {
	fm := funcMap()
	// form mints the single-use value of one form, bound to the path it posts to.
	fm["form"] = h.formToken
	base := template.Must(template.New("layout").Funcs(fm).
		ParseFS(assetsFS, "assets/layout.html"))
	pages := map[string]*template.Template{}
	for _, name := range pageNames {
		t := template.Must(base.Clone())
		template.Must(t.ParseFS(assetsFS, "assets/"+name+".html"))
		pages[name] = t
	}
	return pages
}

func funcMap() template.FuncMap {
	return template.FuncMap{
		"time":   fmtTime,
		"date":   func(v time.Time) string { return v.UTC().Format("2006-01-02") },
		"ago":    fmtAgo,
		"days":   fmtDays,
		"join":   strings.Join,
		"lower":  strings.ToLower,
		"upper":  strings.ToUpper,
		"active": activeClass,
		"path":   url.PathEscape,
		"keys":   sortedKeys,
	}
}

// sortedKeys renders a config map for the status page: field names in order.
func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// certHref is the address of a certificate page. The issue form lives at
// /certs/new — and the CA derives that same id from a "dns:new" name when the
// field is left blank — so a certificate of that id is reached through the
// /certs/id/ alias, which serves every id without ambiguity.
func certHref(id string) string {
	if id == issueID {
		return Prefix + "/certs/id/" + url.PathEscape(id)
	}
	return Prefix + "/certs/" + url.PathEscape(id)
}

// activeClass marks the current page in the navigation.
func activeClass(path, prefix string) string {
	if path == prefix || (prefix != "/" && strings.HasPrefix(path, prefix)) {
		return "on"
	}
	return ""
}

func fmtTime(v time.Time) string {
	if v.IsZero() {
		return "—"
	}
	return v.UTC().Format("2006-01-02 15:04:05") + " UTC"
}

// fmtAgo renders a time relative to now, in the unit a human would pick for the
// span. The span is rounded, not truncated: a certificate 824.99 days out is
// "825 days", not "824 days", and a label must not tick down as you read it.
func fmtAgo(v time.Time) string {
	if v.IsZero() {
		return "—"
	}
	d := time.Until(v)
	future := d > 0
	abs := d
	if !future {
		abs = -d
	}
	var s string
	switch {
	case abs < time.Minute:
		s = "now"
	case abs < time.Hour:
		s = strconv.Itoa(int(math.Round(abs.Minutes()))) + "m"
	case abs < 24*time.Hour:
		s = strconv.Itoa(int(math.Round(abs.Hours()))) + "h"
	case abs < 365*24*time.Hour:
		s = strconv.Itoa(int(math.Round(abs.Hours()/24))) + "d"
	default:
		s = fmt.Sprintf("%.1fy", abs.Hours()/24/365)
	}
	if s == "now" {
		return s
	}
	if future {
		return "in " + s
	}
	return s + " ago"
}

// fmtDays renders the days left of a validity, rounded: "825 days", "1 day",
// "less than a day", "5 days over".
func fmtDays(until time.Time) string {
	d := math.Round(time.Until(until).Hours() / 24)
	switch {
	case d > 1:
		return fmt.Sprintf("%.0f days", d)
	case d == 1:
		return "1 day"
	case d == 0:
		return "less than a day"
	default:
		return fmt.Sprintf("%.0f days over", -d)
	}
}

// render executes a page template into a buffer first, so a template that
// fails halfway cannot leave a half-written page on the wire.
func (h *Handler) render(w http.ResponseWriter, r *http.Request, status int, page string, d pageData) {
	t, ok := h.pages[page]
	if !ok {
		h.renderError(w, r, nil, http.StatusInternalServerError,
			fmt.Sprintf("no %s template", page))
		return
	}
	if d.Title == "" {
		d.Title = page
	}
	d.Path = r.URL.Path
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", d); err != nil {
		h.log.Error("render failed", "page", page, "err", err)
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (h *Handler) renderError(w http.ResponseWriter, r *http.Request, s *session, status int, msg string) {
	h.render(w, r, status, "error", pageData{
		Title: "Error",
		Auth:  s != nil,
		S:     s,
		CSRF:  h.csrfOf(s),
		Err:   msg,
	})
}

// fail maps a ca error onto a status and a page, the same mapping the API uses.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, s *session, err error) {
	status, _ := statusFor(err)
	h.renderError(w, r, s, status, fmt.Sprintf("%v", err))
}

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

// csrfOf is the form value of a session, empty for a bearer-authenticated
// caller, which sends no forms of its own and is exempt from the check.
func (h *Handler) csrfOf(s *session) string {
	if s == nil {
		return ""
	}
	return s.csrf()
}

// certRow is one line of the certificate table: a record plus what the
// templates ask of it, computed once so the markup stays free of logic.
type certRow struct {
	*ca.Record
	Href     string // the address of the page (an alias for the id "new")
	Base     string // the canonical prefix of this certificate's mutation routes
	Expired  bool
	Expiring bool
	Revoked  bool
	Server   bool
}

func rowOf(rec *ca.Record) certRow {
	now := time.Now()
	return certRow{
		Record:   rec,
		Href:     certHref(rec.ID),
		Base:     Prefix + "/certs/" + url.PathEscape(rec.ID),
		Expired:  rec.Expired(now),
		Expiring: !rec.Expired(now) && time.Until(rec.NotAfter) < 30*24*time.Hour,
		Revoked:  rec.Status == ca.StatusRevoked,
		Server:   rec.Kind == ca.KindServer,
	}
}

func rowsOf(recs []*ca.Record) []certRow {
	out := make([]certRow, 0, len(recs))
	for _, rec := range recs {
		out = append(out, rowOf(rec))
	}
	return out
}

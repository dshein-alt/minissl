package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// session is one logged-in browser: a random nonce plus the validity window
// signed into the cookie. The nonce is the session's identity: the CSRF value
// is derived from it, so no server-side session store is needed.
type session struct {
	Nonce string
	Iat   int64
	Exp   int64 // end of the idle window
	Abs   int64 // hard deadline, moving the window does not extend it

	// key is the signing key derived from the token that admitted this session.
	// Carrying it on the session is what keeps a request honest across a rotation:
	// the credential that was checked and the key that signs the ticket are one
	// snapshot, never two reads of config.json with a rotation in between.
	key []byte
}

func newSession(key []byte) *session {
	now := time.Now()
	b := make([]byte, 16)
	rand.Read(b) // cannot fail as of Go 1.24
	return &session{
		Nonce: hex.EncodeToString(b),
		Iat:   now.Unix(),
		Exp:   now.Add(sessionIdle).Unix(),
		Abs:   now.Add(sessionAbs).Unix(),
		key:   key,
	}
}

// needsRenew reports a session past half of its idle window, so a page load
// slides the window before it can expire under a working user.
func (s *session) needsRenew() bool {
	return time.Now().Unix()+int64(sessionRenew.Seconds()) > s.Exp
}

// renewed is the same session with a fresh idle window, never past the hard
// deadline.
func (s *session) renewed() *session {
	out := *s
	out.Exp = time.Now().Add(sessionIdle).Unix()
	if out.Exp > s.Abs {
		out.Exp = s.Abs
	}
	return &out
}

func (s *session) valid() bool {
	now := time.Now().Unix()
	return now < s.Exp && now < s.Abs && s.Iat <= now+60 && s.Nonce != ""
}

// csrf is the form value of this session: derived from its signing key and the
// nonce, so it is stateless, unforgeable and never stored.
func (s *session) csrf() string {
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte("csrf\x00"))
	mac.Write([]byte(s.Nonce))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

// ticket is the cookie value: the session fields and their signature, dot
// separated.
func (h *Handler) ticket(s *session) string {
	payload := s.Nonce + "." + strconv.FormatInt(s.Iat, 10) + "." +
		strconv.FormatInt(s.Exp, 10) + "." + strconv.FormatInt(s.Abs, 10)
	return payload + "." + h.sign(payload, s.key)
}

// parseTicket verifies a cookie value and returns the session it carries, or
// nil when it is not one this process signed, is expired, or was edited.
func (h *Handler) parseTicket(value string, key []byte) *session {
	parts := strings.Split(value, ".")
	if len(parts) != 5 {
		return nil
	}
	payload := strings.Join(parts[:4], ".")
	sig := h.sign(payload, key)
	if subtle.ConstantTimeCompare([]byte(sig), []byte(parts[4])) != 1 {
		return nil
	}
	iat, err1 := strconv.ParseInt(parts[1], 10, 64)
	exp, err2 := strconv.ParseInt(parts[2], 10, 64)
	abs, err3 := strconv.ParseInt(parts[3], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil
	}
	s := &session{Nonce: parts[0], Iat: iat, Exp: exp, Abs: abs, key: key}
	if !s.valid() {
		return nil
	}
	return s
}

func (h *Handler) sign(payload string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// signingKey is the key a ticket, a CSRF value and a form token are signed with:
// the per-process key mixed with the API token that admits the caller. Rotating
// or clearing that token — `minissl token --rotate`, an edit to config.json —
// therefore ends every live browser session at once, on the next request, and
// not at some point up to 24 hours later: the tickets it signed stop verifying.
//
// The token is a parameter, not a fresh read: a request that checked a caller
// against one token must sign with that same token, or a rotation landing
// between the two halves of the request would hand out a ticket the rotation was
// meant to prevent (see authenticate).
func (h *Handler) signingKey(token string) []byte {
	sum := sha256.Sum256(append(append([]byte("session\x00"), h.key...), []byte(token)...))
	return sum[:]
}

// ---------------------------------------------------------------- form tokens

// formField names the single-use value every mutating form carries, next to the
// per-session _csrf.
const formField = "_form"

// maxSpent bounds what the spent tokens cost: the oldest are forgotten first,
// and a token that old belongs to a page nobody is submitting from.
const maxSpent = 4096

// formToken mints the value of one form on one page: bound to the session, to
// the path the form posts to, and to the session's deadline, so it cannot be
// lifted from another page, another session or another installation.
func (h *Handler) formToken(s *session, action string) string {
	if s == nil {
		return ""
	}
	// The random tail is what makes a page render, not a session and a path, the
	// unit of a form: reloading the page and submitting again is a new form and
	// works, while resending the very same response is not.
	var b [8]byte
	rand.Read(b[:]) // cannot fail as of Go 1.24
	body := s.Nonce + "|" + strconv.FormatInt(s.Abs, 10) + "|" + action + "|" + hex.EncodeToString(b[:])
	return body + "." + h.sign("form|"+body, s.key)
}

// checkForm verifies the value a form carried and spends it: true the first time
// that form is submitted, false every time after. A browser that resubmits a
// POST — the "resend the form?" prompt after a reload of a result page — meets a
// spent value and is refused, so one click on Issue cannot issue twice and one
// renewal cannot supersede the certificate the user is holding.
func (h *Handler) checkForm(r *http.Request, s *session) bool {
	if s == nil {
		return false
	}
	tok := r.PostFormValue(formField)
	i := strings.LastIndex(tok, ".")
	if i < 0 {
		return false
	}
	body, sig := tok[:i], tok[i+1:]
	if subtle.ConstantTimeCompare([]byte(h.sign("form|"+body, s.key)), []byte(sig)) != 1 {
		return false
	}
	nonce, rest, ok := strings.Cut(body, "|")
	if !ok || nonce != s.Nonce {
		return false
	}
	exp, rest, ok := strings.Cut(rest, "|")
	if !ok || exp != strconv.FormatInt(s.Abs, 10) {
		return false
	}
	action, tail, ok := strings.Cut(rest, "|")
	if !ok || action != r.URL.Path || tail == "" {
		return false
	}
	return h.spend(tok)
}

// spend records a token, reporting whether it was fresh.
func (h *Handler) spend(tok string) bool {
	h.formMu.Lock()
	defer h.formMu.Unlock()
	if h.spent == nil {
		h.spent = map[string]struct{}{}
	}
	if _, dup := h.spent[tok]; dup {
		return false
	}
	h.spent[tok] = struct{}{}
	h.order = append(h.order, tok)
	if len(h.order) > maxSpent {
		oldest := h.order[0]
		h.order = h.order[1:]
		delete(h.spent, oldest)
	}
	return true
}

// setCookie installs the session cookie: HttpOnly (no script can read it, and
// there is no script), SameSite=Strict (the CSRF defence), scoped to the interface, and
// Secure when the request arrived over TLS.
func (h *Handler) setCookie(w http.ResponseWriter, r *http.Request, s *session) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    h.ticket(s),
		Path:     "/",
		MaxAge:   int(time.Unix(s.Exp, 0).Sub(time.Now()).Seconds()),
		Expires:  time.Unix(s.Exp, 0).UTC(),
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})
}

func (h *Handler) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

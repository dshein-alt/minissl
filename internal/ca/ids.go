package ca

import (
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// SANs is a parsed set of subject alternative names.
type SANs struct {
	DNS    []string
	IPs    []net.IP
	Emails []string
	URIs   []string
}

func (s SANs) empty() bool {
	return len(s.DNS) == 0 && len(s.IPs) == 0 && len(s.Emails) == 0 && len(s.URIs) == 0
}

// List renders the set back into the "dns:x" / "ip:x" form used in records and
// in the configuration.
func (s SANs) List() []string { return s.all() }

// all renders the set back into the "dns:x" / "ip:x" form used in records.
func (s SANs) all() []string {
	out := make([]string, 0, len(s.DNS)+len(s.IPs)+len(s.Emails)+len(s.URIs))
	for _, v := range s.DNS {
		out = append(out, "dns:"+v)
	}
	for _, v := range s.IPs {
		out = append(out, "ip:"+v.String())
	}
	for _, v := range s.Emails {
		out = append(out, "email:"+v)
	}
	for _, v := range s.URIs {
		out = append(out, "uri:"+v)
	}
	return out
}

// ParseSANs turns "dns:api.local", "ip:127.0.0.1", "email:a@b", "uri:https://x"
// entries into a SANs set. An entry with no prefix is guessed: an IP literal
// becomes an IP SAN, anything else a DNS SAN, which keeps the common case short
// (`--san api.local`). Wildcards ("*.local") are valid DNS SANs.
func ParseSANs(in []string) (SANs, error) {
	var s SANs
	seen := map[string]bool{}
	add := func(kind, val string) error {
		val = strings.TrimSpace(val)
		if val == "" {
			return fmt.Errorf("empty %s subject alternative name", kind)
		}
		key := kind + ":" + strings.ToLower(val)
		if seen[key] {
			return nil
		}
		seen[key] = true
		switch kind {
		case "dns":
			if err := validDNSName(val); err != nil {
				return err
			}
			s.DNS = append(s.DNS, val)
		case "ip":
			ip := net.ParseIP(val)
			if ip == nil {
				return fmt.Errorf("%q is not an IP address", val)
			}
			s.IPs = append(s.IPs, ip)
		case "email":
			if _, err := mail.ParseAddress(val); err != nil {
				return fmt.Errorf("%q is not an email address: %w", val, err)
			}
			s.Emails = append(s.Emails, val)
		case "uri":
			u, err := url.Parse(val)
			if err != nil || u.Scheme == "" {
				return fmt.Errorf("%q is not a URI", val)
			}
			s.URIs = append(s.URIs, val)
		default:
			return fmt.Errorf("unknown subject alternative name type %q (use dns:, ip:, email: or uri:)", kind)
		}
		return nil
	}

	for _, raw := range in {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		kind, val := "", raw
		if i := strings.IndexByte(raw, ':'); i > 0 && i <= 5 {
			k := strings.ToLower(raw[:i])
			switch k {
			case "dns", "ip", "email", "uri":
				kind, val = k, raw[i+1:]
			}
		}
		if kind == "" { // no prefix: guess
			if net.ParseIP(raw) != nil {
				kind = "ip"
			} else {
				kind = "dns"
			}
		}
		if err := add(kind, val); err != nil {
			return SANs{}, err
		}
	}
	return s, nil
}

// uriURLs parses the URI SANs into the form crypto/x509 wants.
func (s SANs) uriURLs() ([]*url.URL, error) {
	out := make([]*url.URL, 0, len(s.URIs))
	for _, raw := range s.URIs {
		u, err := url.Parse(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid URI subject alternative name %q: %w", raw, err)
		}
		out = append(out, u)
	}
	return out, nil
}

var dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// validDNSName accepts absolute and wildcard DNS names.
func validDNSName(name string) error {
	if len(name) > 253 {
		return fmt.Errorf("DNS name %q is longer than 253 characters", name)
	}
	labels := strings.Split(strings.TrimSuffix(name, "."), ".")
	if len(labels) == 0 || name == "" {
		return fmt.Errorf("empty DNS name")
	}
	for i, l := range labels {
		if i == 0 && l == "*" { // wildcard leftmost label, as in *.example.com
			continue
		}
		if !dnsLabel.MatchString(l) {
			return fmt.Errorf("DNS name %q has an invalid label %q", name, l)
		}
	}
	return nil
}

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// validID guards the client directory name: ids become path components under
// state/clients, so traversal and separators are refused here.
func validID(id string) error {
	if !idPattern.MatchString(id) {
		return fmt.Errorf("invalid id %q: use lower-case letters, digits, dot, dash and underscore, at most 64 characters, starting with a letter or digit", id)
	}
	return nil
}

// reservedIDs never name a client directory.
var reservedIDs = map[string]bool{IDServer: true, "ca": true, "root": true}

// DeriveID picks an id for a certificate when the caller did not give one:
// the first SAN, with characters that are unfriendly in a path replaced.
func DeriveID(sans []string) string {
	for _, s := range sans {
		v := strings.TrimPrefix(strings.TrimPrefix(s, "dns:"), "ip:")
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		v = strings.NewReplacer("*", "_", "/", "-", ":", "-", " ", "-").Replace(v)
		v = strings.Trim(v, ".-_")
		if v == "" {
			continue
		}
		if len(v) > 64 {
			v = v[:64]
		}
		if strings.ToLower(v) == v {
			return v
		}
		return strings.ToLower(v)
	}
	return ""
}

// reasonCodes maps the canonical RFC 5280 CRL reason names to their codes.
var reasonCodes = map[string]int{
	"unspecified":          0,
	"keyCompromise":        1,
	"caCompromise":         2,
	"affiliationChanged":   3,
	"superseded":           4,
	"cessationOfOperation": 5,
	"certificateHold":      6,
	"removeFromCRL":        8,
	"privilegeWithdrawn":   9,
	"aaCompromise":         10,
}

// reasonLookup is reasonCodes keyed by a normalised name, so the CLI accepts
// keycompromise, key-compromise and KeyCompromise alike.
var reasonLookup = func() map[string]int {
	m := map[string]int{}
	for name, code := range reasonCodes {
		m[normaliseReason(name)] = code
	}
	return m
}()

var reasonNames = func() map[int]string {
	m := map[int]string{}
	for name, code := range reasonCodes {
		m[code] = name
	}
	return m
}()

func normaliseReason(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", ""))
}

// ParseReason maps a revocation reason name (case-, dash- and space-insensitive)
// to its RFC 5280 code and canonical name.
func ParseReason(s string) (int, string, error) {
	if strings.TrimSpace(s) == "" {
		return 0, "unspecified", nil
	}
	code, ok := reasonLookup[normaliseReason(s)]
	if !ok {
		names := make([]string, 0, len(reasonCodes))
		for k := range reasonCodes {
			names = append(names, k)
		}
		return 0, "", fmt.Errorf("unknown revocation reason %q (known: %s)", s, strings.Join(sortedNames(names), ", "))
	}
	return code, ReasonName(code), nil
}

// ReasonName returns the canonical name of a revocation reason code.
func ReasonName(code int) string {
	if n, ok := reasonNames[code]; ok {
		return n
	}
	return "unspecified"
}

func sortedNames(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// ParseDuration parses a certificate lifetime: "825" (a bare number is days),
// "3650d", "2w", and anything time.ParseDuration understands ("720h", "30m",
// "1h30m"). Certificate lifetimes are counted in days, which Go's units stop
// at, hence the d and w suffixes handled here.
func ParseDuration(s string) (time.Duration, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil { // bare number: days
		return days(n)
	}
	last := s[len(s)-1]
	if num := s[:len(s)-1]; len(num) > 0 {
		var per float64
		switch last {
		case 'd':
			per = 1
		case 'w':
			per = 7
		}
		if per > 0 {
			if n, err := strconv.ParseFloat(num, 64); err == nil {
				return days(n * per)
			}
		}
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q (use 825, 825d, 2w, 720h, 30m ...)", s)
	}
	return d, nil
}

func days(n float64) (time.Duration, error) {
	if n <= 0 {
		return 0, fmt.Errorf("duration must be positive")
	}
	if n > 36500 {
		return 0, fmt.Errorf("duration of %g days is longer than a century", n)
	}
	return time.Duration(n * float64(24*time.Hour)), nil
}

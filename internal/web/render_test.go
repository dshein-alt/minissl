package web

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"minissl/internal/ca"
)

// The formatters run inside every page, so a wrong one is a wrong page: these
// are the units the markup prints.

func TestFmtAgo(t *testing.T) {
	now := time.Now()
	cases := []struct {
		d    time.Duration
		want string
	}{
		{30 * time.Second, "now"},
		{-30 * time.Second, "now"},
		{5 * time.Minute, "in 5m"},
		{-5 * time.Minute, "5m ago"},
		{3 * time.Hour, "in 3h"},
		{-3 * time.Hour, "3h ago"},
		{7 * 24 * time.Hour, "in 7d"},
		{-7 * 24 * time.Hour, "7d ago"},
		{300 * 24 * time.Hour, "in 300d"},
		{400 * 24 * time.Hour, "in 1.1y"},
		{-400 * 24 * time.Hour, "1.1y ago"},
	}
	for _, c := range cases {
		if got := fmtAgo(now.Add(c.d)); got != c.want {
			t.Errorf("fmtAgo(now%v) = %q, want %q", c.d, got, c.want)
		}
	}
	if got := fmtAgo(time.Time{}); got != "—" {
		t.Errorf("fmtAgo(zero) = %q, want an em dash", got)
	}
}

func TestFmtDays(t *testing.T) {
	now := time.Now()
	cases := []struct {
		d    time.Duration
		want string
	}{
		{825 * 24 * time.Hour, "825 days"},
		{24 * time.Hour, "1 day"},
		{36 * time.Hour, "1 day"},
		{30 * time.Minute, "less than a day"},
		{-5 * 24 * time.Hour, "5 days over"},
	}
	for _, c := range cases {
		if got := fmtDays(now.Add(c.d)); got != c.want {
			t.Errorf("fmtDays(now%v) = %q, want %q", c.d, got, c.want)
		}
	}
}

func TestFmtTime(t *testing.T) {
	if got := fmtTime(time.Time{}); got != "—" {
		t.Errorf("fmtTime(zero) = %q", got)
	}
	got := fmtTime(time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC))
	if got != "2026-03-04 05:06:07 UTC" {
		t.Errorf("fmtTime = %q", got)
	}
}

func TestActiveClass(t *testing.T) {
	cases := []struct {
		path, prefix, want string
	}{
		{"/", "/", "on"},
		{Prefix + "/certs", "/", ""}, // the root link is not a subtree
		{Prefix + "/certs/api.local", Prefix + "/certs", "on"},
		{Prefix + "/ca", Prefix + "/certs", ""},
		{Prefix + "/crl", Prefix + "/crl", "on"},
	}
	for _, c := range cases {
		if got := activeClass(c.path, c.prefix); got != c.want {
			t.Errorf("activeClass(%q, %q) = %q, want %q", c.path, c.prefix, got, c.want)
		}
	}
}

func TestSplitLines(t *testing.T) {
	// A line break, a space or a tab separates names. A comma does not: it is legal
	// inside a URI SAN, and splitting on it would turn one identity into several and
	// issue a certificate for names nobody asked for.
	got := splitLines("dns:a.local\n ip:b\ndns:c\n\n")
	want := []string{"dns:a.local", "ip:b", "dns:c"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("splitLines = %q, want %q", got, want)
	}
	uri := splitLines("uri:https://example.test/a,b?c=1\nip:127.0.0.1")
	if len(uri) != 2 || uri[0] != "uri:https://example.test/a,b?c=1" {
		t.Errorf("a comma split one URI SAN into %q", uri)
	}
	// A space is legal inside a quoted mailbox, and the CA accepts it: the form
	// must hand the line over whole, not as two names.
	mail := splitLines("email:\"a b\"@example.test\ndns:c.local")
	if len(mail) != 2 || mail[0] != "email:\"a b\"@example.test" {
		t.Errorf("a space split one email SAN into %q", mail)
	}
	if len(splitLines("  \n \n")) != 0 {
		t.Error("blank input must yield no names")
	}
}

func TestKeyUsageString(t *testing.T) {
	got := keyUsageString(x509.KeyUsageCertSign | x509.KeyUsageCRLSign)
	if got != "certificate sign, CRL sign" {
		t.Errorf("keyUsageString = %q", got)
	}
	if got := keyUsageString(0); got != "none" {
		t.Errorf("keyUsageString(0) = %q", got)
	}
}

func TestLifetime(t *testing.T) {
	h := New(&ca.CA{}, Options{}) // a lifetime reads no state
	for _, tc := range []struct {
		in   string
		want time.Duration
	}{
		{"", 0},
		{"825", 825 * 24 * time.Hour},
		{"2w", 14 * 24 * time.Hour},
		{"720h", 720 * time.Hour},
	} {
		got, err := h.lifetime(tc.in)
		if err != nil {
			t.Errorf("lifetime(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("lifetime(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
	if _, err := h.lifetime("tomorrow"); err == nil {
		t.Error("lifetime(tomorrow) must be refused")
	}
}

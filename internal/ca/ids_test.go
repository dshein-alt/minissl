package ca

import (
	"testing"
	"time"
)

func TestParseSANs(t *testing.T) {
	sans, err := ParseSANs([]string{
		"dns:api.local", "ip:127.0.0.1", "ip:::1", "email:a@b.local",
		"uri:https://api.local/v1", "*.wild.local", "10.0.0.1", "DNS:UP.local",
		"dns:api.local", // duplicate
	})
	if err != nil {
		t.Fatalf("ParseSANs: %v", err)
	}
	if len(sans.DNS) != 3 { // api.local is passed twice and deduplicated
		t.Errorf("DNS SANs = %v, want 3 entries", sans.DNS)
	}
	if len(sans.IPs) != 3 {
		t.Errorf("IP SANs = %v, want 3 entries", sans.IPs)
	}
	if len(sans.Emails) != 1 || len(sans.URIs) != 1 {
		t.Errorf("email/uri SANs = %v / %v, want one each", sans.Emails, sans.URIs)
	}
	if got := sans.all(); len(got) != 8 {
		t.Errorf("rendered SANs = %v, want 8 entries", got)
	}

	for _, bad := range []string{"ip:not-an-ip", "dns:bad..name", "dns:-bad", "uri:nonsense", "email:not an address"} {
		if _, err := ParseSANs([]string{bad}); err == nil {
			t.Errorf("ParseSANs(%q) accepted an invalid value", bad)
		}
	}
	if s, err := ParseSANs(nil); err != nil || !s.empty() {
		t.Errorf("ParseSANs(nil) = %+v, %v; want an empty set", s, err)
	}
}

func TestParseDuration(t *testing.T) {
	day := 24 * time.Hour
	cases := map[string]time.Duration{
		"825":    825 * day,
		"825d":   825 * day,
		"1d":     day,
		"2w":     14 * day,
		"720h":   720 * time.Hour,
		"1h30m":  90 * time.Minute,
		"3650D":  3650 * day,
		"1.5d":   36 * time.Hour,
		" 30 d ": 0, // the space form is not accepted: 0 marks "check the error"
	}
	for in, want := range cases {
		got, err := ParseDuration(in)
		if want == 0 {
			if err == nil {
				t.Errorf("ParseDuration(%q) = %v, want an error", in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseDuration(%q): %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("ParseDuration(%q) = %v, want %v", in, got, want)
		}
	}
	for _, bad := range []string{"", "abc", "0d", "-5d", "999999d"} {
		if _, err := ParseDuration(bad); err == nil {
			t.Errorf("ParseDuration(%q) accepted an invalid lifetime", bad)
		}
	}
}

func TestParseReason(t *testing.T) {
	cases := map[string]int{
		"":                     0,
		"unspecified":          0,
		"keyCompromise":        1,
		"keycompromise":        1,
		"key-compromise":       1,
		"KEYCOMPROMISE":        1,
		"superseded":           4,
		"removeFromCRL":        8,
		"cessationOfOperation": 5,
	}
	for in, want := range cases {
		code, name, err := ParseReason(in)
		if err != nil {
			t.Errorf("ParseReason(%q): %v", in, err)
			continue
		}
		if code != want {
			t.Errorf("ParseReason(%q) = %d, want %d", in, code, want)
		}
		if name != ReasonName(want) {
			t.Errorf("ParseReason(%q) canonical name = %q, want %q", in, name, ReasonName(want))
		}
	}
	if _, _, err := ParseReason("nope"); err == nil {
		t.Error("ParseReason accepted an unknown reason")
	}
}

func TestDeriveID(t *testing.T) {
	cases := map[string]string{
		"dns:api.local":    "api.local",
		"ip:127.0.0.1":     "127.0.0.1",
		"dns:*.Wild.local": "wild.local",
		"":                 "",
	}
	for in, want := range cases {
		if got := DeriveID([]string{in}); got != want {
			t.Errorf("DeriveID(%q) = %q, want %q", in, got, want)
		}
	}
	if got := DeriveID([]string{"", "dns:second.local"}); got != "second.local" {
		t.Errorf("DeriveID skipped an empty entry: %q", got)
	}
}

func TestValidID(t *testing.T) {
	for _, ok := range []string{"a", "api.local", "db-1", "host_2", "a123"} {
		if err := validID(ok); err != nil {
			t.Errorf("validID(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "A-bad", "-lead", "../etc/passwd", "a/b", "a b", "a\nb"} {
		if err := validID(bad); err == nil {
			t.Errorf("validID(%q) accepted an unsafe id", bad)
		}
	}
}

package api

import (
	"crypto/x509"
	"testing"
	"time"

	"minissl/internal/ca"
)

// TestLeafFollowsTheConfiguration drives the TLS certificate provider of a
// server directly: a name added to the configuration by another process has to
// be served on the next handshake, without a restart, and the cache must not
// reissue the leaf on every handshake afterwards.
func TestLeafFollowsTheConfiguration(t *testing.T) {
	c, err := ca.Init(t.TempDir(), ca.InitOptions{
		PublicURL:  "http://ca.internal:19080",
		Token:      "tok",
		ServerSANs: []string{"dns:first.example"},
	})
	if err != nil {
		t.Fatalf("ca.Init: %v", err)
	}
	s := New(c, Options{Token: "tok"})

	first := serve(t, s)
	if !hasDNS(first, "first.example") {
		t.Fatalf("the first leaf lacks the configured name: %v", first.DNSNames)
	}
	if hasDNS(first, "second.example") {
		t.Fatal("the first leaf already carries a name that was never configured")
	}

	// A second process adds a name: the running server must notice.
	if err := c.SetServerSANs(append(c.ServerSANsConfig(), "dns:second.example")); err != nil {
		t.Fatal(err)
	}
	second := serve(t, s)
	if !hasDNS(second, "second.example") {
		t.Errorf("the server kept serving the old leaf after the configuration changed: %v", second.DNSNames)
	}
	if second.SerialNumber.Cmp(first.SerialNumber) == 0 {
		t.Error("the reissued leaf has the same serial, so nothing was reissued")
	}

	// The next handshakes reuse the new leaf: the cache is only dropped when the
	// configuration moves, not on every connection.
	before, _ := c.ConfigStamp()
	time.Sleep(10 * time.Millisecond)
	third := serve(t, s)
	if third.SerialNumber.Cmp(second.SerialNumber) != 0 {
		t.Error("the leaf was reissued on a handshake with no configuration change")
	}
	after, _ := c.ConfigStamp()
	if !before.Equal(after) {
		t.Log("config.json was rewritten between handshakes, which is expected to reissue")
	}
}

func serve(t *testing.T, s *Server) *x509.Certificate {
	t.Helper()
	leaf, err := s.getCertificate(nil)
	if err != nil {
		t.Fatalf("getCertificate: %v", err)
	}
	crt, err := x509.ParseCertificate(leaf.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return crt
}

func hasDNS(crt *x509.Certificate, want string) bool {
	for _, v := range crt.DNSNames {
		if v == want {
			return true
		}
	}
	return false
}

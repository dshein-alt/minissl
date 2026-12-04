package ca_test

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"minissl/internal/ca"
)

// A certificate's validity runs from the moment it is signed. The five-minute
// clock-skew allowance is a leeway behind NotBefore, not a debt taken out of the
// lifetime: a six-minute certificate that comes back with one minute left is
// already inside its own renewal window, and the CA replaces it on the spot, so a
// short lifetime can never be used for the span it names.
func TestValidityRunsFromIssuance(t *testing.T) {
	c, err := ca.Init(t.TempDir(), ca.InitOptions{Token: "tok", PublicURL: "http://localhost:19080"})
	if err != nil {
		t.Fatal(err)
	}
	for _, lifetime := range []time.Duration{6 * time.Minute, 24 * time.Hour, 825 * 24 * time.Hour} {
		res, err := c.Issue(ca.IssueRequest{ID: "x" + lifetime.String(), SANs: []string{"dns:x.local"}, Lifetime: lifetime})
		if err != nil {
			t.Fatal(err)
		}
		blk, _ := pem.Decode(res.CertPEM)
		if blk == nil {
			t.Fatal("no PEM in the issued certificate")
		}
		crt, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if left := time.Until(crt.NotAfter); left < lifetime-30*time.Second || left > lifetime+time.Second {
			t.Errorf("%s: the certificate has %s left, want about %s", lifetime, left, lifetime)
		}
		if skew := time.Since(crt.NotBefore); skew < 4*time.Minute || skew > 6*time.Minute {
			t.Errorf("%s: NotBefore is %s in the past, want the five-minute allowance", lifetime, skew)
		}
	}
}

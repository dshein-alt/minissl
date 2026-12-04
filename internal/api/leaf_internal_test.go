package api

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	"minissl/internal/ca"
)

// Renewing the CA's own leaf replaces the file on disk and puts the old serial on
// the CRL. A leaf cached in memory must not go on serving that serial to clients
// that check the CRL: the next handshake reloads it, without waiting out the hour
// the cache is kept for.
//
// And the reload must serve what the renewal asked for. A renewal for ten days is
// an explicit request; a listener that reissues it on the spot because a fixed
// 30-day window says so leaves the operator with a certificate they never asked
// for, and a serial nobody returned to them.
func TestRenewedServerLeafIsServedAsRenewed(t *testing.T) {
	c, err := ca.Init(t.TempDir(), ca.InitOptions{Token: "tok", PublicURL: "http://localhost:19080"})
	if err != nil {
		t.Fatal(err)
	}
	s := New(c, Options{Token: "tok"})

	first, err := s.serverLeaf()
	if err != nil {
		t.Fatal(err)
	}
	old := leafSerial(t, first)

	// The cache answers while nothing has changed: the same leaf, no re-read.
	again, err := s.serverLeaf()
	if err != nil {
		t.Fatal(err)
	}
	if leafSerial(t, again) != old {
		t.Fatal("the cache did not answer: every handshake is reading the disk")
	}

	const days = 10
	res, err := c.Renew(ca.IDServer, days*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	want := serialOfPEM(t, res.CertPEM)
	if want == old {
		t.Fatal("the renewal kept the serial")
	}

	got, err := s.serverLeaf()
	if err != nil {
		t.Fatal(err)
	}
	if leafSerial(t, got) != want {
		t.Fatalf("the listener serves serial %s; the renewal returned %s", leafSerial(t, got), want)
	}

	// The lifetime is the one asked for, not the default the auto-reissue would
	// have signed.
	crt, err := x509.ParseCertificate(got.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	life := crt.NotAfter.Sub(crt.NotBefore)
	if life < (days-1)*24*time.Hour || life > (days+1)*24*time.Hour {
		t.Errorf("the served leaf is valid %s, want about %d days", life, days)
	}

	// A second lookup keeps serving it: the auto-renewal window must not replace a
	// leaf that has most of its own life left.
	kept, err := s.serverLeaf()
	if err != nil {
		t.Fatal(err)
	}
	if leafSerial(t, kept) != want {
		t.Fatalf("the short leaf was replaced on the next lookup: %s, want %s", leafSerial(t, kept), want)
	}

	// The leaf on disk is the one in service.
	_, diskCert, _, err := c.Bundle(ca.IDServer)
	if err != nil {
		t.Fatal(err)
	}
	if serialOfPEM(t, diskCert) != want {
		t.Errorf("the leaf on disk is serial %s, want %s", serialOfPEM(t, diskCert), want)
	}
}

func leafSerial(t *testing.T, c *tls.Certificate) string {
	t.Helper()
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.SerialNumber.Text(16)
}

func serialOfPEM(t *testing.T, raw []byte) string {
	t.Helper()
	blk, _ := pem.Decode(raw)
	if blk == nil {
		t.Fatal("no PEM block")
	}
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return crt.SerialNumber.Text(16)
}

// A renewal for minutes, not days, is the same request: the listener serves the
// certificate that was returned, for the span that was asked for. Two things used
// to eat it — the lifetime was added to a start time five minutes in the past, so
// a six-minute leaf came out with one minute left, already inside its own renewal
// window — and the TLS cache was kept for an hour, past the life of the leaf.
func TestShortLivedServerLeafIsServed(t *testing.T) {
	for _, minutes := range []int{1, 6, 15} {
		c, err := ca.Init(t.TempDir(), ca.InitOptions{Token: "tok", PublicURL: "http://localhost:19080"})
		if err != nil {
			t.Fatal(err)
		}
		s := New(c, Options{Token: "tok"})
		if _, err := s.serverLeaf(); err != nil {
			t.Fatal(err)
		}

		lifetime := time.Duration(minutes) * time.Minute
		res, err := c.Renew(ca.IDServer, lifetime)
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.serverLeaf()
		if err != nil {
			t.Fatal(err)
		}
		if leafSerial(t, got) != serialOfPEM(t, res.CertPEM) {
			t.Fatalf("%d minutes: the listener serves %s, the renewal returned %s",
				minutes, leafSerial(t, got), serialOfPEM(t, res.CertPEM))
		}

		crt, err := x509.ParseCertificate(got.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		// The whole span is left to use, and the skew is a leeway behind, not a debt
		// taken out of the lifetime.
		if left := time.Until(crt.NotAfter); left < lifetime-30*time.Second || left > lifetime+time.Second {
			t.Errorf("%d minutes: the served leaf has %s left, want about %s", minutes, left, lifetime)
		}
		if skew := time.Since(crt.NotBefore); skew < 4*time.Minute || skew > 6*time.Minute {
			t.Errorf("%d minutes: NotBefore is %s in the past, want the five-minute allowance", minutes, skew)
		}

		// The cache is not kept past the point the leaf stops being good enough.
		s.mu.Lock()
		check := s.leafCheck
		s.mu.Unlock()
		if want := crt.NotAfter.Add(-lifetime / 3); !check.Equal(want) {
			t.Errorf("%d minutes: next cache check = %s, want %s", minutes, check, want)
		}
	}
}

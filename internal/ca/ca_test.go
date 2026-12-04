package ca_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"minissl/internal/ca"
)

// newCA builds a throwaway installation in a temporary directory.
func newCA(t *testing.T) (*ca.CA, string) {
	t.Helper()
	dir := t.TempDir()
	c, err := ca.Init(dir, ca.InitOptions{
		PublicURL: "http://localhost:19080",
		Token:     "test-token",
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	return c, dir
}

func TestInitRootCertificate(t *testing.T) {
	c, dir := newCA(t)

	root, err := c.Root()
	if err != nil {
		t.Fatalf("Root: %v", err)
	}
	if !root.IsCA {
		t.Error("the root certificate is not a CA")
	}
	if root.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Error("the root cannot sign certificates")
	}
	if root.KeyUsage&x509.KeyUsageCRLSign == 0 {
		t.Error("the root cannot sign CRLs, so CreateRevocationList would refuse it")
	}
	if root.MaxPathLen != 0 || !root.MaxPathLenZero {
		t.Errorf("the root must forbid intermediate CAs, got MaxPathLen=%d zero=%v", root.MaxPathLen, root.MaxPathLenZero)
	}
	if root.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Errorf("root signature algorithm = %v, want ECDSA-SHA256", root.SignatureAlgorithm)
	}
	if _, err := root.Verify(x509.VerifyOptions{
		Roots:     func() *x509.CertPool { p := x509.NewCertPool(); p.AddCert(root); return p }(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		t.Errorf("the self-signed root does not verify against itself: %v", err)
	}

	// The root key must not be world-readable.
	keyPath := filepath.Join(dir, "ca", "ca.key")
	st, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat root key: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("root key mode = %v, want 0600", st.Mode().Perm())
	}
}

func TestInitRefusesToOverwrite(t *testing.T) {
	_, dir := newCA(t)

	_, err := ca.Init(dir, ca.InitOptions{PublicURL: "http://x"})
	if !errors.Is(err, ca.ErrInitialized) {
		t.Fatalf("Init over an existing CA: err = %v, want ErrInitialized", err)
	}
}

func TestInitForceArchivesTheOldCA(t *testing.T) {
	c, dir := newCA(t)
	oldRoot, err := c.Root()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Issue(ca.IssueRequest{ID: "kept", SANs: []string{"dns:kept.local"}}); err != nil {
		t.Fatalf("Issue: %v", err)
	}

	c2, err := ca.Init(dir, ca.InitOptions{PublicURL: "http://x", Force: true})
	if err != nil {
		t.Fatalf("Init --force: %v", err)
	}
	newRoot, err := c2.Root()
	if err != nil {
		t.Fatal(err)
	}
	if newRoot.SerialNumber.Cmp(oldRoot.SerialNumber) == 0 {
		t.Error("--force kept the same root certificate")
	}
	// The replaced CA and the client material must survive under archive/.
	arch, err := filepath.Glob(filepath.Join(dir, "archive", "*", "ca", "ca.crt"))
	if err != nil || len(arch) != 1 {
		t.Fatalf("archived root certificate not found (glob %v, %v)", arch, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "archive", filepath.Base(filepath.Dir(filepath.Dir(arch[0]))), "clients", "kept", "key.pem")); err != nil {
		t.Errorf("the old client key was not archived: %v", err)
	}
}

func TestIssueSignsAUsableLeaf(t *testing.T) {
	c, _ := newCA(t)

	res, err := c.Issue(ca.IssueRequest{
		ID:   "api.local",
		SANs: []string{"dns:api.local", "ip:127.0.0.1", "*.wild.local"},
	})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	leaf, err := x509.ParseCertificate(derOf(t, res.CertPEM))
	if err != nil {
		t.Fatalf("the returned certificate is not DER-parseable: %v", err)
	}
	root, err := c.Root()
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   "api.local",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Errorf("the leaf does not verify against the root: %v", err)
	}
	if err := leaf.VerifyHostname("127.0.0.1"); err != nil {
		t.Errorf("the leaf does not verify for the IP SAN: %v", err)
	}
	if err := leaf.VerifyHostname("api.local"); err != nil {
		t.Errorf("the leaf does not verify for the DNS SAN: %v", err)
	}
	if err := leaf.VerifyHostname("other.local"); err == nil {
		t.Error("the leaf verified a name that is not in its SANs")
	}
	if !hasString(leaf.DNSNames, "*.wild.local") {
		t.Errorf("wildcard SAN missing from %v", leaf.DNSNames)
	}
	if leaf.Subject.CommonName != "api.local" {
		t.Errorf("common name = %q, want api.local", leaf.Subject.CommonName)
	}
	if len(leaf.CRLDistributionPoints) != 1 || leaf.CRLDistributionPoints[0] != "http://localhost:19080/crl.der" {
		t.Errorf("CRL distribution points = %v, want the configured public URL", leaf.CRLDistributionPoints)
	}
	if leaf.KeyUsage&x509.KeyUsageCertSign != 0 {
		t.Error("a leaf must not be allowed to sign certificates")
	}

	// The key returned to the caller must be the key of the certificate.
	keyBlock, _ := pem.Decode(res.KeyPEM)
	if keyBlock == nil || keyBlock.Type != "PRIVATE KEY" {
		t.Fatalf("key PEM block = %+v", keyBlock)
	}
	priv, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	ec, ok := priv.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("leaf key is %T, want ECDSA", priv)
	}
	if !ec.PublicKey.Equal(leaf.PublicKey) {
		t.Error("the returned key does not match the returned certificate")
	}
	if !strings.Contains(string(res.ChainPEM), "BEGIN CERTIFICATE") {
		t.Error("chain PEM is empty")
	}
	if n := strings.Count(string(res.ChainPEM), "BEGIN CERTIFICATE"); n != 2 {
		t.Errorf("chain has %d certificates, want leaf + root", n)
	}
}

// TestCRLDistributionPointServesDER is the interoperability property a client
// depends on: it trusts the root, reads the CRL Distribution Point out of the
// certificate, fetches that URL and hands the bytes straight to its CRL parser.
// RFC 5280 §4.2.1.13 fixes what must be waiting there — DER, at an HTTP point —
// so the point names crl.der and the bytes published under it parse as a CRL
// with no decoding step in between. A point naming the PEM copy hands a client
// ASCII armour its parser refuses, and revocation stays uncheckable through the
// certificate: the list exists, and nobody can reach it.
func TestCRLDistributionPointServesDER(t *testing.T) {
	c, dir := newCA(t)

	res, err := c.Issue(ca.IssueRequest{ID: "dp.local", SANs: []string{"dns:dp.local"}})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	leaf, err := x509.ParseCertificate(derOf(t, res.CertPEM))
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}
	if len(leaf.CRLDistributionPoints) != 1 {
		t.Fatalf("distribution points = %v, want exactly one", leaf.CRLDistributionPoints)
	}
	point := leaf.CRLDistributionPoints[0]
	if want := "http://localhost:19080/" + ca.FileCRLDER; point != want {
		t.Fatalf("distribution point = %q, want %q", point, want)
	}

	// The bytes a client gets at that URL: the file the last path element names,
	// which is what the server publishes under it.
	raw, err := os.ReadFile(filepath.Join(dir, point[strings.LastIndex(point, "/")+1:]))
	if err != nil {
		t.Fatalf("the file the point names is not there: %v", err)
	}
	if blk, _ := pem.Decode(raw); blk != nil {
		t.Errorf("the distribution point serves a PEM block (%q), not DER", blk.Type)
	}
	rl, err := x509.ParseRevocationList(raw)
	if err != nil {
		t.Fatalf("the bytes at the distribution point do not parse as a CRL: %v", err)
	}
	root, err := c.Root()
	if err != nil {
		t.Fatal(err)
	}
	if err := rl.CheckSignatureFrom(root); err != nil {
		t.Errorf("the list at the distribution point is not signed by the root: %v", err)
	}

	// The PEM copy stays published, carries the same list, and is reported as
	// the copy it is — not as the distribution point.
	pemRaw, err := os.ReadFile(filepath.Join(dir, ca.FileCRLPEM))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(pemRaw)
	if blk == nil || blk.Type != "X509 CRL" {
		t.Fatalf("%s is not an X509 CRL PEM block", ca.FileCRLPEM)
	}
	if !bytes.Equal(blk.Bytes, raw) {
		t.Error("the PEM copy and the DER at the distribution point are not the same list")
	}

	info, err := c.CurrentCRLInfo()
	if err != nil {
		t.Fatal(err)
	}
	if info.URL != point {
		t.Errorf("CRLInfo.URL = %q, want the distribution point %q", info.URL, point)
	}
	if want := "http://localhost:19080/" + ca.FileCRLPEM; info.PEMURL != want {
		t.Errorf("CRLInfo.PEMURL = %q, want %q", info.PEMURL, want)
	}
}

func TestIssueWritesTheClientBundle(t *testing.T) {
	c, dir := newCA(t)

	res, err := c.Issue(ca.IssueRequest{ID: "db-1", SANs: []string{"ip:10.0.0.11"}})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if res.Path == "" {
		t.Fatal("the record carries no directory")
	}
	for name, wantMode := range map[string]os.FileMode{
		"key.pem":   0o600,
		"cert.pem":  0o644,
		"chain.pem": 0o644,
		"meta.json": 0o644,
	} {
		st, err := os.Stat(filepath.Join(dir, "clients", "db-1", name))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if st.Mode().Perm() != wantMode {
			t.Errorf("%s mode = %v, want %v", name, st.Mode().Perm(), wantMode)
		}
	}
	rec, err := c.Get("db-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if rec.Serial != res.Serial || rec.Fingerprint != res.Fingerprint {
		t.Errorf("the stored record %s/%s does not match the result %s/%s", rec.Serial, rec.Fingerprint, res.Serial, res.Fingerprint)
	}
}

func TestIssueValidation(t *testing.T) {
	c, _ := newCA(t)

	cases := []struct {
		name string
		req  ca.IssueRequest
		want error
	}{
		{"no sans", ca.IssueRequest{ID: "x"}, nil},
		{"reserved id", ca.IssueRequest{ID: "server", SANs: []string{"dns:a"}}, ca.ErrReservedID},
		{"bad id", ca.IssueRequest{ID: "../escape", SANs: []string{"dns:a"}}, nil},
		{"bad san", ca.IssueRequest{ID: "x", SANs: []string{"ip:not-an-ip"}}, nil},
	}
	for _, tc := range cases {
		_, err := c.Issue(tc.req)
		if err == nil {
			t.Errorf("%s: expected an error", tc.name)
			continue
		}
		if tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
	}

	if _, err := c.Issue(ca.IssueRequest{ID: "dup", SANs: []string{"dns:dup.local"}}); err != nil {
		t.Fatalf("first Issue: %v", err)
	}
	if _, err := c.Issue(ca.IssueRequest{ID: "dup", SANs: []string{"dns:dup.local"}}); !errors.Is(err, ca.ErrExists) {
		t.Errorf("duplicate id: err = %v, want ErrExists", err)
	}
}

func TestRevokePublishesACRL(t *testing.T) {
	c, dir := newCA(t)

	res, err := c.Issue(ca.IssueRequest{ID: "gone", SANs: []string{"dns:gone.local"}})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	rec, info, err := c.Revoke("gone", "keyCompromise")
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if rec.Status != ca.StatusRevoked {
		t.Errorf("status = %s, want revoked", rec.Status)
	}
	if info.Revoked != 1 {
		t.Errorf("CRL reports %d revoked, want 1", info.Revoked)
	}

	rl, err := c.ParseCRL()
	if err != nil {
		t.Fatalf("ParseCRL: %v", err)
	}
	root, err := c.Root()
	if err != nil {
		t.Fatal(err)
	}
	if err := rl.CheckSignatureFrom(root); err != nil {
		t.Errorf("the CRL is not signed by the root: %v", err)
	}
	serial, _ := new(big.Int).SetString(res.Serial, 16)
	found := false
	for _, e := range rl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(serial) == 0 {
			found = true
			if e.ReasonCode != 1 {
				t.Errorf("reason code = %d, want 1 (keyCompromise)", e.ReasonCode)
			}
		}
	}
	if !found {
		t.Errorf("serial %s is missing from the CRL", res.Serial)
	}

	// Revocation is a CRL entry, never a deletion: the client keeps its keys.
	for _, name := range []string{"key.pem", "cert.pem", "chain.pem", "meta.json"} {
		if _, err := os.Stat(filepath.Join(dir, "clients", "gone", name)); err != nil {
			t.Errorf("%s was removed by revocation: %v", name, err)
		}
	}

	if _, _, err := c.Revoke("gone", "unspecified"); !errors.Is(err, ca.ErrRevoked) {
		t.Errorf("double revoke: err = %v, want ErrRevoked", err)
	}
	if _, _, err := c.Revoke("nope", "unspecified"); !errors.Is(err, ca.ErrNotFound) {
		t.Errorf("revoke of an unknown id: err = %v, want ErrNotFound", err)
	}
	if _, _, err := c.Revoke("gone", "notAReason"); err == nil {
		t.Error("an unknown revocation reason was accepted")
	}
}

func TestUnrevokeRemovesFromTheCRL(t *testing.T) {
	c, _ := newCA(t)

	res, err := c.Issue(ca.IssueRequest{ID: "hold", SANs: []string{"dns:hold.local"}})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, _, err := c.Revoke("hold", "certificateHold"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	rec, info, err := c.Unrevoke("hold")
	if err != nil {
		t.Fatalf("Unrevoke: %v", err)
	}
	if rec.Status != ca.StatusActive {
		t.Errorf("status = %s after unrevoke, want active", rec.Status)
	}
	if info.Revoked != 0 {
		t.Errorf("CRL reports %d revoked after unrevoke, want 0", info.Revoked)
	}
	rl, err := c.ParseCRL()
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := new(big.Int).SetString(res.Serial, 16)
	for _, e := range rl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(serial) == 0 {
			t.Error("the serial is still on the CRL after unrevoke")
		}
	}
}

func TestRenewSupersedesTheOldSerial(t *testing.T) {
	c, _ := newCA(t)

	old, err := c.Issue(ca.IssueRequest{ID: "web", SANs: []string{"dns:web.local"}})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	oldKey := append([]byte(nil), old.KeyPEM...)

	fresh, err := c.Renew("web", 1000*24*time.Hour)
	if err != nil {
		t.Fatalf("Renew: %v", err)
	}
	if fresh.Serial == old.Serial {
		t.Error("renewal kept the same serial number")
	}
	if !bytesEqual(fresh.KeyPEM, oldKey) {
		t.Error("renewal replaced the client's key pair")
	}
	if !fresh.NotAfter.After(old.NotAfter.Add(-time.Second)) {
		t.Errorf("renewed certificate expires %s, not later than the old %s", fresh.NotAfter, old.NotAfter)
	}

	rl, err := c.ParseCRL()
	if err != nil {
		t.Fatal(err)
	}
	oldSerial, _ := new(big.Int).SetString(old.Serial, 16)
	found := false
	for _, e := range rl.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(oldSerial) == 0 {
			found = true
			if e.ReasonCode != 4 {
				t.Errorf("reason code = %d, want 4 (superseded)", e.ReasonCode)
			}
		}
	}
	if !found {
		t.Error("the superseded serial is not on the CRL")
	}
	if rec, err := c.Get("web"); err != nil || rec.Status != ca.StatusActive {
		t.Errorf("the renewed certificate should be active, got %+v (%v)", rec, err)
	}
}

func TestSerialsAreUniqueUnderConcurrency(t *testing.T) {
	c, _ := newCA(t)

	const n = 24
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, errs[i] = c.Issue(ca.IssueRequest{
				ID:   fmt.Sprintf("c-%02d", i),
				SANs: []string{fmt.Sprintf("ip:10.9.%d.%d", i/256, i%256)},
			})
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent Issue %d: %v", i, err)
		}
	}

	certs, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range certs {
		if r.Kind == ca.KindServer {
			continue
		}
		if seen[r.Serial] {
			t.Errorf("serial %s is used twice (id %s)", r.Serial, r.ID)
		}
		seen[r.Serial] = true
	}
	if len(seen) != n {
		t.Errorf("%d distinct serials, want %d", len(seen), n)
	}
}

func TestCRLStalenessAndRefresh(t *testing.T) {
	c, _ := newCA(t)

	info, err := c.CurrentCRLInfo()
	if err != nil {
		t.Fatal(err)
	}
	if info.Stale {
		t.Error("a freshly built CRL reports itself stale")
	}
	if info.NextUpdate.Sub(info.LastUpdate) <= 0 {
		t.Errorf("NextUpdate %s is not after LastUpdate %s", info.NextUpdate, info.LastUpdate)
	}

	before := info.Number
	refreshed, err := c.RefreshCRL()
	if err != nil {
		t.Fatal(err)
	}
	if refreshed.Number <= before {
		t.Errorf("CRL number did not increase: %d -> %d", before, refreshed.Number)
	}
	if err := c.VerifyCRL(); err != nil {
		t.Errorf("VerifyCRL: %v", err)
	}
}

// TestEnsureCRLRebuildsAMissingEncoding: the DER file is the one every
// certificate advertises, so a state directory that lost it while the PEM copy
// survived must not keep answering the distribution point with an error while
// /crl.pem returns 200 — the one failure a client cannot see from the URL that
// works.
func TestEnsureCRLRebuildsAMissingEncoding(t *testing.T) {
	c, dir := newCA(t)

	for _, gone := range []string{ca.FileCRLDER, ca.FileCRLPEM} {
		if err := os.Remove(filepath.Join(dir, gone)); err != nil {
			t.Fatal(err)
		}
		if _, err := c.CRLDER(); err != nil {
			t.Fatalf("CRLDER after %s went missing: %v", gone, err)
		}
		if _, err := c.CRLPEM(); err != nil {
			t.Fatalf("CRLPEM after %s went missing: %v", gone, err)
		}
		for _, f := range []string{ca.FileCRLPEM, ca.FileCRLDER} {
			if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
				t.Errorf("%s was not rebuilt after %s went missing: %v", f, gone, err)
			}
		}
	}
}

func TestServerLeafVerifiesAgainstTheRoot(t *testing.T) {
	c, _ := newCA(t)

	certPEM, keyPEM, err := c.EnsureServerCert(0)
	if err != nil {
		t.Fatalf("EnsureServerCert: %v", err)
	}
	blk, _ := pem.Decode(certPEM)
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	root, err := c.Root()
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   "localhost",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Errorf("the server leaf does not verify for localhost: %v", err)
	}
	if !hasString(leaf.DNSNames, "localhost") {
		t.Errorf("server leaf SANs = %v, want localhost in them", leaf.DNSNames)
	}
	if len(keyPEM) == 0 {
		t.Error("no server key returned")
	}

	// A second call must reuse the leaf, not reissue it.
	again, _, err := c.EnsureServerCert(30 * 24 * time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !bytesEqual(again, certPEM) {
		t.Error("EnsureServerCert reissued a leaf that was still valid")
	}

	// A new public URL adds a name, which forces a reissue.
	if err := c.SetPublicURL("http://ca.example:19080"); err != nil {
		t.Fatal(err)
	}
	updated, _, err := c.EnsureServerCert(0)
	if err != nil {
		t.Fatalf("EnsureServerCert after a public URL change: %v", err)
	}
	if bytesEqual(updated, certPEM) {
		t.Error("the server leaf was not reissued for the new public URL")
	}
	blk, _ = pem.Decode(updated)
	leaf, err = x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !hasString(leaf.DNSNames, "ca.example") {
		t.Errorf("reissued leaf SANs = %v, want ca.example", leaf.DNSNames)
	}
}

func TestServerSANsAreConfigurable(t *testing.T) {
	dir := t.TempDir()
	c, err := ca.Init(dir, ca.InitOptions{
		PublicURL:  "http://ca.internal:19080",
		ServerSANs: []string{"dns:beta.example.ru", "ip:10.88.13.52"},
	})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	certPEM, _, err := c.EnsureServerCert(0)
	if err != nil {
		t.Fatalf("EnsureServerCert: %v", err)
	}
	leaf := parseCert(t, certPEM)
	if !hasString(leaf.DNSNames, "beta.example.ru") {
		t.Errorf("the configured FQDN is missing from the leaf SANs %v", leaf.DNSNames)
	}
	if !hasIP(leaf.IPAddresses, "10.88.13.52") {
		t.Errorf("the configured address is missing from the leaf SANs %v", leaf.IPAddresses)
	}
	// The automatic names stay: localhost and the loopback pair must keep working.
	if !hasString(leaf.DNSNames, "localhost") {
		t.Errorf("localhost disappeared from %v", leaf.DNSNames)
	}
	if !hasIP(leaf.IPAddresses, "127.0.0.1") {
		t.Errorf("127.0.0.1 disappeared from %v", leaf.IPAddresses)
	}

	// Adding an address has to reissue the leaf: the reuse check compares
	// addresses, not only DNS names.
	before, err := c.Get("server")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetServerSANs(append(c.ServerSANsConfig(), "ip:10.88.13.60")); err != nil {
		t.Fatalf("SetServerSANs: %v", err)
	}
	freshPEM, _, err := c.EnsureServerCert(0)
	if err != nil {
		t.Fatalf("EnsureServerCert after adding an address: %v", err)
	}
	fresh := parseCert(t, freshPEM)
	if !hasIP(fresh.IPAddresses, "10.88.13.60") {
		t.Errorf("the new address is missing from %v", fresh.IPAddresses)
	}
	after, err := c.Get("server")
	if err != nil {
		t.Fatal(err)
	}
	if after.Serial == before.Serial {
		t.Error("adding an IP SAN did not reissue the server leaf")
	}

	// A second call with nothing new must not churn the certificate.
	samePEM, _, err := c.EnsureServerCert(0)
	if err != nil {
		t.Fatal(err)
	}
	if !bytesEqual(samePEM, freshPEM) {
		t.Error("EnsureServerCert reissued a leaf that already covers the names")
	}

	if _, err := ca.Init(t.TempDir(), ca.InitOptions{ServerSANs: []string{"ip:not-an-ip"}}); err == nil {
		t.Error("Init accepted an invalid server name")
	}
}

func TestTokenManagement(t *testing.T) {
	dir := t.TempDir()
	c, err := ca.Init(dir, ca.InitOptions{})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if c.Token() == "" {
		t.Fatal("Init generated no token, so /v1 would be closed with no way to learn it")
	}
	if err := c.SetToken("rotated"); err != nil {
		t.Fatal(err)
	}
	again, err := ca.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if again.Token() != "rotated" {
		t.Errorf("token = %q after reopening, want rotated", again.Token())
	}
	if again.Config().Token != "" {
		t.Error("Config() must redact the token")
	}
}

func TestOpenReportsAnUninitialisedDirectory(t *testing.T) {
	if _, err := ca.Open(t.TempDir()); !errors.Is(err, ca.ErrNotInitialized) {
		t.Errorf("Open of an empty directory: err = %v, want ErrNotInitialized", err)
	}
}

func TestBundleOfAnUnknownID(t *testing.T) {
	c, _ := newCA(t)
	if _, _, _, err := c.Bundle("nope"); !errors.Is(err, ca.ErrNotFound) {
		t.Errorf("Bundle: err = %v, want ErrNotFound", err)
	}
}

// ---------------------------------------------------------------- helpers

func derOf(t *testing.T, block []byte) []byte {
	t.Helper()
	blk, _ := pem.Decode(block)
	if blk == nil {
		t.Fatalf("not PEM: %q", block)
	}
	return blk.Bytes
}

func hasIP(list []net.IP, want string) bool {
	for _, v := range list {
		if v.Equal(net.ParseIP(want)) {
			return true
		}
	}
	return false
}

func parseCert(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		t.Fatal("not PEM")
	}
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return crt
}

func hasString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A throwaway CA, a leaf under it and a list signed by it: the three documents
// the program is handed, built here so the checks below are about the answers
// and not about how a test fixture is signed.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newRoot(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "revoked example root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: crt, key: key}
}

// leaf signs a certificate with the given serial, advertising crlDP as its CRL
// Distribution Point when one is given.
func (c *testCA) leaf(t *testing.T, serial int64, crlDP string) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "api.example.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"api.example.test"},
	}
	if crlDP != "" {
		tmpl.CRLDistributionPoints = []string{crlDP}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	crt, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return crt
}

// crl signs a list carrying these entries, published an hour ago and valid
// until nextUpdate.
func (c *testCA) crl(t *testing.T, entries []x509.RevocationListEntry, nextUpdate time.Time) []byte {
	t.Helper()
	return c.crlWindow(t, entries, time.Now().Add(-time.Hour), nextUpdate)
}

// crlWindow signs a list over an explicit validity window, for the cases where
// the window itself is the subject: thisUpdate is never left in the future by
// accident, because a list published by a clock six days ahead is not a list a
// current check should accept, and a fixture that hands one over tests nothing.
func (c *testCA) crlWindow(t *testing.T, entries []x509.RevocationListEntry, thisUpdate, nextUpdate time.Time) []byte {
	t.Helper()
	if !thisUpdate.Before(nextUpdate) {
		thisUpdate = nextUpdate.Add(-time.Hour) // a list already past its deadline
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		RevokedCertificateEntries: entries,
		ThisUpdate:                thisUpdate,
		NextUpdate:                nextUpdate,
		Number:                    big.NewInt(7),
	}, c.cert, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// serverLeaf signs a TLS leaf for 127.0.0.1 under this CA: the distribution
// point of a private CA is served by a leaf that CA signed, which is the whole
// of the trust problem in fetching revocation over TLS.
func (c *testCA) serverLeaf(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "minissl.test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func writePEM(t *testing.T, dir, name, blockType string, der []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func revokedEntry(serial int64, reason int) x509.RevocationListEntry {
	return x509.RevocationListEntry{
		SerialNumber:   big.NewInt(serial),
		RevocationTime: time.Now().Add(-time.Minute),
		ReasonCode:     reason,
	}
}

// TestRunReportsARevokedSerial is the case the tool exists for: the serial is
// on the list, so the answer is 1 and the reason is the one the list carries.
func TestRunReportsARevokedSerial(t *testing.T) {
	dir := t.TempDir()
	root := newRoot(t)
	leaf := root.leaf(t, 42, "")

	caPath := writePEM(t, dir, "ca.pem", "CERTIFICATE", root.cert.Raw)
	certPath := writePEM(t, dir, "cert.pem", "CERTIFICATE", leaf.Raw)
	crlPath := filepath.Join(dir, "crl.der")
	list := root.crl(t, []x509.RevocationListEntry{revokedEntry(42, 1)}, time.Now().Add(7*24*time.Hour))
	if err := os.WriteFile(crlPath, list, 0o600); err != nil {
		t.Fatal(err)
	}

	code, err := run(io.Discard, caPath, crlPath, time.Second, certPath)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if code != exitRevoked {
		t.Errorf("exit code = %d, want %d (revoked)", code, exitRevoked)
	}
}

// TestRunReportsACertificateThatStands: the list is current and the serial is
// not on it, which is the only path that earns 0.
func TestRunReportsACertificateThatStands(t *testing.T) {
	dir := t.TempDir()
	root := newRoot(t)
	leaf := root.leaf(t, 42, "")

	caPath := writePEM(t, dir, "ca.pem", "CERTIFICATE", root.cert.Raw)
	certPath := writePEM(t, dir, "cert.pem", "CERTIFICATE", leaf.Raw)
	// The PEM copy of the list is accepted too: a file out of the state
	// directory usually is one.
	list := root.crl(t, []x509.RevocationListEntry{revokedEntry(7, 1)}, time.Now().Add(7*24*time.Hour))
	crlPath := writePEM(t, dir, "crl.pem", "X509 CRL", list)

	code, err := run(io.Discard, caPath, crlPath, time.Second, certPath)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if code != exitActive {
		t.Errorf("exit code = %d, want %d (active)", code, exitActive)
	}
}

// A list the root did not sign is not evidence: the answer is "unchecked",
// never "active".
func TestRunRefusesAListTheRootDidNotSign(t *testing.T) {
	dir := t.TempDir()
	root, other := newRoot(t), newRoot(t)
	leaf := root.leaf(t, 42, "")

	caPath := writePEM(t, dir, "ca.pem", "CERTIFICATE", root.cert.Raw)
	certPath := writePEM(t, dir, "cert.pem", "CERTIFICATE", leaf.Raw)
	crlPath := filepath.Join(dir, "crl.der")
	list := other.crl(t, nil, time.Now().Add(7*24*time.Hour))
	if err := os.WriteFile(crlPath, list, 0o600); err != nil {
		t.Fatal(err)
	}

	code, err := run(io.Discard, caPath, crlPath, time.Second, certPath)
	if err == nil {
		t.Fatalf("a foreign list was accepted; exit code %d", code)
	}
	if code != exitUncheckd {
		t.Errorf("exit code = %d, want %d (unchecked)", code, exitUncheckd)
	}
}

// A list past its nextUpdate is a list its issuer no longer stands behind: a
// revocation made since then is not in it, so silence proves nothing.
func TestRunRefusesAStaleList(t *testing.T) {
	dir := t.TempDir()
	root := newRoot(t)
	leaf := root.leaf(t, 42, "")

	caPath := writePEM(t, dir, "ca.pem", "CERTIFICATE", root.cert.Raw)
	certPath := writePEM(t, dir, "cert.pem", "CERTIFICATE", leaf.Raw)
	crlPath := filepath.Join(dir, "crl.der")
	list := root.crl(t, nil, time.Now().Add(-time.Hour))
	if err := os.WriteFile(crlPath, list, 0o600); err != nil {
		t.Fatal(err)
	}

	code, err := run(io.Discard, caPath, crlPath, time.Second, certPath)
	if err == nil {
		t.Fatalf("a stale list was accepted; exit code %d", code)
	}
	if code != exitUncheckd {
		t.Errorf("exit code = %d, want %d (unchecked)", code, exitUncheckd)
	}
}

// A certificate that does not chain to the root has no standing to be revoked.
func TestRunRefusesACertificateThatDoesNotVerify(t *testing.T) {
	dir := t.TempDir()
	root, other := newRoot(t), newRoot(t)
	leaf := other.leaf(t, 42, "")

	caPath := writePEM(t, dir, "ca.pem", "CERTIFICATE", root.cert.Raw)
	certPath := writePEM(t, dir, "cert.pem", "CERTIFICATE", leaf.Raw)
	crlPath := filepath.Join(dir, "crl.der")
	list := root.crl(t, nil, time.Now().Add(7*24*time.Hour))
	if err := os.WriteFile(crlPath, list, 0o600); err != nil {
		t.Fatal(err)
	}

	code, err := run(io.Discard, caPath, crlPath, time.Second, certPath)
	if err == nil {
		t.Fatalf("a foreign leaf was accepted; exit code %d", code)
	}
	if code != exitUncheckd {
		t.Errorf("exit code = %d, want %d (unchecked)", code, exitUncheckd)
	}
}

// TestRunFetchesTheDistributionPoint is the interoperability path: no -crl, so
// the program reads the URL out of the certificate, fetches the DER waiting
// there and answers from it. The server serves exactly what a CRL Distribution
// Point must serve, which is DER at an http URL (RFC 5280 §4.2.1.13).
func TestRunFetchesTheDistributionPoint(t *testing.T) {
	dir := t.TempDir()
	root := newRoot(t)

	var list []byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/crl.der" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(list)
	}))
	defer ts.Close()

	leaf := root.leaf(t, 42, ts.URL+"/crl.der")
	list = root.crl(t, []x509.RevocationListEntry{revokedEntry(42, 1)}, time.Now().Add(7*24*time.Hour))

	caPath := writePEM(t, dir, "ca.pem", "CERTIFICATE", root.cert.Raw)
	certPath := writePEM(t, dir, "cert.pem", "CERTIFICATE", leaf.Raw)

	code, err := run(io.Discard, caPath, "", time.Second, certPath)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if code != exitRevoked {
		t.Errorf("exit code = %d, want %d (revoked, discovered through the certificate)", code, exitRevoked)
	}

	// The same leaf, with the serial off the list, stands.
	list = root.crl(t, nil, time.Now().Add(7*24*time.Hour))
	code, err = run(io.Discard, caPath, "", time.Second, certPath)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if code != exitActive {
		t.Errorf("exit code = %d, want %d (active)", code, exitActive)
	}
}

// A certificate with no distribution point has nothing to check against, which
// is reported as an unmakeable check, not as a pass.
func TestRunReportsACertificateWithNoDistributionPoint(t *testing.T) {
	dir := t.TempDir()
	root := newRoot(t)
	leaf := root.leaf(t, 42, "")

	caPath := writePEM(t, dir, "ca.pem", "CERTIFICATE", root.cert.Raw)
	certPath := writePEM(t, dir, "cert.pem", "CERTIFICATE", leaf.Raw)

	code, err := run(io.Discard, caPath, "", time.Second, certPath)
	if err == nil {
		t.Fatalf("a leaf with no distribution point was accepted; exit code %d", code)
	}
	if code != exitUncheckd {
		t.Errorf("exit code = %d, want %d (unchecked)", code, exitUncheckd)
	}
}

// The window has two ends. A list whose thisUpdate is in the future comes from
// a clock ahead of this one: the serials missing from it are not evidence that
// they stand, so the answer is "unchecked", the same as for a stale list.
func TestRunRefusesAListFromTheFuture(t *testing.T) {
	dir := t.TempDir()
	root := newRoot(t)
	leaf := root.leaf(t, 42, "")

	caPath := writePEM(t, dir, "ca.pem", "CERTIFICATE", root.cert.Raw)
	certPath := writePEM(t, dir, "cert.pem", "CERTIFICATE", leaf.Raw)
	crlPath := filepath.Join(dir, "crl.der")
	list := root.crlWindow(t, nil, time.Now().Add(6*24*time.Hour), time.Now().Add(12*24*time.Hour))
	if err := os.WriteFile(crlPath, list, 0o600); err != nil {
		t.Fatal(err)
	}

	code, err := run(io.Discard, caPath, crlPath, time.Second, certPath)
	if err == nil {
		t.Fatalf("a list from the future was accepted; exit code %d", code)
	}
	if code != exitUncheckd {
		t.Errorf("exit code = %d, want %d (unchecked)", code, exitUncheckd)
	}
}

// TestRunFetchesOverHTTPSThePointOfAPrivateCA is the case a minissl instance
// with an https public URL hands every client it issues for: the distribution
// point is served by a leaf this CA signed, so a client that trusts the system
// store cannot open the connection and never reaches a list. The root from -ca
// goes into the transport's trust, which is what makes the check possible at
// all.
func TestRunFetchesOverHTTPSThePointOfAPrivateCA(t *testing.T) {
	dir := t.TempDir()
	root := newRoot(t)

	var list []byte
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(list)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{root.serverLeaf(t)}}
	srv.StartTLS()
	defer srv.Close()

	leaf := root.leaf(t, 42, srv.URL+"/crl.der")
	list = root.crl(t, []x509.RevocationListEntry{revokedEntry(42, 1)}, time.Now().Add(24*time.Hour))

	caPath := writePEM(t, dir, "ca.pem", "CERTIFICATE", root.cert.Raw)
	certPath := writePEM(t, dir, "cert.pem", "CERTIFICATE", leaf.Raw)

	code, err := run(io.Discard, caPath, "", 5*time.Second, certPath)
	if err != nil {
		t.Fatalf("the https point of this CA's own server: %v", err)
	}
	if code != exitRevoked {
		t.Errorf("exit code = %d, want %d (revoked, over TLS)", code, exitRevoked)
	}
}

// Trusting the root is not the same as trusting any certificate it signed as
// any host: the name in the server certificate is checked, which is the reason
// to fetch revocation over TLS rather than in the clear. The server names
// 127.0.0.1; the point here names localhost.
func TestRunChecksTheNameOfTheServerAtThePoint(t *testing.T) {
	dir := t.TempDir()
	root := newRoot(t)

	var list []byte
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(list)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{root.serverLeaf(t)}}
	srv.StartTLS()
	defer srv.Close()

	hostname := strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
	if hostname == srv.URL {
		t.Fatalf("the test server URL carries no loopback address to swap: %s", srv.URL)
	}
	leaf := root.leaf(t, 42, hostname+"/crl.der")
	list = root.crl(t, []x509.RevocationListEntry{revokedEntry(42, 1)}, time.Now().Add(24*time.Hour))

	caPath := writePEM(t, dir, "ca.pem", "CERTIFICATE", root.cert.Raw)
	certPath := writePEM(t, dir, "cert.pem", "CERTIFICATE", leaf.Raw)

	code, err := run(io.Discard, caPath, "", 5*time.Second, certPath)
	if err == nil {
		t.Fatalf("a name mismatch at the distribution point was accepted; exit code %d", code)
	}
	if code != exitUncheckd {
		t.Errorf("exit code = %d, want %d (unchecked)", code, exitUncheckd)
	}
	// The failure is the name, not the trust: the root above verified this
	// server's certificate a moment ago, over the same address.
	if !strings.Contains(err.Error(), "localhost") {
		t.Errorf("the failure is not a name mismatch: %v", err)
	}
}

func TestFetchUsesTheDefaultProxy(t *testing.T) {
	const body = "response from the proxy"
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.IsAbs() {
			http.Error(w, "expected a proxy request", http.StatusBadRequest)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}

	originalTransport := http.DefaultTransport
	transport := originalTransport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(proxyURL)
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = originalTransport })

	// Use the same loopback listener as the destination so even a direct
	// request stays local and gets a clear failure.
	got, err := fetch(proxy.URL+"/crl.der", time.Second, newRoot(t).cert)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != body {
		t.Errorf("response = %q, want %q", got, body)
	}
}

// The two encodings a CRL arrives in are both accepted, and a PEM block of
// something else is refused by name.
func TestDecodeCRLAcceptsBothEncodings(t *testing.T) {
	root := newRoot(t)
	der := root.crl(t, nil, time.Now().Add(24*time.Hour))

	got, err := decodeCRL(der)
	if err != nil {
		t.Fatalf("DER: %v", err)
	}
	if len(got) != len(der) {
		t.Errorf("DER passed through as %d bytes, want %d", len(got), len(der))
	}

	if _, err := decodeCRL(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})); err != nil {
		t.Errorf("PEM: %v", err)
	}
	if _, err := decodeCRL(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err == nil {
		t.Error("a CERTIFICATE PEM block was accepted as a CRL")
	}
	if _, err := decodeCRL([]byte("not a CRL at all")); err == nil {
		t.Error("garbage was accepted as a CRL")
	}
}

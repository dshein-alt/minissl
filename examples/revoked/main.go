// Command revoked answers the one question crypto/x509 leaves to the caller:
// is this certificate on the list that its own CRL Distribution Point
// publishes?
//
// Go's x509.Certificate.Verify builds a chain, checks signatures, validity,
// key usages, name constraints — and stops. VerifyOptions has no CRL field and
// the standard library contains no revocation check, so a Go client that wants
// one has to do the work itself: read the distribution point out of the
// certificate, fetch it, prove the list is signed by the issuer the chain runs
// through, prove the window it is valid in covers now — thisUpdate and
// nextUpdate, both ends — and look the serial up in it. That is this program,
// and the shape of it is the shape of the same check inside an application.
//
// The distribution point is the URL the certificate carries, which is DER by
// RFC 5280 §4.2.1.13 — the encoding a client is expected to hand its parser.
//
//	go build -o revoked ./examples/revoked
//	./revoked -ca ca.pem state/clients/api.local/cert.pem
//
// The exit status is the answer, so the program fits a shell script: 0 for a
// certificate that stands, 1 for one that is revoked, 2 for a check that could
// not be made. The last one is not "not revoked", which is why every step
// prints what it found instead of only the verdict — and why the binary is
// built rather than run with `go run`, which collapses every non-zero status of
// the program to 1 and erases the distinction the program exists to make.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	exitActive   = 0
	exitRevoked  = 1
	exitUncheckd = 2
)

// clockSkew is the allowance for a clock a few minutes off, the same one the
// certificates themselves are signed with: a list published by a machine
// running a minute ahead is the issuer's current list, not a forgery.
const clockSkew = 5 * time.Minute

// reasonNames are the revocation reasons of RFC 5280 §5.3.1, keyed by the
// integer a CRL entry carries.
var reasonNames = map[int]string{
	0: "unspecified", 1: "keyCompromise", 2: "CACompromise", 3: "affiliationChanged",
	4: "superseded", 5: "cessationOfOperation", 6: "certificateHold",
	8: "removeFromCRL", 9: "privilegeWithdrawn", 10: "AACompromise",
}

func main() {
	caPath := flag.String("ca", "ca.pem", "the root certificate the chain runs through, PEM")
	crlPath := flag.String("crl", "", "a CRL to check against, DER or PEM (default: fetch the certificate's distribution point)")
	timeout := flag.Duration("timeout", 10*time.Second, "how long to wait for the distribution point")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: %s [-ca ca.pem] [-crl crl.der] cert.pem\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(exitUncheckd)
	}
	code, err := run(os.Stdout, *caPath, *crlPath, *timeout, flag.Arg(0))
	if err != nil {
		fmt.Fprintln(os.Stderr, "revoked:", err)
		os.Exit(exitUncheckd)
	}
	os.Exit(code)
}

// run is main with the exits collected: it reports the verdict as an exit code
// and every step of getting there as a line of text on w.
func run(w io.Writer, caPath, crlPath string, timeout time.Duration, certPath string) (int, error) {
	leaf, err := readCertificate(certPath)
	if err != nil {
		return exitUncheckd, fmt.Errorf("read %s: %w", certPath, err)
	}
	root, err := readCertificate(caPath)
	if err != nil {
		return exitUncheckd, fmt.Errorf("read %s: %w", caPath, err)
	}
	if !root.IsCA {
		return exitUncheckd, fmt.Errorf("%s is not a CA certificate", caPath)
	}

	out := func(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }
	out("certificate  %s", certPath)
	out("subject      %s", dn(leaf.Subject))
	out("serial       %s", leaf.SerialNumber.Text(16))

	// The chain first: a certificate that does not verify has no standing to be
	// revoked at all, and a CRL from a list the root did not sign proves nothing.
	pool := x509.NewCertPool()
	pool.AddCert(root)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:     pool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}); err != nil {
		out("chain        does not verify: %v", err)
		return exitUncheckd, fmt.Errorf("the certificate does not verify against %s: %w", caPath, err)
	}
	out("chain        verifies against %s", dn(root.Subject))

	// The list: the file that was asked for, or the one the certificate points
	// at. A certificate with no distribution point has nothing to check against,
	// which is a finding, not a pass.
	var (
		der  []byte
		from string
	)
	switch {
	case crlPath != "":
		raw, err := os.ReadFile(crlPath)
		if err != nil {
			return exitUncheckd, fmt.Errorf("read %s: %w", crlPath, err)
		}
		der, err = decodeCRL(raw)
		if err != nil {
			return exitUncheckd, fmt.Errorf("read %s: %w", crlPath, err)
		}
		from = crlPath
	case len(leaf.CRLDistributionPoints) == 0:
		return exitUncheckd, fmt.Errorf("%s carries no CRL Distribution Point, so revocation cannot be checked", certPath)
	default:
		point := leaf.CRLDistributionPoints[0]
		raw, err := fetch(point, timeout, root)
		if err != nil {
			return exitUncheckd, fmt.Errorf("fetch %s: %w", point, err)
		}
		der, err = decodeCRL(raw)
		if err != nil {
			return exitUncheckd, fmt.Errorf("%s: %w", point, err)
		}
		from = point
	}
	out("crl          %s (%d bytes, DER)", from, len(der))

	rl, err := x509.ParseRevocationList(der)
	if err != nil {
		return exitUncheckd, fmt.Errorf("the bytes at %s are not a CRL: %w", from, err)
	}
	// Signed by the root the chain runs through, or it is somebody's list.
	if err := rl.CheckSignatureFrom(root); err != nil {
		return exitUncheckd, fmt.Errorf("the list from %s is not signed by %s: %w", from, caPath, err)
	}
	number := "none"
	if rl.Number != nil {
		number = rl.Number.String()
	}
	out("signature    verified against the root")
	out("crl          #%s, thisUpdate %s, nextUpdate %s, %d entries",
		number, rl.ThisUpdate.Format(time.RFC3339), rl.NextUpdate.Format(time.RFC3339),
		len(rl.RevokedCertificateEntries))

	// Both ends of the validity window, RFC 5280 §5.1.2.4. A list past its
	// nextUpdate is a list its issuer no longer stands behind: a revocation made
	// after it was published is not in it. A list whose thisUpdate is still in
	// the future is not the issuer's current list either: it comes from a clock
	// ahead of this one, and silence in it is not evidence about now.
	now := time.Now()
	if now.Add(clockSkew).Before(rl.ThisUpdate) {
		out("crl          not yet valid: thisUpdate is %s", rl.ThisUpdate.Format(time.RFC3339))
		return exitUncheckd, fmt.Errorf("the CRL's thisUpdate is in the future, so it is not the issuer's current list")
	}
	if now.After(rl.NextUpdate) {
		out("crl          stale: past nextUpdate at %s", rl.NextUpdate.Format(time.RFC3339))
		return exitUncheckd, fmt.Errorf("the CRL is past its nextUpdate, so it cannot answer for revocation")
	}

	for _, e := range rl.RevokedCertificateEntries {
		if e.SerialNumber != nil && e.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
			reason := reasonNames[e.ReasonCode]
			if reason == "" {
				reason = fmt.Sprintf("reasonCode %d", e.ReasonCode)
			}
			out("revoked      yes, at %s, reason %s", e.RevocationTime.Format(time.RFC3339), reason)
			return exitRevoked, nil
		}
	}
	out("revoked      no: the serial is not on the list")
	return exitActive, nil
}

// readCertificate reads a PEM certificate, and accepts DER as well: the files
// a client has to hand over come in both encodings.
func readCertificate(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if blk, _ := pem.Decode(raw); blk != nil {
		return x509.ParseCertificate(blk.Bytes)
	}
	return x509.ParseCertificate(raw)
}

// decodeCRL takes the bytes a distribution point returned and accepts the two
// encodings a file may hold: DER, which is what the point must serve, and PEM,
// which is what a file copied out of the state directory usually is.
func decodeCRL(raw []byte) ([]byte, error) {
	if blk, _ := pem.Decode(raw); blk != nil {
		if !strings.Contains(blk.Type, "CRL") {
			return nil, fmt.Errorf("the PEM block is %q, not a CRL", blk.Type)
		}
		return blk.Bytes, nil
	}
	if _, err := x509.ParseRevocationList(raw); err != nil {
		return nil, fmt.Errorf("not a CRL in either encoding: %w", err)
	}
	return raw, nil
}

// fetch reads a distribution point. RFC 5280 §4.2.1.13 puts DER at an HTTP
// point, so the body is taken as it arrives, with no content negotiation and no
// decoding step.
//
// The root joins the transport's trust, because the point of a private CA is
// served by a leaf that CA signed: the API's HTTPS listener answers on a
// certificate the system store has never heard of, and a revocation check that
// cannot reach its list is not a check. The system pool is kept beside it, so a
// point on a public site still verifies, and the name in the server certificate
// is checked as well: InsecureSkipVerify would leave the TLS layer proving
// nothing, which is the whole reason to fetch revocation over TLS.
func fetch(point string, timeout time.Duration, root *x509.Certificate) ([]byte, error) {
	u, err := url.Parse(point)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "http", "https":
	default:
		return nil, fmt.Errorf("%s is not an http or https distribution point", point)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pool.AddCert(root)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: timeout, Transport: transport}
	resp, err := client.Get(point)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", point, resp.Status)
	}
	// 1 MiB is far past the size of a CRL of a test CA, and bounds what a
	// server can make a client allocate.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%s answered with an empty body", point)
	}
	return raw, nil
}

func dn(n pkix.Name) string {
	parts := []string{}
	if n.CommonName != "" {
		parts = append(parts, "CN="+n.CommonName)
	}
	if len(n.Organization) > 0 {
		parts = append(parts, "O="+strings.Join(n.Organization, "/"))
	}
	if len(parts) == 0 {
		return n.ToRDNSequence().String()
	}
	return strings.Join(parts, ", ")
}

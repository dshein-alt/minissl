package ca

import (
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ServerSANs is the name set of the CA server's own TLS leaf: everything a
// client plausibly connects to, so `https://localhost:19443`, the machine's
// hostname and the configured public URL all verify against the root CA.
func (c *CA) ServerSANs() SANs {
	dns := []string{"localhost"}
	ips := []net.IP{net.IPv4(127, 0, 0, 1), net.ParseIP("::1")}

	if h, err := os.Hostname(); err == nil && h != "" {
		h = strings.TrimSuffix(h, ".")
		if net.ParseIP(h) == nil {
			dns = append(dns, h)
			if !strings.Contains(h, ".") {
				dns = append(dns, h+".local")
			}
		} else {
			ips = append(ips, net.ParseIP(h))
		}
	}
	if c.cfg.PublicURL != "" {
		if u, err := url.Parse(c.cfg.PublicURL); err == nil && u.Hostname() != "" {
			host := u.Hostname()
			if ip := net.ParseIP(host); ip != nil {
				ips = append(ips, ip)
			} else {
				dns = append(dns, host)
			}
		}
	}
	sans, err := ParseSANs(sanArgs(dns, ips))
	if err != nil {
		// Every input above is machine-generated and well-formed; a failure
		// here means the hostname is not a legal DNS name, which is rare and
		// non-fatal: fall back to the loopback pair.
		sans, _ = ParseSANs([]string{"dns:localhost", "ip:127.0.0.1", "ip:::1"})
	}
	return sans
}

// sanArgs renders DNS names and IPs back into "dns:"/"ip:" arguments.
func sanArgs(dns []string, ips []net.IP) []string {
	out := make([]string, 0, len(dns)+len(ips))
	for _, d := range dns {
		out = append(out, "dns:"+d)
	}
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		out = append(out, "ip:"+ip.String())
	}
	return out
}

// EnsureServerCert returns the PEM of the server's own TLS leaf, issuing (or
// reissuing) it when it is missing, revoked, expiring within minRemaining, or
// missing one of the names in ServerSANs.
//
// The leaf is signed by this very CA, so a client that installed ca.pem
// verifies the API over HTTPS with no extra configuration.
func (c *CA) EnsureServerCert(minRemaining time.Duration) (certPEM, keyPEM []byte, err error) {
	if minRemaining <= 0 {
		minRemaining = 30 * 24 * time.Hour
	}
	sans := c.ServerSANs()

	certPEM, keyPEM, ok := c.serverLeafUsable(minRemaining, sans)
	if ok {
		return certPEM, keyPEM, nil
	}

	var res *IssueResult
	err = c.mutate(func(db *DB) error {
		res, err = c.signAndStore(db, Record{
			ID:   IDServer,
			Kind: KindServer,
			CN:   "minissl",
			SANs: sans.all(),
			Path: filepath.ToSlash(c.ClientDir(IDServer)),
		}, sans, time.Duration(DefaultServerLifetimeDay)*24*time.Hour, nil)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return res.CertPEM, res.KeyPEM, nil
}

// serverLeafUsable reports whether the stored server leaf can stay in service.
func (c *CA) serverLeafUsable(minRemaining time.Duration, want SANs) (certPEM, keyPEM []byte, ok bool) {
	dir := c.ClientDir(IDServer)
	certPEM, err := os.ReadFile(filepath.Join(dir, FileCert))
	if err != nil {
		return nil, nil, false
	}
	keyPEM, err = os.ReadFile(filepath.Join(dir, FileKey))
	if err != nil {
		return nil, nil, false
	}
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		return nil, nil, false
	}
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, nil, false
	}
	if time.Now().Add(minRemaining).After(crt.NotAfter) {
		return nil, nil, false // expiring soon: renew it now
	}
	if !supersetOf(crt.DNSNames, want.DNS) {
		return nil, nil, false // a name was added (new hostname, new public URL)
	}
	rec, err := c.Get(IDServer)
	if err != nil || rec.Status == StatusRevoked {
		return nil, nil, false
	}
	return certPEM, keyPEM, true
}

// supersetOf reports whether have contains every name in want.
func supersetOf(have, want []string) bool {
	set := map[string]bool{}
	for _, h := range have {
		set[strings.ToLower(h)] = true
	}
	for _, w := range want {
		if !set[strings.ToLower(w)] {
			return false
		}
	}
	return true
}

// Names returns the sorted SANs of a record, for printing.
func (r *Record) Names() []string {
	out := append([]string(nil), r.SANs...)
	sort.Strings(out)
	return out
}

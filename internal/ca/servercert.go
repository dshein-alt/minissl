package ca

import (
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ServerSANs is the name set of the CA server's own TLS leaf: the names the
// operator configured with `ca init --server-san` / `minissl ca san`, plus the
// ones this machine is plausibly reached on — localhost, the loopback pair, the
// hostname and the host in public_url.
//
// This is the certificate clients verify when they connect to the API, so it is
// the one that has to carry the FQDN and the address they actually type. The
// root CA certificate carries no hostnames at all: a TLS client never matches a
// trust anchor against a name, so names belong on this leaf, never on the root.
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

	args := sanArgs(dns, ips)
	// Operator-set names come last and win: ParseSANs deduplicates, so the
	// automatic set never overrides an explicit choice.
	if extra, err := ParseSANs(c.cfg.ServerSANs); err == nil {
		args = append(args, extra.all()...)
	} else {
		slog.Warn("ignoring the configured server names", "err", err)
	}

	sans, err := ParseSANs(args)
	if err != nil {
		// Every automatic input above is machine-generated and well-formed; a
		// failure here means a configured name is not a legal DNS name, which is
		// rare and non-fatal: fall back to the loopback pair.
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

// LeafRenewDeadline starts the renewal window for a leaf signed by this CA.
// The window is at most minRemaining or one third of the lifetime after signing.
// The CA and TLS cache share this deadline.
func LeafRenewDeadline(notBefore, notAfter time.Time, minRemaining time.Duration) time.Time {
	signedAt := notBefore.Add(leafClockSkew)
	if lifetime := notAfter.Sub(signedAt); lifetime > 0 {
		minRemaining = min(minRemaining, lifetime/3)
	}
	return notAfter.Add(-minRemaining)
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
	// Renew it when the leaf is running out of life — measured against its own
	// lifetime, not a fixed window. A leaf renewed for ten days on purpose has
	// three days of margin under this rule and is left in service; a leaf of the
	// default length with less than the requested window left is replaced. A fixed
	// 30-day window would replace a ten-day renewal on the next lookup, so that
	// renewing the CA's own leaf for a short span would have no effect at all.
	if time.Now().After(LeafRenewDeadline(crt.NotBefore, crt.NotAfter, minRemaining)) {
		return nil, nil, false // expiring soon: renew it now
	}
	// A name that is configured but absent from the certificate in service
	// forces a reissue — for DNS names and for addresses alike.
	if !supersetOf(crt.DNSNames, want.DNS) || !supersetOfIPs(crt.IPAddresses, want.IPs) {
		return nil, nil, false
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

// supersetOfIPs is supersetOf over IP addresses, compared by value so that the
// 4-byte and 16-byte encodings of the same address match.
func supersetOfIPs(have []net.IP, want []net.IP) bool {
	for _, w := range want {
		if w == nil {
			continue
		}
		found := false
		for _, h := range have {
			if h.Equal(w) {
				found = true
				break
			}
		}
		if !found {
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

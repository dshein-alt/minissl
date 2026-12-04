package ca

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"sort"
	"time"
)

// buildCRL regenerates the certificate revocation list from the database and
// writes state/crl.pem and state/crl.der. It must run inside a mutation, under
// the state lock, so the CRL on disk always matches the database written with
// it in the same critical section.
func (c *CA) buildCRL(db *DB) error {
	root, key, err := c.rootKey()
	if err != nil {
		return err
	}
	entries, err := crlEntries(db)
	if err != nil {
		return err
	}

	db.CRLNumber++
	thisUpdate := time.Now().UTC().Truncate(time.Second)
	nextUpdate := thisUpdate.Add(c.cfg.crlNextUpdate())

	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		RevokedCertificateEntries: entries,
		ThisUpdate:                thisUpdate,
		NextUpdate:                nextUpdate,
		Number:                    big.NewInt(db.CRLNumber),
	}, root, key)
	if err != nil {
		return fmt.Errorf("generate CRL: %w", err)
	}
	if err := writeFileAtomic(c.path(FileCRLDER), der, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", FileCRLDER, err)
	}
	blockType := "X509 CRL"
	if err := writeFileAtomic(c.path(FileCRLPEM), pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", FileCRLPEM, err)
	}

	db.CRLUpdate = thisUpdate
	db.CRLNext = nextUpdate
	return nil
}

// crlEntries collects every serial number that must appear on the CRL: the
// revoked certificates plus the serials superseded by a renewal. The result is
// sorted by serial so regenerating the same state yields the same bytes.
func crlEntries(db *DB) ([]x509.RevocationListEntry, error) {
	type entry struct {
		serial *big.Int
		at     time.Time
		reason int
	}
	var list []entry
	seen := map[string]bool{}

	for _, r := range db.Certs {
		if r.Status != StatusRevoked {
			continue
		}
		n, ok := new(big.Int).SetString(r.Serial, 16)
		if !ok {
			return nil, fmt.Errorf("bad serial %q for %s in the database", r.Serial, r.ID)
		}
		at := r.RevokedTime()
		if at.IsZero() {
			at = r.IssuedAt
		}
		list = append(list, entry{n, at, r.ReasonCode})
		seen[r.Serial] = true
	}
	for _, s := range db.Superseded {
		if seen[s.Serial] {
			continue
		}
		n, ok := new(big.Int).SetString(s.Serial, 16)
		if !ok {
			return nil, fmt.Errorf("bad superseded serial %q for %s in the database", s.Serial, s.ID)
		}
		at := s.At
		if at.IsZero() {
			at = time.Now().UTC()
		}
		reason := s.Reason
		if reason == 0 {
			reason = reasonCodes["superseded"]
		}
		list = append(list, entry{n, at, reason})
		seen[s.Serial] = true
	}

	sort.Slice(list, func(i, j int) bool { return list[i].serial.Cmp(list[j].serial) < 0 })
	out := make([]x509.RevocationListEntry, 0, len(list))
	for _, e := range list {
		out = append(out, x509.RevocationListEntry{
			SerialNumber:   e.serial,
			RevocationTime: e.at.UTC(),
			ReasonCode:     e.reason,
		})
	}
	return out, nil
}

// crlInfo describes the CRL of a database snapshot.
func (c *CA) crlInfo(db *DB) CRLInfo {
	revoked := 0
	for _, r := range db.Certs {
		if r.Status == StatusRevoked {
			revoked++
		}
	}
	revoked += len(db.Superseded)
	return CRLInfo{
		Number:     db.CRLNumber,
		LastUpdate: db.CRLUpdate,
		NextUpdate: db.CRLNext,
		Revoked:    revoked,
		Path:       c.path(FileCRLPEM),
		URL:        c.crlURL(),
		PEMURL:     c.crlPEMURL(),
		Stale:      db.CRLUpdate.IsZero() || time.Now().UTC().After(db.CRLNext),
	}
}

// CurrentCRLInfo returns the CRL metadata of the current database.
func (c *CA) CurrentCRLInfo() (*CRLInfo, error) { return c.currentCRLInfo() }

// currentCRLInfo returns the CRL metadata of the current database.
func (c *CA) currentCRLInfo() (*CRLInfo, error) {
	var out *CRLInfo
	err := c.view(func(db *DB) error {
		info := c.crlInfo(db)
		out = &info
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// RefreshCRL regenerates the CRL unconditionally: every revocation calls it,
// and the server does it on a timer so the list never goes stale.
func (c *CA) RefreshCRL() (*CRLInfo, error) {
	if err := c.mutate(c.buildCRL); err != nil {
		return nil, err
	}
	return c.currentCRLInfo()
}

// EnsureCRL regenerates the CRL when it is missing or past its NextUpdate, so
// a server that was stopped for a week never serves an expired list.
//
// Both encodings are checked, not just the PEM one: the DER file is the bytes
// every certificate advertises, and a state directory that lost crl.der while
// crl.pem survived would go on answering the distribution point with an error
// while the PEM endpoint returned 200 — the one failure mode a client cannot
// see from the URL that works.
func (c *CA) EnsureCRL() (*CRLInfo, error) {
	info, err := c.currentCRLInfo()
	if err != nil {
		return nil, err
	}
	for _, f := range []string{FileCRLPEM, FileCRLDER} {
		if _, statErr := os.Stat(c.path(f)); statErr != nil {
			return c.RefreshCRL()
		}
	}
	if info.Stale {
		return c.RefreshCRL()
	}
	return info, nil
}

// CRLPEM returns the CRL in PEM form, what GET /crl.pem serves: the encoding
// of the file on disk, for openssl -CRLfile and for reading by eye. It is not
// the encoding of the CRL Distribution Point, which is DER.
func (c *CA) CRLPEM() ([]byte, error) {
	if _, err := c.EnsureCRL(); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(c.path(FileCRLPEM))
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// CRLDER returns the CRL in DER form, the encoding a client finds at the CRL
// Distribution Point of a certificate (RFC 5280 §4.2.1.13), so GET /crl.der is
// the URL that a leaf advertises.
func (c *CA) CRLDER() ([]byte, error) {
	if _, err := c.EnsureCRL(); err != nil {
		return nil, err
	}
	return os.ReadFile(c.path(FileCRLDER))
}

// ParseCRL returns the parsed CRL, for verification and for `minissl crl`.
func (c *CA) ParseCRL() (*x509.RevocationList, error) {
	der, err := c.CRLDER()
	if err != nil {
		return nil, err
	}
	rl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", c.path(FileCRLDER), err)
	}
	return rl, nil
}

// VerifyCRL checks the CRL signature against the root certificate: a cheap
// end-to-end proof that the list a client downloads is authentic.
func (c *CA) VerifyCRL() error {
	rl, err := c.ParseCRL()
	if err != nil {
		return err
	}
	root, err := c.Root()
	if err != nil {
		return err
	}
	return rl.CheckSignatureFrom(root)
}

package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ErrServerKeyForbidden refuses the private key of the CA's own TLS leaf. It is
// a sentinel so a caller can map it to a fixed refusal without matching on the
// text of an error, and so the guard is provable with errors.Is.
var ErrServerKeyForbidden = errors.New("the private key of the CA's own certificate is not served")

// LeafMaterialOptions selects which PEM files of one leaf ReadLeafMaterial
// opens. The zero value reads the record alone and opens no PEM file at all, so
// a metadata-only read cannot be slowed down, blocked or defeated by a file.
type LeafMaterialOptions struct {
	Cert  bool
	Key   bool
	Chain bool
}

// LeafMaterial carries the PEM files LeafMaterialOptions selected; an
// unselected field stays nil.
type LeafMaterial struct {
	CertPEM  []byte
	KeyPEM   []byte
	ChainPEM []byte
}

// ReadLeafMaterial returns one record and exactly the PEM files that are asked
// for, and nothing else.
//
// It exists because Bundle opens all three files of a client on every call: a
// caller that wants the metadata, or the certificate alone, has no reason to
// read a private key, and no way to be refused one. Here the selection is made
// by the caller and enforced here: the key of the CA's own leaf is refused
// before any file is opened, by the id and by the kind of the record, so the
// guard belongs to the read and not to the good intentions of the caller.
//
// The record lookup and the reads happen in one view, under the state lock, so
// the metadata and the bytes describe the same moment: a renewal landing
// between them cannot pair a new serial with an old certificate.
//
// A selected file that is gone reports ErrNotFound; an unselected one is never
// opened, so a client directory missing a key does not stop a public read.
func (c *CA) ReadLeafMaterial(id string, opts LeafMaterialOptions) (*Record, LeafMaterial, error) {
	// The id is validated before it reaches the filesystem: it names a
	// directory, and the database lookup is the authority on which ids exist.
	if err := validID(id); err != nil {
		return nil, LeafMaterial{}, err
	}
	var (
		rec *Record
		mat LeafMaterial
	)
	err := c.view(func(db *DB) error {
		r, ok := db.Certs[id]
		if !ok {
			return fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		cp := *r
		rec = &cp
		if opts.Key && (id == IDServer || cp.Kind == KindServer) {
			return fmt.Errorf("%w: %s", ErrServerKeyForbidden, id)
		}
		dir := c.ClientDir(id)
		read := func(name string) ([]byte, error) {
			raw, err := os.ReadFile(filepath.Join(dir, name))
			if os.IsNotExist(err) {
				// The file name, never the path: a caller that shows this to a
				// client shows a missing file, not the layout of the state directory.
				return nil, fmt.Errorf("%w: %s", ErrNotFound, name)
			}
			return raw, err
		}
		var err error
		if opts.Key {
			if mat.KeyPEM, err = read(FileKey); err != nil {
				return err
			}
		}
		if opts.Cert {
			if mat.CertPEM, err = read(FileCert); err != nil {
				return err
			}
		}
		if opts.Chain {
			if mat.ChainPEM, err = read(FileChain); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, LeafMaterial{}, err
	}
	return rec, mat, nil
}

const leafClockSkew = 5 * time.Minute

// IssueRequest describes a leaf certificate to create.
type IssueRequest struct {
	ID       string        // directory name under state/clients, defaults to the first SAN
	CN       string        // common name, defaults to the first SAN
	SANs     []string      // "dns:x", "ip:y", "email:z", "uri:u" (bare values are guessed)
	Lifetime time.Duration // 0 = the configured leaf lifetime
}

// IssueResult is a freshly issued certificate with everything the caller needs.
type IssueResult struct {
	Record
	CertPEM  []byte `json:"cert_pem"`
	KeyPEM   []byte `json:"key_pem"`
	ChainPEM []byte `json:"chain_pem"`
	CRL      *CRLInfo
}

// crlURL is the CRL Distribution Point baked into issued certificates, so a
// client that trusts the root can find the revocation list on its own.
//
// It names the DER file, not the PEM one: RFC 5280 §4.2.1.13 says the encoding
// at an HTTP distribution point is DER, because the client that fetches the URL
// hands the bytes straight to its CRL parser with no decoding step in between.
// A list served as PEM at the point a client goes to is a point that returns
// bytes no client asks for, so revocation stays uncheckable. The PEM copy is
// still served at /crl.pem for openssl -CRLfile and for humans.
func (c *CA) crlURL() string {
	base := strings.TrimRight(c.cfg.PublicURL, "/")
	if base == "" {
		base = DefaultPublicURL
	}
	return base + "/" + FileCRLDER
}

// crlPEMURL is the same list in the encoding a human or the openssl command
// line asks for; it is not the distribution point.
func (c *CA) crlPEMURL() string {
	base := strings.TrimRight(c.cfg.PublicURL, "/")
	if base == "" {
		base = DefaultPublicURL
	}
	return base + "/" + FileCRLPEM
}

// Issue generates a key pair, signs a leaf certificate for it and stores the
// whole bundle under state/clients/<id>/.
//
// The private key is generated server-side and returned to the caller: this is
// a tool for local test environments, where the point is that a client only
// has to install the root CA. Copies stay on disk forever, so a revoked
// certificate can always be inspected afterwards.
func (c *CA) Issue(req IssueRequest) (*IssueResult, error) {
	sans, err := ParseSANs(req.SANs)
	if err != nil {
		return nil, err
	}
	if sans.empty() {
		return nil, fmt.Errorf("no subject alternative names: pass at least one --san dns:example.com or --san ip:127.0.0.1")
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		if id = DeriveID(sans.all()); id == "" {
			return nil, fmt.Errorf("cannot derive an id from %v, pass an explicit id", req.SANs)
		}
	}
	if err := validID(id); err != nil {
		return nil, err
	}
	if reservedIDs[id] {
		return nil, fmt.Errorf("%w: %q is used by the CA itself", ErrReservedID, id)
	}
	lifetime := req.Lifetime
	if lifetime == 0 {
		lifetime = time.Duration(c.cfg.LeafLifetimeDays) * 24 * time.Hour
	}
	if lifetime <= 0 {
		return nil, fmt.Errorf("lifetime must be positive")
	}
	cn := strings.TrimSpace(req.CN)
	if cn == "" {
		cn = firstSAN(sans)
	}

	var out *IssueResult
	err = c.mutate(func(db *DB) error {
		if old, ok := db.Certs[id]; ok {
			return fmt.Errorf("%w: %s (issued %s, status %s) — use `minissl renew %s` to extend it, or pick another id",
				ErrExists, id, old.IssuedAt.Format("2006-01-02"), old.Status, id)
		}
		res, err := c.signAndStore(db, Record{
			ID:   id,
			Kind: KindLeaf,
			CN:   cn,
			SANs: sans.all(),
			Path: filepath.ToSlash(c.ClientDir(id)),
		}, sans, lifetime, nil)
		if err != nil {
			return err
		}
		out = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.attachCRLInfo(out)
	return out, nil
}

// signAndStore signs one leaf certificate, writes its bundle and registers it
// in the database. It runs inside a mutation, under the state lock.
//
// base carries the identity of the record (id, kind, common name, SANs, path);
// the serial, fingerprint and validity are filled in here. A nil priv means
// "generate a fresh key pair"; Renew passes the client's existing key.
func (c *CA) signAndStore(db *DB, base Record, sans SANs, lifetime time.Duration, priv *ecdsa.PrivateKey) (*IssueResult, error) {
	root, key, err := c.rootKey()
	if err != nil {
		return nil, err
	}
	if time.Now().After(root.NotAfter) {
		return nil, fmt.Errorf("%w: %s expired %s", ErrExpired, root.Subject.CommonName, root.NotAfter.UTC().Format(time.RFC3339))
	}
	if priv == nil {
		if priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return nil, fmt.Errorf("generate leaf key: %w", err)
		}
	}
	if lifetime <= 0 {
		return nil, fmt.Errorf("lifetime must be positive")
	}

	uris, err := sans.uriURLs()
	if err != nil {
		return nil, err
	}

	serial := big.NewInt(db.NextSerial)
	db.NextSerial++

	now := time.Now().UTC()
	// The validity starts five minutes in the past, the allowance for a clock a
	// few minutes off, and runs a full lifetime from the moment of signing. Adding
	// the lifetime to the backdated start would eat that allowance out of the
	// certificate: a leaf asked for six minutes would come back with one minute
	// left, already inside its own renewal window, and be reissued on the spot.
	notBefore := now.Add(-leafClockSkew)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject(base.CN),
		NotBefore:             notBefore,
		NotAfter:              now.Add(lifetime).UTC(),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:              sans.DNS,
		IPAddresses:           sans.IPs,
		EmailAddresses:        sans.Emails,
		URIs:                  uris,
		CRLDistributionPoints: []string{c.crlURL()},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, &priv.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("sign certificate for %s: %w", base.ID, err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal leaf key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	rootPEM, err := c.RootPEM()
	if err != nil {
		return nil, err
	}
	chainPEM := append(append([]byte(nil), certPEM...), rootPEM...)

	rec := base
	rec.Serial = strings.ToUpper(serial.Text(16))
	rec.Fingerprint = Fingerprint(der)
	rec.IssuedAt = time.Now().UTC()
	rec.NotBefore = tmpl.NotBefore.UTC()
	rec.NotAfter = tmpl.NotAfter
	rec.Status = StatusActive
	rec.Reason, rec.ReasonCode, rec.RevokedAt = "", 0, nil

	if err := writeBundle(c.ClientDir(base.ID), keyPEM, certPEM, chainPEM, &rec); err != nil {
		return nil, err
	}
	if err := c.buildCRL(db); err != nil {
		return nil, err
	}
	db.Certs[rec.ID] = &rec
	return &IssueResult{Record: rec, CertPEM: certPEM, KeyPEM: keyPEM, ChainPEM: chainPEM}, nil
}

// writeBundle stores key.pem, cert.pem, chain.pem and meta.json in dir.
func writeBundle(dir string, keyPEM, certPEM, chainPEM []byte, rec *Record) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{FileKey, keyPEM, 0o600},
		{FileCert, certPEM, 0o644},
		{FileChain, chainPEM, 0o644},
	} {
		if err := writeFileAtomic(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return fmt.Errorf("write %s: %w", filepath.Join(dir, f.name), err)
		}
	}
	raw, err := jsonMarshal(rec)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(filepath.Join(dir, FileMeta), raw, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", filepath.Join(dir, FileMeta), err)
	}
	return nil
}

// firstSAN picks the most presentable name for the common name.
func firstSAN(s SANs) string {
	switch {
	case len(s.DNS) > 0:
		return s.DNS[0]
	case len(s.IPs) > 0:
		return s.IPs[0].String()
	case len(s.URIs) > 0:
		return s.URIs[0]
	case len(s.Emails) > 0:
		return s.Emails[0]
	default:
		return "minissl"
	}
}

// Revoke marks a certificate revoked and regenerates the CRL. The key,
// certificate and chain files of the client are kept, by design.
func (c *CA) Revoke(id, reason string) (*Record, *CRLInfo, error) {
	code, name, err := ParseReason(reason)
	if err != nil {
		return nil, nil, err
	}
	var rec *Record
	err = c.mutate(func(db *DB) error {
		r, ok := db.Certs[id]
		if !ok {
			return fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		if r.Status == StatusRevoked {
			return fmt.Errorf("%w: %s (revoked %s)", ErrRevoked, id, r.RevokedTime().Format(time.RFC3339))
		}
		r.Status = StatusRevoked
		at := time.Now().UTC()
		r.RevokedAt = &at
		r.Reason = name
		r.ReasonCode = code
		if err := c.buildCRL(db); err != nil {
			return err
		}
		raw, err := jsonMarshal(r)
		if err != nil {
			return err
		}
		if err := writeFileAtomic(filepath.Join(c.ClientDir(id), FileMeta), raw, 0o644); err != nil {
			return fmt.Errorf("update %s: %w", FileMeta, err)
		}
		cp := *r
		rec = &cp
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	info, err := c.currentCRLInfo()
	if err != nil {
		return nil, nil, err
	}
	return rec, info, nil
}

// Unrevoke removes a certificate from the CRL again (reason removeFromCRL is
// how the removal is reported to verifiers). Revoked material is kept on disk.
func (c *CA) Unrevoke(id string) (*Record, *CRLInfo, error) {
	var rec *Record
	err := c.mutate(func(db *DB) error {
		r, ok := db.Certs[id]
		if !ok {
			return fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		if r.Status != StatusRevoked {
			return fmt.Errorf("%w: %s is not revoked", ErrNotFound, id)
		}
		r.Status = StatusActive
		r.RevokedAt = nil
		r.Reason, r.ReasonCode = "", 0
		if err := c.buildCRL(db); err != nil {
			return err
		}
		raw, err := jsonMarshal(r)
		if err != nil {
			return err
		}
		if err := writeFileAtomic(filepath.Join(c.ClientDir(id), FileMeta), raw, 0o644); err != nil {
			return err
		}
		cp := *r
		rec = &cp
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	info, err := c.currentCRLInfo()
	if err != nil {
		return nil, nil, err
	}
	return rec, info, nil
}

// Renew re-signs an existing id with the same key and names, a new serial and
// a new validity; the superseded serial goes on the CRL with reasonCode
// superseded, so the previous certificate stops verifying as soon as a client
// picks up the new CRL.
func (c *CA) Renew(id string, lifetime time.Duration) (*IssueResult, error) {
	var out *IssueResult
	err := c.mutate(func(db *DB) error {
		r, ok := db.Certs[id]
		if !ok {
			return fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		if r.Status == StatusRevoked {
			return fmt.Errorf("%w: %s is revoked; issue a new certificate instead", ErrRevoked, id)
		}
		sans, err := ParseSANs(r.SANs)
		if err != nil {
			return fmt.Errorf("stored SANs of %s: %w", id, err)
		}
		priv, err := c.loadLeafKey(id)
		if err != nil {
			return err
		}
		if lifetime <= 0 {
			lifetime = time.Duration(c.cfg.LeafLifetimeDays) * 24 * time.Hour
		}
		db.Superseded = append(db.Superseded, Superseded{
			ID:     id,
			Serial: r.Serial,
			At:     time.Now().UTC(),
			Reason: reasonCodes["superseded"],
		})
		res, err := c.signAndStore(db, *r, sans, lifetime, priv)
		if err != nil {
			return err
		}
		out = res
		return nil
	})
	if err != nil {
		return nil, err
	}
	c.attachCRLInfo(out)
	return out, nil
}

func (c *CA) attachCRLInfo(res *IssueResult) {
	if res == nil {
		return
	}
	if info, err := c.currentCRLInfo(); err == nil {
		res.CRL = info
	}
}

// loadLeafKey reads a client's existing private key, so renewing a certificate
// does not force the client to replace its key pair.
func (c *CA) loadLeafKey(id string) (*ecdsa.PrivateKey, error) {
	path := filepath.Join(c.ClientDir(id), FileKey)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w (issue a new certificate instead)", path, err)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, fmt.Errorf("%s: not PEM", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s holds a %T, expected an ECDSA key", path, k)
	}
	return key, nil
}

// Get returns one record.
func (c *CA) Get(id string) (*Record, error) {
	var out *Record
	err := c.view(func(db *DB) error {
		r, ok := db.Certs[id]
		if !ok {
			return fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		cp := *r
		out = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// List returns every record: active ones first, then revoked, each sorted by id.
func (c *CA) List() ([]*Record, error) {
	var out []*Record
	err := c.view(func(db *DB) error {
		for _, r := range db.Certs {
			cp := *r
			out = append(out, &cp)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Status != out[j].Status {
				return out[i].Status == StatusActive
			}
			return out[i].ID < out[j].ID
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Bundle returns the stored PEM files of a client: all three, always. A caller
// that needs a selection, or the metadata alone, uses ReadLeafMaterial.
func (c *CA) Bundle(id string) (keyPEM, certPEM, chainPEM []byte, err error) {
	if _, err := c.Get(id); err != nil {
		return nil, nil, nil, err
	}
	dir := c.ClientDir(id)
	read := func(name string) ([]byte, error) {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, filepath.Join(dir, name))
		}
		return raw, err
	}
	if keyPEM, err = read(FileKey); err != nil {
		return nil, nil, nil, err
	}
	if certPEM, err = read(FileCert); err != nil {
		return nil, nil, nil, err
	}
	if chainPEM, err = read(FileChain); err != nil {
		return nil, nil, nil, err
	}
	return keyPEM, certPEM, chainPEM, nil
}

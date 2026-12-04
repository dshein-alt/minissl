package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Errors that callers (the CLI and the API) map to exit codes and HTTP status
// codes. Match them with errors.Is.
var (
	ErrNotInitialized = errors.New("ca is not initialised, run: minissl ca init")
	ErrInitialized    = errors.New("ca is already initialised")
	ErrNotFound       = errors.New("certificate not found")
	ErrExists         = errors.New("certificate id already exists")
	ErrRevoked        = errors.New("certificate is already revoked")
	ErrReservedID     = errors.New("reserved id")
	ErrExpired        = errors.New("root certificate is expired")
)

// Layout of the state directory. Everything the CA owns lives under one
// directory, so an installation is portable by copying that directory.
const (
	DirCA      = "ca"
	DirClients = "clients"
	DirServer  = "server"

	FileCAKey   = "ca.key"
	FileCACert  = "ca.crt"
	FileDB      = "db.json"
	FileConfig  = "config.json"
	FileCRLPEM  = "crl.pem"
	FileCRLDER  = "crl.der"
	FileLock    = "state.lock"
	DirArchive  = "archive"
	IDServer    = "server"
	FileMeta    = "meta.json"
	FileKey     = "key.pem"
	FileCert    = "cert.pem"
	FileChain   = "chain.pem"
	DBVersion   = 1
	serialStart = 1
)

// CA is one certificate authority installation rooted at a state directory.
//
// The struct is safe for concurrent use: mutating operations take a process
// mutex and an exclusive file lock over the state directory, so several
// `minissl` processes and the HTTP API can share one state directory.
type CA struct {
	Dir string

	cfg Config
	mu  sync.Mutex
}

func (c *CA) path(elem ...string) string {
	return filepath.Join(append([]string{c.Dir}, elem...)...)
}

// ClientDir is the directory holding one client's key, certificate and chain.
// Revoked material stays there forever: revocation is a CRL entry, never a
// file deletion.
func (c *CA) ClientDir(id string) string {
	if id == IDServer {
		return c.path(DirServer)
	}
	return c.path(DirClients, id)
}

// Initialized reports whether a root certificate and key are present.
func (c *CA) Initialized() bool {
	okK, okC := fileExists(c.path(DirCA, FileCAKey)), fileExists(c.path(DirCA, FileCACert))
	return okK && okC
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}

// Open loads an existing installation from dir.
func Open(dir string) (*CA, error) {
	if dir == "" {
		return nil, fmt.Errorf("no state directory")
	}
	c := &CA{Dir: dir}
	if err := c.loadConfig(); err != nil {
		return nil, err
	}
	if !c.Initialized() {
		return nil, ErrNotInitialized
	}
	return c, nil
}

// InitOptions configures a new installation.
type InitOptions struct {
	RootCN     string
	Lifetime   time.Duration
	PublicURL  string
	HTTPAddr   string
	HTTPSAddr  string
	Token      string
	CRLNextUpd time.Duration
	// ServerSANs are the extra names of the API's own TLS leaf: the FQDN and
	// the address clients reach this server on ("dns:ca.example", "ip:10.0.0.5").
	// The root CA certificate carries no hostnames: a TLS client never matches
	// a trust anchor against a name.
	ServerSANs []string
	Force      bool
}

// Init creates a state directory and a fresh self-signed root CA.
//
// It refuses to overwrite an existing CA unless Force is set, in which case
// the previous CA material (root key and certificate, database, CRL, server
// leaf and client directories) is moved into state/archive/<timestamp>/
// instead of being deleted: key material is never destroyed.
func Init(dir string, opt InitOptions) (*CA, error) {
	if dir == "" {
		return nil, fmt.Errorf("no state directory")
	}
	c := &CA{Dir: dir}

	for _, d := range []string{"", DirCA, DirClients, DirServer, DirArchive} {
		if err := os.MkdirAll(c.path(d), 0o755); err != nil {
			return nil, fmt.Errorf("create %s: %w", c.path(d), err)
		}
	}
	if err := c.loadConfig(); err != nil {
		return nil, err
	}

	if c.Initialized() {
		if !opt.Force {
			return nil, fmt.Errorf("%w: %s (use --force to replace it, the old CA is kept in %s/)", ErrInitialized, dir, DirArchive)
		}
		if _, err := c.archive(); err != nil {
			return nil, err
		}
		if err := c.loadConfig(); err != nil {
			return nil, err
		}
	}

	cfg := c.cfg
	if opt.RootCN != "" {
		cfg.RootCN = opt.RootCN
	}
	if opt.PublicURL != "" {
		cfg.PublicURL = strings.TrimRight(opt.PublicURL, "/")
	}
	if opt.HTTPAddr != "" {
		cfg.HTTPAddr = opt.HTTPAddr
	}
	if opt.HTTPSAddr != "" {
		cfg.HTTPSAddr = opt.HTTPSAddr
	}
	if opt.Token != "" {
		cfg.Token = opt.Token
	}
	if opt.CRLNextUpd > 0 {
		cfg.CRLNextUpdateHours = int(opt.CRLNextUpd / time.Hour)
	}
	if len(opt.ServerSANs) > 0 {
		sans, err := ParseSANs(opt.ServerSANs)
		if err != nil {
			return nil, err
		}
		cfg.ServerSANs = sans.all()
	}
	if cfg.Token == "" {
		tok, err := NewToken()
		if err != nil {
			return nil, err
		}
		cfg.Token = tok
	}
	cfg.CreatedAt = time.Now().UTC()
	c.cfg = cfg.withDefaults()

	lifetime := opt.Lifetime
	if lifetime == 0 {
		lifetime = time.Duration(c.cfg.RootLifetimeDays) * 24 * time.Hour
	}

	if err := c.createRoot(c.cfg.RootCN, lifetime); err != nil {
		return nil, err
	}

	db := newDB()
	seed := func() (*DB, error) { return db, nil }
	if err := c.mutateWith(seed, func(db *DB) error { return c.buildCRL(db) }); err != nil {
		return nil, err
	}
	if err := c.saveConfig(); err != nil {
		return nil, err
	}
	if _, _, err := c.EnsureServerCert(0); err != nil {
		return nil, fmt.Errorf("root CA created, but the server leaf failed: %w", err)
	}
	return c, nil
}

func newDB() *DB {
	return &DB{
		Version:    DBVersion,
		NextSerial: serialStart,
		CRLNumber:  0,
		Certs:      map[string]*Record{},
	}
}

// createRoot generates the root key and its self-signed certificate.
func (c *CA) createRoot(cn string, lifetime time.Duration) error {
	if lifetime <= 0 {
		return fmt.Errorf("root lifetime must be positive")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate root key: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("marshal root key: %w", err)
	}
	if err := writeFileAtomic(c.path(DirCA, FileCAKey), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return fmt.Errorf("write root key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return err
	}
	notBefore := time.Now().UTC().Add(-time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject(cn),
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(lifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return fmt.Errorf("self-sign root: %w", err)
	}
	if err := writeFileAtomic(c.path(DirCA, FileCACert), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return fmt.Errorf("write root certificate: %w", err)
	}
	return nil
}

// Root returns the parsed root certificate.
func (c *CA) Root() (*x509.Certificate, error) {
	raw, err := os.ReadFile(c.path(DirCA, FileCACert))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotInitialized
		}
		return nil, fmt.Errorf("read root certificate: %w", err)
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, fmt.Errorf("%s: not PEM", c.path(DirCA, FileCACert))
	}
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse root certificate: %w", err)
	}
	return crt, nil
}

// ServerCertStamp is the modification time of the CA's own TLS leaf on disk.
// The server watches it: renewing that leaf — from the CLI, the API or the web
// interface — replaces the file and puts the old serial on the CRL, so a leaf
// cached in memory must not outlive the file it was built from.
func (c *CA) ServerCertStamp() (time.Time, error) {
	st, err := os.Stat(filepath.Join(c.ClientDir(IDServer), FileCert))
	if err != nil {
		return time.Time{}, err
	}
	return st.ModTime(), nil
}

// RootPEM returns the root certificate in PEM form, exactly as stored: this is
// what GET /ca.pem serves for distribution.
func (c *CA) RootPEM() ([]byte, error) {
	raw, err := os.ReadFile(c.path(DirCA, FileCACert))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotInitialized
		}
		return nil, err
	}
	return raw, nil
}

// KeyPEM returns the root private key. It is never served over the API; the
// CLI prints it only on explicit request.
func (c *CA) KeyPEM() ([]byte, error) {
	raw, err := os.ReadFile(c.path(DirCA, FileCAKey))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNotInitialized
		}
		return nil, err
	}
	return raw, nil
}

// rootKey loads the root private key for signing.
func (c *CA) rootKey() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	crt, err := c.Root()
	if err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(c.path(DirCA, FileCAKey))
	if err != nil {
		return nil, nil, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, nil, fmt.Errorf("%s: not PEM", c.path(DirCA, FileCAKey))
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse root key: %w", err)
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, nil, fmt.Errorf("root key is %T, expected *ecdsa.PrivateKey", k)
	}
	return crt, key, nil
}

// RootInfo describes the root certificate for `minissl ca show`.
func (c *CA) RootInfo() (RootInfo, error) {
	crt, err := c.Root()
	if err != nil {
		return RootInfo{}, err
	}
	return RootInfo{
		Subject:     crt.Subject.String(),
		Fingerprint: Fingerprint(crt.Raw),
		NotBefore:   crt.NotBefore,
		NotAfter:    crt.NotAfter,
		Serial:      strings.ToUpper(crt.SerialNumber.Text(16)),
		Path:        c.path(DirCA, FileCACert),
		Expired:     time.Now().After(crt.NotAfter),
	}, nil
}

// archive moves the current CA material into state/archive/<timestamp>/ and
// returns that directory. Used by `ca init --force` so a replaced CA leaves a
// trail rather than disappearing.
func (c *CA) archive() (string, error) {
	stamp := time.Now().UTC().Format("20060102T150405Z")
	dst := c.path(DirArchive, stamp)
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return "", fmt.Errorf("create archive directory: %w", err)
	}
	move := func(rel string) error {
		src := c.path(rel)
		if _, err := os.Lstat(src); err != nil {
			return nil // nothing to archive
		}
		target := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := os.Rename(src, target); err != nil {
			return fmt.Errorf("archive %s: %w", rel, err)
		}
		return nil
	}
	for _, rel := range []string{
		filepath.Join(DirCA, FileCAKey),
		filepath.Join(DirCA, FileCACert),
		FileDB, FileCRLPEM, FileCRLDER,
		DirClients, DirServer,
	} {
		if err := move(rel); err != nil {
			return "", err
		}
	}
	for _, d := range []string{DirCA, DirClients, DirServer} {
		if err := os.MkdirAll(c.path(d), 0o755); err != nil {
			return "", err
		}
	}
	return dst, nil
}

// ---------------------------------------------------------------- database

func (c *CA) loadDB() (*DB, error) {
	raw, err := os.ReadFile(c.path(FileDB))
	switch {
	case os.IsNotExist(err):
		return newDB(), nil
	case err != nil:
		return nil, fmt.Errorf("read database: %w", err)
	}
	db := newDB()
	if err := jsonUnmarshal(raw, db); err != nil {
		return nil, fmt.Errorf("parse %s: %w", c.path(FileDB), err)
	}
	if db.Version == 0 {
		db.Version = DBVersion
	}
	if db.NextSerial < serialStart {
		db.NextSerial = serialStart
	}
	if db.Certs == nil {
		db.Certs = map[string]*Record{}
	}
	return db, nil
}

func (c *CA) saveDB(db *DB) error {
	db.Version = DBVersion
	raw, err := jsonMarshal(db)
	if err != nil {
		return err
	}
	return writeFileAtomic(c.path(FileDB), raw, 0o600)
}

// mutate runs fn against the database under the state lock and writes the
// database back when fn returns nil.
func (c *CA) mutate(fn func(db *DB) error) error {
	return c.mutateWith(c.loadDB, fn)
}

// mutateWith is mutate with an explicit loader, so Init can seed a database.
func (c *CA) mutateWith(load func() (*DB, error), fn func(db *DB) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	l, err := acquireLock(c.path(FileLock), lockTimeout)
	if err != nil {
		return err
	}
	defer l.Close()

	db, err := load()
	if err != nil {
		return err
	}
	if err := fn(db); err != nil {
		return err
	}
	return c.saveDB(db)
}

// view runs fn against a snapshot of the database under the state lock.
func (c *CA) view(fn func(db *DB) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	l, err := acquireLock(c.path(FileLock), lockTimeout)
	if err != nil {
		return err
	}
	defer l.Close()

	db, err := c.loadDB()
	if err != nil {
		return err
	}
	return fn(db)
}

// ---------------------------------------------------------------- helpers

// subject builds the pkix.Name of a certificate from a common name.
func subject(cn string) pkix.Name {
	return pkix.Name{CommonName: cn, Organization: []string{"minissl"}}
}

// Fingerprint renders a DER certificate as an upper-case colon-separated
// SHA-256 hex string, the form openssl and browsers print.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	hexs := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	for i := 0; i < len(hexs); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hexs[i : i+2])
	}
	return b.String()
}

// randomSerial returns a 128-bit serial number, positive and odd-length safe.
func randomSerial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	b[0] &= 0x7f // keep positive when read as a signed integer
	n := new(big.Int).SetBytes(b)
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n, nil
}

// writeFileAtomic writes data to a sibling temporary file, fsyncs and renames,
// so a crash mid-write cannot leave a truncated database behind.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(name)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}

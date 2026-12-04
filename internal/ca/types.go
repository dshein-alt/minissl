package ca

import (
	"math/big"
	"time"
)

// Status of an issued certificate.
type Status string

const (
	StatusActive  Status = "active"
	StatusRevoked Status = "revoked"
)

// Kind separates ordinary leaves from the CA server's own TLS leaf.
type Kind string

const (
	KindLeaf   Kind = "leaf"
	KindServer Kind = "server"
)

// Record is one issued certificate as tracked in the CA database.
//
// It is the single source of truth for the state of a leaf certificate and is
// marshalled into state/db.json and into clients/<id>/meta.json.
type Record struct {
	ID          string     `json:"id"`
	Kind        Kind       `json:"kind"`
	CN          string     `json:"cn"`
	SANs        []string   `json:"sans"`
	Serial      string     `json:"serial"` // hex, uppercase, no separators
	Fingerprint string     `json:"fingerprint"`
	IssuedAt    time.Time  `json:"issued_at"`
	NotBefore   time.Time  `json:"not_before"`
	NotAfter    time.Time  `json:"not_after"`
	Status      Status     `json:"status"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"` // nil while the certificate is active
	Reason      string     `json:"reason,omitempty"`
	ReasonCode  int        `json:"reason_code,omitempty"`
	Path        string     `json:"path"` // state-relative directory holding key/cert/chain
}

// SerialBig returns the certificate serial number as a big.Int, as needed by
// crypto/x509.
func (r *Record) SerialBig() *big.Int {
	n := new(big.Int)
	n.SetString(r.Serial, 16)
	return n
}

// Expired reports whether the certificate is past its NotAfter.
func (r *Record) Expired(now time.Time) bool { return now.After(r.NotAfter) }

// RevokedTime returns the revocation time, or the zero time when the
// certificate is active.
func (r *Record) RevokedTime() time.Time {
	if r.RevokedAt == nil {
		return time.Time{}
	}
	return *r.RevokedAt
}

// DB is the on-disk certificate database (state/db.json), the equivalent of
// the index.txt + serial files of a classic openssl mini-CA.
type DB struct {
	Version    int                `json:"version"`
	NextSerial int64              `json:"next_serial"`
	CRLNumber  int64              `json:"crl_number"`
	CRLUpdate  time.Time          `json:"crl_update,omitempty"`
	CRLNext    time.Time          `json:"crl_next_update,omitempty"`
	Certs      map[string]*Record `json:"certs"`

	// Superseded holds serial numbers of certificates that were replaced by a
	// renewal. They keep their own record row (the id is live), so the old
	// serials are tracked separately and go on the CRL with reason superseded.
	Superseded []Superseded `json:"superseded,omitempty"`
}

// Superseded is one revoked-by-renewal serial number.
type Superseded struct {
	ID     string    `json:"id"`
	Serial string    `json:"serial"`
	At     time.Time `json:"at"`
	Reason int       `json:"reason"`
}

// RevokedEntry is one entry of the generated CRL.
type RevokedEntry struct {
	Serial *big.Int
	At     time.Time
	Reason int
}

// CRLInfo describes the current certificate revocation list.
type CRLInfo struct {
	Number     int64     `json:"number"`
	LastUpdate time.Time `json:"last_update"`
	NextUpdate time.Time `json:"next_update"`
	Revoked    int       `json:"revoked"`
	Path       string    `json:"path"`
	URL        string    `json:"url,omitempty"`
	PEMURL     string    `json:"pem_url,omitempty"`
	Stale      bool      `json:"stale"`
}

// RootInfo describes the root certificate.
type RootInfo struct {
	Subject     string    `json:"subject"`
	Fingerprint string    `json:"fingerprint"`
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Serial      string    `json:"serial"`
	Path        string    `json:"path"`
	Expired     bool      `json:"expired"`
}

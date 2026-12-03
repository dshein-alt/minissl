package ca

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// Defaults of a fresh installation. Ports are deliberately high and unusual so
// the tool does not collide with anything already running on a test machine.
const (
	DefaultHTTPAddr  = ":19080"
	DefaultHTTPSAddr = ":19443"
	DefaultPublicURL = "http://localhost:19080"

	DefaultRootLifetimeDays  = 3650 // ~10 years
	DefaultLeafLifetimeDays  = 825  // the 825 days Apple requires of TLS leaves
	DefaultCRLNextUpdateHrs  = 168  // 7 days
	DefaultServerLifetimeDay = 397
)

// Config is the persisted configuration of one CA installation
// (state/config.json, mode 0600 because it carries the API token).
//
// Zero values mean "not set" and fall back to the defaults above, so a config
// written by an older version keeps working.
type Config struct {
	Token              string    `json:"token,omitempty"`
	PublicURL          string    `json:"public_url,omitempty"`
	HTTPAddr           string    `json:"http_addr,omitempty"`
	HTTPSAddr          string    `json:"https_addr,omitempty"`
	RootLifetimeDays   int       `json:"root_lifetime_days,omitempty"`
	LeafLifetimeDays   int       `json:"leaf_lifetime_days,omitempty"`
	CRLNextUpdateHours int       `json:"crl_next_update_hours,omitempty"`
	RootCN             string    `json:"root_cn,omitempty"`
	CreatedAt          time.Time `json:"created_at,omitempty"`
}

// NewToken returns a fresh 256-bit hex API token.
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// withDefaults returns a copy with every unset field filled in.
func (c Config) withDefaults() Config {
	out := c
	if out.HTTPAddr == "" {
		out.HTTPAddr = DefaultHTTPAddr
	}
	if out.HTTPSAddr == "" {
		out.HTTPSAddr = DefaultHTTPSAddr
	}
	if out.PublicURL == "" {
		out.PublicURL = DefaultPublicURL
	}
	if out.RootLifetimeDays == 0 {
		out.RootLifetimeDays = DefaultRootLifetimeDays
	}
	if out.LeafLifetimeDays == 0 {
		out.LeafLifetimeDays = DefaultLeafLifetimeDays
	}
	if out.CRLNextUpdateHours == 0 {
		out.CRLNextUpdateHours = DefaultCRLNextUpdateHrs
	}
	if out.RootCN == "" {
		out.RootCN = "minissl Local Root CA"
	}
	return out
}

func (c Config) crlNextUpdate() time.Duration {
	return time.Duration(c.CRLNextUpdateHours) * time.Hour
}

// CurrentToken re-reads state/config.json and returns the token on disk, so a
// token rotated by another process takes effect without a restart. The second
// result reports whether the file was readable: an empty token on disk is a
// deliberate "no token configured" state, distinct from an unreadable config,
// and the caller must not confuse the two.
func (c *CA) CurrentToken() (token string, ok bool) {
	cfg, err := readConfigFile(c.path(FileConfig))
	if err != nil {
		return "", false
	}
	return cfg.Token, true
}

// readConfigFile reads one config.json without touching the in-memory copy.
func readConfigFile(path string) (Config, error) {
	cfg := Config{}.withDefaults()
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	var onDisk Config
	if err := jsonUnmarshal(raw, &onDisk); err != nil {
		return cfg, err
	}
	merged := onDisk.withDefaults()
	if merged.RootCN == "" {
		merged.RootCN = cfg.RootCN
	}
	return merged, nil
}

// loadConfig reads state/config.json; a missing file yields the defaults.
func (c *CA) loadConfig() error {
	c.cfg = Config{}.withDefaults()
	raw, err := os.ReadFile(c.path(FileConfig))
	switch {
	case os.IsNotExist(err):
		return nil
	case err != nil:
		return fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	c.cfg = cfg.withDefaults()
	return nil
}

// saveConfig writes state/config.json with mode 0600.
func (c *CA) saveConfig() error {
	return writeFileAtomic(c.path(FileConfig), c.cfgJSON(), 0o600)
}

func (c *CA) cfgJSON() []byte {
	raw, err := json.MarshalIndent(c.cfg, "", "  ")
	if err != nil {
		// Config is a plain struct of strings and ints; it cannot fail.
		return []byte("{}")
	}
	return append(raw, '\n')
}

// Config returns a copy of the effective configuration, with the token
// redacted; use Token() for the token itself.
func (c *CA) Config() Config {
	out := c.cfg
	out.Token = ""
	return out
}

// Token returns the API token, which may be empty until one is generated.
func (c *CA) Token() string { return c.cfg.Token }

// EnsureToken generates and persists an API token if none is configured, and
// reports whether it was newly created.
func (c *CA) EnsureToken() (token string, created bool, err error) {
	if c.cfg.Token != "" {
		return c.cfg.Token, false, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.Token != "" {
		return c.cfg.Token, false, nil
	}
	tok, err := NewToken()
	if err != nil {
		return "", false, err
	}
	c.cfg.Token = tok
	if err := c.saveConfig(); err != nil {
		return "", false, err
	}
	return tok, true, nil
}

// SetToken replaces the API token (used by `minissl token --rotate`).
func (c *CA) SetToken(token string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg.Token = token
	return c.saveConfig()
}

// SetPublicURL records the URL clients reach this server on, which is baked
// into the CRL Distribution Points of every certificate issued afterwards.
func (c *CA) SetPublicURL(url string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg.PublicURL = url
	return c.saveConfig()
}

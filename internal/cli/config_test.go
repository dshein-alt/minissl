package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"minissl/internal/ca"
)

// TestConfigFileIsHonouredByInit covers the documented precedence: a value in
// state/config.json survives `ca init`, and a flag given on the command line
// wins over it. The flags of `ca init` default to "not set" for exactly this
// reason, so a pre-edited config.json is not silently overwritten.
func TestConfigFileIsHonouredByInit(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	seed := `{"public_url":"https://ca.example:19443","leaf_lifetime_days":90,
	          "server_sans":["dns:ca.example","ip:10.0.0.5"],"root_cn":"Config Root CA"}`
	if err := os.WriteFile(filepath.Join(state, "config.json"), []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string) {
		return capture(t, func() int { return Run(append([]string{"--state", state}, args...)) })
	}

	if code, out := run("ca", "init"); code != exitOK {
		t.Fatalf("ca init = %d\n%s", code, out)
	}
	code, out := run("--json", "ca", "show")
	if code != exitOK {
		t.Fatalf("ca show = %d\n%s", code, out)
	}
	for _, want := range []string{"https://ca.example:19443", "Config Root CA", "dns:ca.example", "ip:10.0.0.5"} {
		if !strings.Contains(out, want) {
			t.Errorf("the configured %q is not in effect:\n%s", want, out)
		}
	}

	// The configured leaf lifetime is what an issue with no --lifetime gets.
	if code, out := run("issue", "x.local", "--san", "dns:x.local"); code != exitOK {
		t.Fatalf("issue = %d\n%s", code, out)
	}
	code, out = run("--json", "show", "x.local")
	if code != exitOK {
		t.Fatalf("show = %d\n%s", code, out)
	}
	var rec ca.Record
	if err := json.Unmarshal([]byte(out), &rec); err != nil {
		t.Fatalf("show --json: %v\n%s", err, out)
	}
	if days := rec.NotAfter.Sub(rec.NotBefore) / 24 / time.Hour; days < 89 || days > 91 {
		t.Errorf("issued lifetime = %v, want the configured 90 days", days)
	}

	// A flag overrides the file.
	if code, out := run("ca", "init", "--force", "--public-url", "http://flag.wins:19080"); code != exitOK {
		t.Fatalf("ca init --force = %d\n%s", code, out)
	}
	if code, out := run("--json", "ca", "show"); code != exitOK || !strings.Contains(out, "http://flag.wins:19080") {
		t.Errorf("the flag did not override config.json = %d\n%s", code, out)
	}
}

// TestConfigExampleMatchesTheCode keeps config.json.example honest: every key
// it documents must be a real field of ca.Config, and every value must parse
// into it. A renamed or removed setting fails here, not in a user's deployment.
func TestConfigExampleMatchesTheCode(t *testing.T) {
	path := filepath.Join("..", "..", "config.json.example")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s is not valid JSON: %v", path, err)
	}

	known := map[string]bool{}
	typ := reflect.TypeOf(ca.Config{})
	for i := range typ.NumField() {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		known[tag] = true
	}

	for key := range doc {
		if strings.HasPrefix(key, "_") {
			continue // the documented comments
		}
		if !known[key] {
			t.Errorf("%s documents %q, which is not a setting of ca.Config", path, key)
		}
	}

	// The example must load as a real configuration.
	var cfg ca.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("%s does not parse as a config: %v", path, err)
	}
	if cfg.PublicURL == "" || cfg.HTTPAddr == "" || cfg.HTTPSAddr == "" {
		t.Error("the example must show the listener settings, not leave them out")
	}
	if len(cfg.ServerSANs) == 0 {
		t.Error("the example must show server_sans: the names of the API certificate")
	}
	if cfg.Token != "" {
		t.Error("the example must ship an empty token, so ca init generates a secret one")
	}
}

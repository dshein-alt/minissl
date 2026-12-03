package cli

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// listVal mirrors the repeatable --san flag.
type listVal []string

func (l *listVal) String() string { return strings.Join(*l, ",") }

func (l *listVal) Set(v string) error {
	*l = append(*l, v)
	return nil
}

func TestSplitArgsKeepsFlagsAndPositionalsApart(t *testing.T) {
	fs := flag.NewFlagSet("issue", flag.ContinueOnError)
	var sans listVal
	fs.Var(&sans, "san", "")
	fs.Bool("print-key", false, "")
	fs.String("lifetime", "", "")

	flags, positional := splitArgs(fs, []string{
		"api.local", "--san", "dns:api.local", "--print-key", "--lifetime", "30d", "extra",
	})
	wantFlags := []string{"--san", "dns:api.local", "--print-key", "--lifetime", "30d"}
	if strings.Join(flags, "|") != strings.Join(wantFlags, "|") {
		t.Errorf("flags = %v, want %v", flags, wantFlags)
	}
	if strings.Join(positional, "|") != "api.local|extra" {
		t.Errorf("positional = %v, want [api.local extra]", positional)
	}

	// Everything after -- is positional, even when it looks like a flag.
	flags, positional = splitArgs(fs, []string{"--", "--san", "x"})
	if len(flags) != 0 {
		t.Errorf("flags after -- = %v, want none", flags)
	}
	if strings.Join(positional, "|") != "--san|x" {
		t.Errorf("positional after -- = %v", positional)
	}
}

func TestParseAcceptsFlagsAfterThePositional(t *testing.T) {
	fs := flag.NewFlagSet("issue", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var sans listVal
	fs.Var(&sans, "san", "")
	lifetime := fs.String("lifetime", "", "")

	rest, err := parse(fs, []string{"api.local", "--san", "dns:api.local", "--lifetime", "30d"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if strings.Join(rest, "|") != "api.local" {
		t.Errorf("positional = %v, want [api.local]", rest)
	}
	if strings.Join(sans, ",") != "dns:api.local" {
		t.Errorf("--san = %v, want dns:api.local", sans)
	}
	if *lifetime != "30d" {
		t.Errorf("--lifetime = %q, want 30d", *lifetime)
	}
}

func TestGlobalFlagsBeforeTheCommand(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state")

	if code := Run([]string{"--state", state, "ca", "init"}); code != exitOK {
		t.Fatalf("ca init = %d", code)
	}
	// The same command with the flag after the subcommand.
	if code := Run([]string{"ca", "show", "--state", state}); code != exitOK {
		t.Fatalf("ca show = %d", code)
	}
	// A flag before the command must not be taken for the command name.
	if code, _ := capture(t, func() int { return Run([]string{"--state"}) }); code != exitUsage {
		t.Errorf("--state with no value = %d, want %d", code, exitUsage)
	}
	if code, _ := capture(t, func() int { return Run([]string{"--json"}) }); code != exitUsage {
		t.Errorf("--json with no command = %d, want %d", code, exitUsage)
	}
}

// TestRunFlow drives the whole CLI in one process: init, issue, list, revoke,
// crl, and the failure paths.
func TestRunFlow(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	run := func(args ...string) (int, string) {
		return capture(t, func() int { return Run(append([]string{"--state", state}, args...)) })
	}

	if code, out := run("ca", "init", "--cn", "CLI Test CA"); code != exitOK {
		t.Fatalf("ca init = %d\n%s", code, out)
	}
	if code, out := run("issue", "api.local", "--san", "dns:api.local", "--san", "ip:127.0.0.1"); code != exitOK {
		t.Fatalf("issue = %d\n%s", code, out)
	} else if !strings.Contains(out, "issued api.local") {
		t.Errorf("issue output = %s", out)
	}

	if code, out := run("list"); code != exitOK || !strings.Contains(out, "api.local") {
		t.Errorf("list = %d\n%s", code, out)
	}
	if code, out := run("--json", "list"); code != exitOK || !strings.Contains(out, `"id": "api.local"`) {
		t.Errorf("list --json = %d\n%s", code, out)
	}
	if code, out := run("show", "api.local", "--cert"); code != exitOK || !strings.Contains(out, "BEGIN CERTIFICATE") {
		t.Errorf("show --cert = %d\n%s", code, out)
	}
	if code, out := run("revoke", "api.local", "--reason", "keyCompromise"); code != exitOK || !strings.Contains(out, "revoked api.local") {
		t.Errorf("revoke = %d\n%s", code, out)
	}
	if code, out := run("crl"); code != exitOK || !strings.Contains(out, "signature    verified") {
		t.Errorf("crl = %d\n%s", code, out)
	}
	if code, out := run("ca", "key"); code != exitOK || !strings.Contains(out, "PRIVATE KEY") {
		t.Errorf("ca key = %d\n%s", code, out)
	}
	if code, out := run("token"); code != exitOK || len(strings.TrimSpace(out)) < 32 {
		t.Errorf("token = %d\n%s", code, out)
	}

	// Failure paths.
	if code, _ := run("revoke", "api.local"); code != exitError {
		t.Errorf("double revoke = %d, want %d", code, exitError)
	}
	if code, _ := run("issue", "bad", "--san", "ip:nope"); code != exitError {
		t.Errorf("issue with a bad SAN = %d, want %d", code, exitError)
	}
	if code, _ := run("issue"); code != exitUsage {
		t.Errorf("issue with no id = %d, want %d", code, exitUsage)
	}
	if code, _ := run("show", "missing"); code != exitError {
		t.Errorf("show of an unknown id = %d, want %d", code, exitError)
	}
	if code := Run([]string{"nope"}); code != exitUsage {
		t.Errorf("unknown command = %d, want %d", code, exitUsage)
	}
	if code := Run(nil); code != exitUsage {
		t.Errorf("no arguments = %d, want %d", code, exitUsage)
	}
	if code := Run([]string{"help"}); code != exitOK {
		t.Errorf("help = %d, want %d", code, exitOK)
	}

	// A state directory that holds no CA is reported as such.
	if code, out := capture(t, func() int {
		return Run([]string{"--state", filepath.Join(t.TempDir(), "nothing"), "list"})
	}); code != exitError || !strings.Contains(out, "not initialised") {
		t.Errorf("list over an empty state = %d\n%s", code, out)
	}
}

// TestCAServerNames covers the names of the API's own TLS certificate: the
// FQDN and the address clients reach the server on.
func TestCAServerNames(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	run := func(args ...string) (int, string) {
		return capture(t, func() int { return Run(append([]string{"--state", state}, args...)) })
	}

	if code, out := run("ca", "init", "--server-san", "dns:ca.example"); code != exitOK {
		t.Fatalf("ca init = %d\n%s", code, out)
	}
	if code, out := run("ca", "san"); code != exitOK || !strings.Contains(out, "dns:ca.example") {
		t.Errorf("ca san = %d\n%s", code, out)
	}
	if code, out := run("ca", "san", "--add", "ip:10.88.13.52"); code != exitOK || !strings.Contains(out, "reissued") {
		t.Errorf("ca san --add = %d\n%s", code, out)
	}
	if code, out := run("--json", "ca", "san"); code != exitOK || !strings.Contains(out, "10.88.13.52") {
		t.Errorf("ca san --json = %d\n%s", code, out)
	}
	// Adding the same name again changes nothing.
	if code, out := run("ca", "san", "--add", "ip:10.88.13.52"); code != exitOK || !strings.Contains(out, "already covers them") {
		t.Errorf("idempotent add = %d\n%s", code, out)
	}
	// Removing drops it from the configuration; the leaf in service keeps it
	// until its next reissue, and says so.
	if code, out := run("ca", "san", "--remove", "10.88.13.52"); code != exitOK || !strings.Contains(out, "until its next reissue") {
		t.Errorf("ca san --remove = %d\n%s", code, out)
	}
	if code, out := run("--json", "ca", "san"); code != exitOK || strings.Contains(out, `\"configured\": [^]]*10.88.13.52`) {
		t.Errorf("the removed name is still configured = %d\n%s", code, out)
	}
	// --set replaces the whole list, and a bad name is refused.
	if code, out := run("ca", "san", "--set", "dns:only.example"); code != exitOK || !strings.Contains(out, "dns:only.example") {
		t.Errorf("ca san --set = %d\n%s", code, out)
	}
	if code, _ := run("ca", "san", "--add", "ip:nope"); code != exitError {
		t.Errorf("ca san with a bad name = %d, want %d", code, exitError)
	}
}

func TestDefaultStateDir(t *testing.T) {
	t.Setenv("MINISSL_STATE", filepath.Join(t.TempDir(), "from-env"))
	if got := defaultStateDir(); !strings.HasSuffix(got, "from-env") {
		t.Errorf("defaultStateDir() = %q, want the MINISSL_STATE value", got)
	}

	t.Setenv("MINISSL_STATE", "")
	got := defaultStateDir()
	if !strings.HasSuffix(got, filepath.Join("state")) {
		t.Errorf("defaultStateDir() = %q, want a path ending in state", got)
	}
	// Under `go test` the executable lives in a build directory, so the
	// fallback is the working directory: state must never land in a temp tree.
	if inTempDir(got) {
		t.Errorf("defaultStateDir() = %q, inside the temporary directory", got)
	}
}

// capture runs f with os.Stdout and os.Stderr redirected, and returns its
// result and everything it printed.
func capture(t *testing.T, f func() int) (int, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	code := f()
	os.Stdout, os.Stderr = oldOut, oldErr
	w.Close()
	raw, _ := io.ReadAll(r)
	r.Close()
	return code, string(raw)
}

// Package cli implements the minissl command line interface.
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"minissl/internal/api"
	"minissl/internal/ca"
)

// Version is stamped by -ldflags at build time.
var Version = "dev"

// Exit codes.
const (
	exitOK    = 0
	exitError = 1
	exitUsage = 2
)

// Run is the entry point: it dispatches one command and returns the exit code.
func Run(args []string) int {
	// Global flags are accepted before the command name as well, so
	// `minissl --state /srv/ca issue api.local` works; a flag given after the
	// command wins over one given before it.
	var pre []string
	for len(args) > 0 {
		switch {
		case args[0] == "--":
			args = args[1:]
			pre = nil
		case args[0] == "--state" || args[0] == "-state":
			if len(args) < 2 {
				fmt.Fprintln(os.Stderr, "minissl: --state needs a value")
				return exitUsage
			}
			pre, args = append(pre, args[0], args[1]), args[2:]
			continue
		case strings.HasPrefix(args[0], "--state=") || strings.HasPrefix(args[0], "-state="):
			pre, args = append(pre, args[0]), args[1:]
			continue
		case args[0] == "--json" || args[0] == "-json":
			pre, args = append(pre, args[0]), args[1:]
			continue
		}
		break
	}
	if len(args) == 0 {
		usage(os.Stderr)
		return exitUsage
	}
	cmd, rest := args[0], append(append([]string(nil), pre...), args[1:]...)

	switch cmd {
	case "ca":
		return runCA(rest)
	case "issue", "sign":
		return runIssue(rest)
	case "revoke":
		return runRevoke(rest)
	case "unrevoke":
		return runUnrevoke(rest)
	case "renew":
		return runRenew(rest)
	case "list", "ls":
		return runList(rest)
	case "show":
		return runShow(rest)
	case "crl":
		return runCRL(rest)
	case "token":
		return runToken(rest)
	case "serve":
		return runServe(rest)
	case "version":
		fmt.Println(Version)
		return exitOK
	case "help", "-h", "--help":
		usage(os.Stdout)
		return exitOK
	default:
		fmt.Fprintf(os.Stderr, "minissl: unknown command %q\n\n", cmd)
		usage(os.Stderr)
		return exitUsage
	}
}

// ---------------------------------------------------------------- global flags

// global is the set of flags every subcommand accepts.
type global struct {
	state string
	json  bool
}

func (g *global) register(fs *flag.FlagSet) {
	fs.StringVar(&g.state, "state", defaultStateDir(), "state directory (the CA installation); $MINISSL_STATE")
	fs.BoolVar(&g.json, "json", false, "machine-readable JSON output")
}

// open loads the CA installation of the state directory.
func (g *global) open() (*ca.CA, error) {
	c, err := ca.Open(g.state)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", g.state, err)
	}
	return c, nil
}

// defaultStateDir keeps an installation portable: state lives next to the
// executable, so copying the binary and its state directory moves the CA.
// Under `go run` the executable is a temporary build directory, so fall back
// to the working directory and say so.
func defaultStateDir() string {
	if v := os.Getenv("MINISSL_STATE"); v != "" {
		return v
	}
	exe, err := os.Executable()
	if err == nil {
		if resolved, err := filepath.EvalSymlinks(exe); err == nil {
			exe = resolved
		}
		if !inTempDir(exe) {
			return filepath.Join(filepath.Dir(exe), "state")
		}
	}
	wd, err := os.Getwd()
	if err != nil {
		return "state"
	}
	return filepath.Join(wd, "state")
}

func inTempDir(path string) bool {
	tmp, err := filepath.Abs(os.TempDir())
	if err != nil {
		return false
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	return strings.HasPrefix(abs, tmp+string(filepath.Separator))
}

// parse wires a flag set and returns the positional arguments.
//
// Go's flag package stops parsing at the first positional argument, which
// would force `minissl issue --san dns:x api.local`. The natural order is
// `minissl issue api.local --san dns:x`, so positional arguments are collected
// and appended after the flags before parsing.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: minissl %s\n\n", fs.Name())
		fs.PrintDefaults()
	}
	flags, positional := splitArgs(fs, args)
	if err := fs.Parse(append(flags, positional...)); err != nil {
		return nil, errUsage
	}
	return fs.Args(), nil
}

// splitArgs separates the flags from the positional arguments, in order, so a
// command line may interleave them freely: `issue api.local --san dns:x` and
// `issue --san dns:x api.local` mean the same thing. Everything after a bare
// -- is positional.
func splitArgs(fs *flag.FlagSet, args []string) (flags, positional []string) {
	flags = make([]string, 0, len(args))
	positional = make([]string, 0, 4)

	for i := 0; i < len(args); {
		a := args[i]
		if a == "--" { // the conventional end of flags
			positional = append(positional, args[i+1:]...)
			return flags, positional
		}
		if a == "-" || !strings.HasPrefix(a, "-") {
			positional = append(positional, a)
			i++
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") || boolFlag(fs, strings.SplitN(name, "=", 2)[0]) {
			i++
			continue
		}
		if i+1 < len(args) { // a space-separated flag value travels with the flag
			flags = append(flags, args[i+1])
			i += 2
			continue
		}
		i++
	}
	return flags, positional
}

// boolFlag reports whether a flag takes no value, so the argument after it is
// positional and not a value to carry along.
func boolFlag(fs *flag.FlagSet, name string) bool {
	f := fs.Lookup(name)
	if f == nil {
		return false
	}
	bf, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && bf.IsBoolFlag()
}

var errUsage = errors.New("usage")

// ---------------------------------------------------------------- ca

func runCA(args []string) int {
	// The subcommand is a positional argument, so it has to be picked out of
	// the flag soup: `minissl ca init --state X` and `minissl ca --state X init`
	// both mean the same thing.
	fs := flag.NewFlagSet("ca", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	flags, positional := splitArgs(fs, args)
	if len(positional) == 0 {
		fmt.Fprintln(os.Stderr, "usage: minissl ca <init|show|key> [flags]")
		return exitUsage
	}
	sub := positional[0]
	rest := append(append([]string(nil), flags...), positional[1:]...)
	switch sub {
	case "init":
		return runCAInit(rest)
	case "show":
		return runCAShow(rest)
	case "key":
		return runCAKey(rest)
	case "san", "sans", "names":
		return runCASan(rest)
	default:
		fmt.Fprintf(os.Stderr, "minissl ca: unknown subcommand %q (want init, show or key)\n", sub)
		return exitUsage
	}
}

func runCAInit(args []string) int {
	fs := flag.NewFlagSet("ca init", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	var (
		// The defaults are deliberately empty: a flag that was not given must
		// not overwrite a value that config.json already carries. The built-in
		// default of each setting is applied by the ca package, and is named in
		// the help text below.
		cn        = fs.String("cn", "", "common name of the root certificate (default: minissl Local Root CA)")
		lifetime  = fs.String("lifetime", "", "root certificate lifetime, e.g. 3650d (default: 3650d)")
		publicURL = fs.String("public-url", "", "base URL clients reach this server on, e.g. https://ca.example:19443 (default: http://localhost:19080)")
		httpAddr  = fs.String("http", "", "HTTP listen address (default: :19080)")
		httpsAddr = fs.String("https", "", "HTTPS listen address (default: :19443)")
		token     = fs.String("token", "", "API token (default: generate a strong one)")
		crlNext   = fs.String("crl-next-update", "", "how long a CRL stays valid (default: 168h)")
		serverSAN stringList
		force     = fs.Bool("force", false, "replace an existing CA: the old root key, database and client material move to state/archive/<timestamp>/")
	)
	fs.Var(&serverSAN, "server-san", "name of the API's own TLS certificate, repeatable: dns:ca.example, ip:10.0.0.5 (the root CA certificate carries no hostnames; the leaf also gets localhost, the hostname and the public-url host)")
	rest, err := parse(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(rest) > 0 {
		fmt.Fprintf(os.Stderr, "minissl ca init: unexpected argument %q\n", rest[0])
		return exitUsage
	}
	// An unset flag stays zero, which means "use what config.json says".
	var lt, cu time.Duration
	if strings.TrimSpace(*lifetime) != "" {
		if lt, err = ca.ParseDuration(*lifetime); err != nil {
			return fail(err)
		}
	}
	if strings.TrimSpace(*crlNext) != "" {
		if cu, err = ca.ParseDuration(*crlNext); err != nil {
			return fail(err)
		}
	}

	c, err := ca.Init(g.state, ca.InitOptions{
		RootCN:     *cn,
		Lifetime:   lt,
		PublicURL:  *publicURL,
		HTTPAddr:   *httpAddr,
		HTTPSAddr:  *httpsAddr,
		Token:      *token,
		CRLNextUpd: cu,
		ServerSANs: serverSAN,
		Force:      *force,
	})
	if err != nil {
		return fail(err)
	}

	root, err := c.RootInfo()
	if err != nil {
		return fail(err)
	}
	if g.json {
		printJSON(map[string]any{"state": g.state, "root": root, "token": c.Token()})
		return exitOK
	}
	fmt.Printf("root CA created in %s\n\n", g.state)
	fmt.Printf("  subject      %s\n", root.Subject)
	fmt.Printf("  fingerprint  %s\n", root.Fingerprint)
	fmt.Printf("  valid until  %s\n", root.NotAfter.Format(time.RFC3339))
	fmt.Printf("  certificate  %s\n", filepath.Join(g.state, "ca", "ca.crt"))
	fmt.Printf("  private key  %s (0600 — keep it offline in production)\n", filepath.Join(g.state, "ca", "ca.key"))
	fmt.Printf("  API token    %s\n\n", c.Token())
	printServerNames(c)
	fmt.Println("next steps:")
	fmt.Printf("  minissl serve --state %s\n", g.state)
	fmt.Printf("  curl -fsS %s/ca.pem -o ca.pem   # distribute the root\n", strings.TrimRight(c.Config().PublicURL, "/"))
	return exitOK
}

func runCAShow(args []string) int {
	fs := flag.NewFlagSet("ca show", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	if _, err := parse(fs, args); err != nil {
		return exitUsage
	}
	c, err := g.open()
	if err != nil {
		return fail(err)
	}
	root, err := c.RootInfo()
	if err != nil {
		return fail(err)
	}
	info, err := c.CurrentCRLInfo()
	if err != nil {
		return fail(err)
	}
	certs, err := c.List()
	if err != nil {
		return fail(err)
	}
	if g.json {
		printJSON(map[string]any{"root": root, "crl": info, "certs": certs})
		return exitOK
	}
	fmt.Printf("state        %s\n", g.state)
	fmt.Printf("subject      %s\n", root.Subject)
	fmt.Printf("fingerprint  %s\n", root.Fingerprint)
	fmt.Printf("serial       %s\n", root.Serial)
	fmt.Printf("valid        %s .. %s%s\n", root.NotBefore.Format("2006-01-02"), root.NotAfter.Format("2006-01-02"), expiring(root.NotAfter))
	fmt.Printf("crl          number %d, updated %s, next %s, %d revoked%s\n",
		info.Number, fmtTime(info.LastUpdate), fmtTime(info.NextUpdate), info.Revoked, staleMark(info.Stale))
	fmt.Printf("certificates %d\n", len(certs))
	if names, err := c.Get("server"); err == nil {
		fmt.Printf("server names %s\n", strings.Join(names.Names(), ", "))
		fmt.Printf("             (the API's own TLS leaf: the names clients verify at https://...:19443)")
		fmt.Println()
	}
	cfg := c.Config()
	fmt.Printf("public url   %s\n", cfg.PublicURL)
	fmt.Printf("listeners    http %s, https %s\n", cfg.HTTPAddr, cfg.HTTPSAddr)
	fmt.Printf("token        %s\n", tokenMark(c.Token()))
	return exitOK
}

// runCAKey prints the root private key, so an operator can move it to an
// offline machine. The warning goes to stderr, the key to stdout.
func runCAKey(args []string) int {
	fs := flag.NewFlagSet("ca key", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	if _, err := parse(fs, args); err != nil {
		return exitUsage
	}
	c, err := g.open()
	if err != nil {
		return fail(err)
	}
	raw, err := c.KeyPEM()
	if err != nil {
		return fail(err)
	}
	fmt.Fprintln(os.Stderr, "warning: this is the private key of your root CA: anyone holding it can mint certificates your clients trust.")
	fmt.Fprintln(os.Stderr, "warning: copy it to an offline machine, then run `minissl ca init --force` here and keep this CA issuing only.")
	os.Stdout.Write(raw)
	return exitOK
}

// runCASan shows and edits the names of the API's own TLS certificate: the
// FQDN and the address clients reach this server on. The root CA certificate
// carries no hostnames, so this is where they belong.
func runCASan(args []string) int {
	fs := flag.NewFlagSet("ca san", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	var add, set, remove stringList
	fs.Var(&add, "add", "add a name, repeatable: dns:ca.example, ip:10.0.0.5")
	fs.Var(&set, "set", "replace the configured names, repeatable")
	fs.Var(&remove, "remove", "drop a configured name, repeatable")
	if _, err := parse(fs, args); err != nil {
		return exitUsage
	}
	c, err := g.open()
	if err != nil {
		return fail(err)
	}

	current := c.ServerSANsConfig()
	if len(set) == 0 && len(add) == 0 && len(remove) == 0 {
		if g.json {
			printJSON(map[string]any{"configured": current, "leaf": leafNames(c)})
			return exitOK
		}
		fmt.Printf("configured   %s\n", joinOr(current, "(none: only the automatic names)"))
		printServerNames(c)
		return exitOK
	}

	next := []string{}
	if len(set) > 0 {
		next = append(next, set...)
	} else {
		next = append(next, current...)
	}
	next = append(next, add...)
	for _, r := range remove {
		key := sanKey(r)
		kept := next[:0]
		for _, v := range next {
			if sanKey(v) != key {
				kept = append(kept, v)
			}
		}
		next = kept
	}

	if err := c.SetServerSANs(next); err != nil {
		return fail(err)
	}
	// Reissue the leaf now: EnsureServerCert sees a configured name missing
	// from the certificate in service and signs a new one.
	_, before, _, _ := c.Bundle("server")
	certPEM, _, err := c.EnsureServerCert(0)
	if err != nil {
		return fail(err)
	}
	reissued := !bytes.Equal(before, certPEM)
	if g.json {
		printJSON(map[string]any{
			"configured": c.ServerSANsConfig(),
			"leaf":       leafNames(c),
			"reissued":   reissued,
		})
		return exitOK
	}
	switch {
	case reissued:
		fmt.Println("server names updated, the API certificate was reissued")
	case len(remove) > 0:
		fmt.Println("server names updated; the certificate in service keeps the removed names until its next reissue")
		fmt.Println("               (a leaf with an extra name is harmless; `minissl renew server` shrinks it now)")
	default:
		fmt.Println("server names updated; the certificate in service already covers them")
	}
	printServerNames(c)
	fmt.Println("clients that already trust the root need no change: reload the new certificate at https://<name>:19443")
	return exitOK
}

// leafNames returns the SANs of the server leaf, for JSON output.
func leafNames(c *ca.CA) []string {
	rec, err := c.Get("server")
	if err != nil {
		return nil
	}
	return rec.Names()
}

// sanKey normalises one SAN for comparison: "ca.example" and "dns:ca.example"
// and "DNS:CA.example" all name the same subject alternative name.
func sanKey(v string) string {
	if s, err := ca.ParseSANs([]string{v}); err == nil && len(s.List()) == 1 {
		return s.List()[0]
	}
	return strings.ToLower(strings.TrimSpace(v))
}

func joinOr(list []string, when string) string {
	if len(list) == 0 {
		return when
	}
	return strings.Join(list, ", ")
}

// printServerNames reports the names of the certificate the API serves.
func printServerNames(c *ca.CA) {
	rec, err := c.Get("server")
	if err != nil {
		return
	}
	fmt.Printf("  server names %s\n", strings.Join(rec.Names(), ", "))
	fmt.Println("               (the API's own TLS leaf: what clients verify at https://<name>:19443;")
	fmt.Println("                the root CA certificate carries no hostnames)")
}

// ---------------------------------------------------------------- issue

// stringList collects a repeatable string flag.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func runIssue(args []string) int {
	fs := flag.NewFlagSet("issue <id>", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	var (
		sans     stringList
		cn       = fs.String("cn", "", "common name (default: the first subject alternative name)")
		lifetime = fs.String("lifetime", "", "certificate lifetime, e.g. 825d (default: the configured leaf lifetime)")
		out      = fs.String("out", "", "also copy key.pem, cert.pem and chain.pem into this directory")
		showKey  = fs.Bool("print-key", false, "print the private key to stdout")
	)
	fs.Var(&sans, "san", "subject alternative name, repeatable: dns:api.local, ip:127.0.0.1, email:a@b, uri:https://x (bare values are guessed)")
	rest, err := parse(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "usage: minissl issue <id> --san dns:api.local [--san ip:127.0.0.1]")
		return exitUsage
	}
	id := rest[0]

	c, err := g.open()
	if err != nil {
		return fail(err)
	}
	lt := time.Duration(0)
	if strings.TrimSpace(*lifetime) != "" {
		if lt, err = ca.ParseDuration(*lifetime); err != nil {
			return fail(err)
		}
	}
	res, err := c.Issue(ca.IssueRequest{ID: id, CN: *cn, SANs: sans, Lifetime: lt})
	if err != nil {
		return fail(err)
	}
	if *out != "" {
		if err := copyBundle(*out, res); err != nil {
			return fail(err)
		}
	}
	if g.json {
		printJSON(res)
		return exitOK
	}
	printIssued(res)
	if *showKey {
		fmt.Printf("\n----- PRIVATE KEY -----\n%s", res.KeyPEM)
	}
	return exitOK
}

func printIssued(res *ca.IssueResult) {
	fmt.Printf("issued %s\n\n", res.ID)
	fmt.Printf("  id           %s\n", res.ID)
	fmt.Printf("  common name  %s\n", res.CN)
	fmt.Printf("  sans         %s\n", strings.Join(res.SANs, ", "))
	fmt.Printf("  serial       %s\n", res.Serial)
	fmt.Printf("  fingerprint  %s\n", res.Fingerprint)
	fmt.Printf("  valid        %s .. %s\n", res.NotBefore.Format(time.RFC3339), res.NotAfter.Format(time.RFC3339))
	fmt.Printf("  directory    %s\n", res.Path)
	fmt.Println()
	fmt.Println("  key.pem     private key (0600, also returned to the caller)")
	fmt.Println("  cert.pem    the certificate")
	fmt.Println("  chain.pem   certificate + root, for servers that want one file")
	if res.CRL != nil {
		fmt.Printf("\ncrl number %d, %d revoked, next update %s\n", res.CRL.Number, res.CRL.Revoked, fmtTime(res.CRL.NextUpdate))
	}
}

func copyBundle(dir string, res *ca.IssueResult) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"key.pem", res.KeyPEM, 0o600},
		{"cert.pem", res.CertPEM, 0o644},
		{"chain.pem", res.ChainPEM, 0o644},
	}
	for _, f := range files {
		if err := os.WriteFile(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return fmt.Errorf("write %s: %w", f.name, err)
		}
	}
	return nil
}

// ---------------------------------------------------------------- revoke

func runRevoke(args []string) int {
	fs := flag.NewFlagSet("revoke <id>", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	reason := fs.String("reason", "unspecified", "CRL reason: unspecified, keyCompromise, caCompromise, affiliationChanged, superseded, cessationOfOperation, certificateHold, privilegeWithdrawn, aaCompromise")
	rest, err := parse(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "usage: minissl revoke <id> [--reason keyCompromise]")
		return exitUsage
	}
	c, err := g.open()
	if err != nil {
		return fail(err)
	}
	rec, info, err := c.Revoke(rest[0], *reason)
	if err != nil {
		return fail(err)
	}
	if g.json {
		printJSON(map[string]any{"cert": rec, "crl": info})
		return exitOK
	}
	fmt.Printf("revoked %s (serial %s, reason %s)\n", rec.ID, rec.Serial, rec.Reason)
	fmt.Printf("crl number %d, %d revoked, next update %s\n", info.Number, info.Revoked, fmtTime(info.NextUpdate))
	fmt.Printf("key material kept in %s\n", rec.Path)
	return exitOK
}

func runUnrevoke(args []string) int {
	fs := flag.NewFlagSet("unrevoke <id>", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	rest, err := parse(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "usage: minissl unrevoke <id>")
		return exitUsage
	}
	c, err := g.open()
	if err != nil {
		return fail(err)
	}
	rec, info, err := c.Unrevoke(rest[0])
	if err != nil {
		return fail(err)
	}
	if g.json {
		printJSON(map[string]any{"cert": rec, "crl": info})
		return exitOK
	}
	fmt.Printf("removed %s from the CRL (serial %s)\n", rec.ID, rec.Serial)
	fmt.Printf("crl number %d, %d revoked\n", info.Number, info.Revoked)
	return exitOK
}

func runRenew(args []string) int {
	fs := flag.NewFlagSet("renew <id>", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	lifetime := fs.String("lifetime", "", "new lifetime, e.g. 825d (default: the configured leaf lifetime)")
	rest, err := parse(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "usage: minissl renew <id> [--lifetime 825d]")
		return exitUsage
	}
	c, err := g.open()
	if err != nil {
		return fail(err)
	}
	lt := time.Duration(0)
	if strings.TrimSpace(*lifetime) != "" {
		if lt, err = ca.ParseDuration(*lifetime); err != nil {
			return fail(err)
		}
	}
	res, err := c.Renew(rest[0], lt)
	if err != nil {
		return fail(err)
	}
	if g.json {
		printJSON(res)
		return exitOK
	}
	fmt.Printf("renewed %s: the old serial is on the CRL with reason superseded\n\n", res.ID)
	printIssued(res)
	return exitOK
}

// ---------------------------------------------------------------- list / show

func runList(args []string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	if _, err := parse(fs, args); err != nil {
		return exitUsage
	}
	c, err := g.open()
	if err != nil {
		return fail(err)
	}
	certs, err := c.List()
	if err != nil {
		return fail(err)
	}
	if g.json {
		printJSON(certs)
		return exitOK
	}
	if len(certs) == 0 {
		fmt.Println("no certificates yet: minissl issue api.local --san dns:api.local")
		return exitOK
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tKIND\tSTATUS\tSERIAL\tNAMES\tNOT AFTER")
	for _, r := range certs {
		status := string(r.Status)
		if r.Status == ca.StatusActive && time.Now().After(r.NotAfter) {
			status = "expired"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			r.ID, r.Kind, status, r.Serial, strings.Join(r.Names(), ","), r.NotAfter.Format("2006-01-02"))
	}
	w.Flush()
	return exitOK
}

func runShow(args []string) int {
	fs := flag.NewFlagSet("show <id>", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	key := fs.Bool("key", false, "print the private key")
	cert := fs.Bool("cert", false, "print the certificate PEM")
	chain := fs.Bool("chain", false, "print the chain PEM (certificate + root)")
	rest, err := parse(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "usage: minissl show <id> [--key] [--cert] [--chain]")
		return exitUsage
	}
	c, err := g.open()
	if err != nil {
		return fail(err)
	}
	rec, err := c.Get(rest[0])
	if err != nil {
		return fail(err)
	}
	if *cert || *chain || *key {
		keyPEM, certPEM, chainPEM, err := c.Bundle(rec.ID)
		if err != nil {
			return fail(err)
		}
		if *cert {
			os.Stdout.Write(certPEM)
		}
		if *chain {
			os.Stdout.Write(chainPEM)
		}
		if *key {
			os.Stdout.Write(keyPEM)
		}
		return exitOK
	}
	if g.json {
		printJSON(rec)
		return exitOK
	}
	fmt.Printf("id           %s\n", rec.ID)
	fmt.Printf("kind         %s\n", rec.Kind)
	fmt.Printf("status       %s\n", rec.Status)
	fmt.Printf("common name  %s\n", rec.CN)
	fmt.Printf("sans         %s\n", strings.Join(rec.Names(), ", "))
	fmt.Printf("serial       %s\n", rec.Serial)
	fmt.Printf("fingerprint  %s\n", rec.Fingerprint)
	fmt.Printf("issued       %s\n", rec.IssuedAt.Format(time.RFC3339))
	fmt.Printf("valid        %s .. %s%s\n", rec.NotBefore.Format(time.RFC3339), rec.NotAfter.Format(time.RFC3339), expiring(rec.NotAfter))
	if rec.Status == ca.StatusRevoked {
		fmt.Printf("revoked      %s reason %s\n", rec.RevokedTime().Format(time.RFC3339), rec.Reason)
	}
	fmt.Printf("directory    %s\n", rec.Path)
	return exitOK
}

// ---------------------------------------------------------------- crl

func runCRL(args []string) int {
	fs := flag.NewFlagSet("crl", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	refresh := fs.Bool("refresh", false, "regenerate the CRL before printing it")
	entries := fs.Bool("entries", true, "list the revoked serial numbers")
	rest, err := parse(fs, args)
	if err != nil {
		return exitUsage
	}
	if len(rest) > 0 && rest[0] == "refresh" { // `minissl crl refresh`
		*refresh = true
		rest = rest[1:]
	}
	if len(rest) > 0 {
		fmt.Fprintf(os.Stderr, "minissl crl: unexpected argument %q\n", rest[0])
		return exitUsage
	}
	c, err := g.open()
	if err != nil {
		return fail(err)
	}
	var info *ca.CRLInfo
	if *refresh {
		info, err = c.RefreshCRL()
	} else {
		info, err = c.CurrentCRLInfo()
	}
	if err != nil {
		return fail(err)
	}
	if err := c.VerifyCRL(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: the CRL does not verify against the root certificate: %v\n", err)
	}
	if g.json {
		printJSON(map[string]any{"crl": info, "revoked": crlSerials(c)})
		return exitOK
	}
	fmt.Printf("crl          %s\n", info.Path)
	if info.URL != "" {
		// The URL every certificate advertises, DER as RFC 5280 §4.2.1.13 wants
		// it at a distribution point: what a client reaches, not what is on disk.
		fmt.Printf("point        %s\n", info.URL)
	}
	fmt.Printf("number       %d\n", info.Number)
	fmt.Printf("updated      %s, next update %s%s\n", fmtTime(info.LastUpdate), fmtTime(info.NextUpdate), staleMark(info.Stale))
	fmt.Printf("revoked      %d\n", info.Revoked)
	if err := c.VerifyCRL(); err == nil {
		fmt.Printf("signature    verified against the root certificate\n")
	}
	if *entries {
		list := crlSerials(c)
		if len(list) == 0 {
			fmt.Println("\nno revoked certificates")
			return exitOK
		}
		fmt.Println()
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "SERIAL\tREVOKED\tREASON")
		for _, e := range list {
			fmt.Fprintf(w, "%v\t%v\t%v\n", e["serial"], fmtTime(e["at"].(time.Time)), e["reason"])
		}
		w.Flush()
	}
	return exitOK
}

// crlSerials renders the CRL entries for printing and JSON output.
func crlSerials(c *ca.CA) []map[string]any {
	rl, err := c.ParseCRL()
	if err != nil {
		return nil
	}
	out := make([]map[string]any, 0, len(rl.RevokedCertificateEntries))
	for _, e := range rl.RevokedCertificateEntries {
		code := e.ReasonCode
		out = append(out, map[string]any{
			"serial":    strings.ToUpper(e.SerialNumber.Text(16)),
			"at":        e.RevocationTime,
			"reason":    ca.ReasonName(code),
			"reason_id": code,
		})
	}
	return out
}

// ---------------------------------------------------------------- token

func runToken(args []string) int {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	rotate := fs.Bool("rotate", false, "replace the token with a fresh one")
	set := fs.String("set", "", "set the token to this value")
	if _, err := parse(fs, args); err != nil {
		return exitUsage
	}
	c, err := g.open()
	if err != nil {
		return fail(err)
	}
	switch {
	case *set != "":
		if err := c.SetToken(*set); err != nil {
			return fail(err)
		}
	case *rotate:
		tok, err := ca.NewToken()
		if err != nil {
			return fail(err)
		}
		if err := c.SetToken(tok); err != nil {
			return fail(err)
		}
	default:
		tok, created, err := c.EnsureToken()
		if err != nil {
			return fail(err)
		}
		if g.json {
			printJSON(map[string]any{"token": tok, "created": created})
			return exitOK
		}
		fmt.Println(tok)
		if created {
			fmt.Fprintf(os.Stderr, "generated a new token, stored in %s\n", filepath.Join(g.state, "config.json"))
		}
		return exitOK
	}
	if g.json {
		printJSON(map[string]any{"token": c.Token()})
		return exitOK
	}
	fmt.Println(c.Token())
	return exitOK
}

// ---------------------------------------------------------------- serve

func runServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	g := &global{}
	g.register(fs)
	var (
		httpAddr  = fs.String("http", "", "HTTP listen address (default: the configured :19080)")
		httpsAddr = fs.String("https", "", "HTTPS listen address (default: the configured :19443)")
		token     = fs.String("token", "", "API token (default: $MINISSL_TOKEN, then the stored token)")
		publicURL = fs.String("public-url", "", "base URL clients reach this server on")
		logLevel  = fs.String("log-level", "info", "debug, info, warn or error")
		noWeb     = fs.Bool("no-web", false, "do not serve the browser interface on /")
		serverSAN stringList
	)
	fs.Var(&serverSAN, "server-san", "names of the API's own TLS certificate, replacing the stored ones: dns:ca.example, ip:10.0.0.5")
	if _, err := parse(fs, args); err != nil {
		return exitUsage
	}
	c, err := g.open()
	if err != nil {
		return fail(err)
	}

	if *publicURL != "" {
		if err := c.SetPublicURL(*publicURL); err != nil {
			return fail(err)
		}
	}
	if len(serverSAN) > 0 {
		if err := c.SetServerSANs(serverSAN); err != nil {
			return fail(err)
		}
	}
	tok := firstNonEmpty(*token, os.Getenv("MINISSL_TOKEN"))
	if tok != "" {
		if err := c.SetToken(tok); err != nil {
			return fail(err)
		}
	} else {
		t, _, err := c.EnsureToken()
		if err != nil {
			return fail(err)
		}
		tok = t
	}

	lvl := slog.LevelInfo
	if err := lvl.UnmarshalText([]byte(*logLevel)); err != nil {
		lvl = slog.LevelInfo
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))

	cfg := c.Config()
	srv := api.New(c, api.Options{
		Token:     tok,
		HTTPAddr:  firstNonEmpty(*httpAddr, cfg.HTTPAddr),
		HTTPSAddr: firstNonEmpty(*httpsAddr, cfg.HTTPSAddr),
		Web:       !*noWeb,
		Logger:    logger,
	})

	// SIGHUP is `systemctl reload minissl`: the listeners shut down gracefully,
	// systemd brings the service straight back, and the new process re-reads
	// config.json — the public URL, the server names, the token.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()

	logger.Info("minissl", "version", Version, "state", g.state)
	logger.Info("root CA", "subject", func() string {
		r, err := c.RootInfo()
		if err != nil {
			return "?"
		}
		return r.Subject
	}())
	if err := srv.Run(ctx); err != nil {
		return fail(err)
	}
	return exitOK
}

// ---------------------------------------------------------------- helpers

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintln(os.Stderr, "minissl:", err)
	}
}

func fail(err error) int {
	fmt.Fprintln(os.Stderr, "minissl:", err)
	return exitError
}

func fmtTime(v any) string {
	t, ok := v.(time.Time)
	if !ok || t.IsZero() {
		return "-"
	}
	return t.Format(time.RFC3339)
}

func expiring(t time.Time) string {
	if time.Now().After(t) {
		return "  (EXPIRED)"
	}
	if time.Now().Add(30 * 24 * time.Hour).After(t) {
		return "  (expiring within 30 days)"
	}
	return ""
}

func staleMark(stale bool) string {
	if stale {
		return "  (STALE: run minissl crl --refresh)"
	}
	return ""
}

func tokenMark(tok string) string {
	if tok == "" {
		return "NOT CONFIGURED (run: minissl token)"
	}
	if len(tok) <= 8 {
		return "configured"
	}
	return tok[:4] + "…" + tok[len(tok)-4:] + " (full token: minissl token)"
}

func usage(w io.Writer) {
	fmt.Fprintf(w, `minissl %s — a tiny local CA: issue and revoke certificates for local and test environments.

usage:
  minissl ca init                 create a root CA in the state directory
  minissl ca show                 show the root CA, the CRL and the configuration
  minissl ca key                  print the root private key (to move it offline)
  minissl ca san                  names of the API's own TLS certificate (--add, --set, --remove)
  minissl issue <id> --san ...    issue a certificate (key, cert, chain in state/clients/<id>)
  minissl revoke <id>             revoke a certificate and publish a new CRL
  minissl unrevoke <id>           remove a certificate from the CRL
  minissl renew <id>              re-sign a certificate, superseding the old serial
  minissl list                    list every certificate
  minissl show <id>               show one certificate (--cert --chain --key print PEM)
  minissl crl                     show the CRL (--refresh regenerates it)
  minissl token                   print the API token (--rotate replaces it)
  minissl serve                   serve the HTTP and HTTPS API, with the web UI on /
                                  (--no-web serves the API only)

examples:
  minissl ca init --public-url http://ca.internal:19080
  minissl serve                   # API on :19080/:19443, web UI on http://host:19080/
  minissl serve --no-web          # the API alone, no browser interface
  minissl issue api.local --san dns:api.local --san ip:127.0.0.1
  minissl revoke api.local --reason keyCompromise
  curl -fsS http://ca.internal:19080/ca.pem -o /usr/local/share/ca-certificates/minissl.crt
  curl -fsS -H "Authorization: Bearer $TOKEN" -X POST http://ca.internal:19080/v1/certs \
       -d '{"id":"db.local","sans":["dns:db.local"]}'

state directory: --state, $MINISSL_STATE, or ./state next to the executable.
every command takes --state and --json.

minissl is a development and testing tool: not for production, not for real
traffic, not for anything that carries a real security guarantee.

`, Version)
}

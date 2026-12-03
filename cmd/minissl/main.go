// Command minissl is a tiny local certificate authority.
//
// It creates a self-signed root CA, issues certificates for hostnames and IP
// addresses, revokes them and publishes a CRL, over a CLI and a token-authenticated
// HTTP/HTTPS API. See README.md.
package main

import (
	"os"

	"minissl/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:]))
}

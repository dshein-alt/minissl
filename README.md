<div align="center">
  <img src="logo.png" alt="minissl logo" width="180" height="180">
</div>

<h1 align="center">miniSSL</h1>

> # ⚠️ Not for production
>
> **miniSSL is a development and testing tool. It is not a security product and
> must not be used in production, in anything that handles real traffic, real
> users, real data or real secrets, or in any real security deployment.**
>
> It is built for convenience in a lab, and convenience is the opposite of what
> a production CA does:
>
> - the API **generates and returns private keys**, so anyone holding the API
>   token can mint certificates your clients trust and can read the keys it
>   hands out;
> - the root private key sits **unencrypted on disk** in the state directory,
>   protected by file permissions alone;
> - there are **no roles, no scopes, no audit log and no rate limiting**: one
>   shared bearer token grants everything;
> - there is **no OCSP, no certificate transparency, no hardware key storage,
>   no key ceremony and no compromise-recovery procedure**;
> - revocation is a CRL that each client must be configured to check, and
>   browsers will not check it.
>
> A real CA needs a documented certification practice statement, offline root
> protection and a compromise plan. This tool has none of that, by design: it
> exists to give test environments, CI jobs and local HTTPS services one root
> certificate to trust. For anything that leaves the lab, use a real CA — your
> enterprise PKI, or Let's Encrypt.

A tiny certificate authority for local and test environments.

It creates one self-signed root CA, issues TLS certificates for hostnames and
IP addresses, revokes them and publishes a signed CRL — over a CLI and a
token-authenticated HTTP/HTTPS API. The point is that every machine in a test
setup installs **one** root certificate, and after that any certificate this
tool issues is trusted by `curl`, browsers, nginx, Go, Python and OpenSSL
without any further configuration.

Written in Go with the standard library only: no CGO, no third-party
dependencies, no OpenSSL at runtime. All X.509 work (keys, certificates, CRLs)
uses `crypto/x509`; the OpenSSL command line is used by the test script as an
independent verifier.

Free software under the [MIT License](LICENSE): use it, copy it, modify it,
ship it, and there is no warranty of any kind. See [License](#license).

```
minissl ca init --public-url http://ca.internal:19080     # one root CA
minissl serve                                             # :19080 HTTP, :19443 HTTPS
minissl issue api.local --san dns:api.local --san ip:127.0.0.1
minissl revoke api.local --reason keyCompromise           # publishes a new CRL
curl -fsS http://ca.internal:19080/ca.pem -o ca.pem       # distribute the root
```

## Contents

- [Build and install](#build-and-install)
- [Quick start](#quick-start)
- [Trust the root CA](#trust-the-root-ca)
- [CLI](#cli)
- [HTTP and HTTPS API](#http-and-https-api)
- [Revocation and the CRL](#revocation-and-the-crl)
- [State directory](#state-directory)
- [Configuration](#configuration)
- [Security notes](#security-notes)
- [Running as a user service](#running-as-a-user-service)
- [Limitations](#limitations)
- [Development](#development)
- [License](#license)

## Build and install

```sh
make build            # ./minissl
make check            # gofmt, go vet, go test -race ./...
make e2e              # end-to-end script: CLI + API + openssl cross-checks
sudo make install     # /usr/local/bin/minissl
```

Requires Go 1.24 or newer. Nothing else: no OpenSSL, no CA tooling, no config
files to write.

The CA lives in a **state directory**, by default `state` next to the
executable, so an installation is portable: copy the binary and its `state`
directory and you have moved the CA. `--state DIR` and `$MINISSL_STATE`
override the location. (Under `go run` the executable is a temporary build
directory, so the fallback is `./state` in the working directory.)

## Quick start

```sh
# 1. Create the root CA. A strong API token is generated and stored.
minissl ca init --public-url http://ca.internal:19080
#    -> state/ca/ca.key (0600), state/ca/ca.crt, state/config.json

# 2. Serve the API. HTTP on :19080, HTTPS on :19443 with a leaf signed by this CA.
minissl serve

# 3. Issue a certificate.
minissl issue api.local --san dns:api.local --san ip:127.0.0.1 --lifetime 825d
#    -> state/clients/api.local/{key.pem,cert.pem,chain.pem,meta.json}

# 4. Use it.
openssl s_server -accept 8443 -cert state/clients/api.local/cert.pem \
                 -key state/clients/api.local/key.pem -www &
curl --cacert state/ca/ca.crt https://api.local:8443/

# 5. Revoke it when the key leaks.
minissl revoke api.local --reason keyCompromise
curl --cacert state/ca/ca.crt --crlfile state/crl.pem https://api.local:8443/   # rejected
```

The same from another machine, over the API:

```sh
TOKEN=$(minissl token)
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" \
  -d '{"id":"db.local","sans":["dns:db.local","ip:10.0.0.11"],"lifetime_days":30}' \
  http://ca.internal:19080/v1/certs
```

The response carries `key_pem`, `cert_pem`, `chain_pem` and `ca_pem`, so a
client needs nothing but the token to get a working certificate.

## Trust the root CA

`GET /ca.pem` is public on purpose: a CA certificate is public data, and the
whole point of the endpoint is that a new machine installs the root with one
command.

```sh
curl -fsS http://ca.internal:19080/ca.pem -o /usr/local/share/ca-certificates/minissl.crt
sudo update-ca-certificates                       # Debian, Ubuntu, ALT, RHEL (ca-certificates)
```

macOS:

```sh
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain ca.pem
```

Per-application, without touching the system store:

| client | how |
|---|---|
| `curl` | `--cacert ca.pem` |
| nginx / Apache | see [nginx](#nginx) below |
| Apache | `SSLCertificateFile` / `SSLCertificateKeyFile`, `SSLCACertificateFile` for clients |
| Go | `RootCAs: x509.NewCertPool()` + `AppendCertsFromPEM` |
| Python `requests` | `verify="ca.pem"` |
| OpenSSL CLI | `-CAfile ca.pem` |
| Node | `NODE_EXTRA_CA_CERTS=/path/ca.pem` |
| Java | `keytool -importcert -keystore cacerts -file ca.pem` |

### nginx

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name db.internal;

    ssl_certificate     /etc/miniSSL/clients/db.local/cert.pem;   # the leaf
    ssl_certificate_key /etc/miniSSL/clients/db.local/key.pem;    # its key

    ssl_protocols TLSv1.2 TLSv1.3;
}
```

Use `cert.pem`, **not** `chain.pem`: a TLS server must not send its own trust
anchor (RFC 8446 section 4.4.2), the client already has the root, and miniSSL
has no intermediate CAs, so a leaf is a complete chain. `chain.pem` — leaf plus
root in one file — is for clients that want the whole chain in one place: Go's
`tls.X509KeyPair`, Java keystores, `openssl s_server -cert`.

Points that bite:

- issue the certificate for the name clients use (`--san dns:db.internal
  --san ip:10.0.0.11`), not for `localhost`;
- copy `cert.pem` and `key.pem` to the nginx host — the state directory lives on
  the CA machine; keep the key mode `0600`, root-owned, outside the document
  root (nginx reads it once at startup, so permissions are enough);
- nginx caches the certificate when it loads its configuration, so after
  `minissl renew db.local` run `systemctl reload nginx`;
- keys are unencrypted PKCS#8, which nginx accepts: no `ssl_password_file`, and
  no `ssl_dhparam` because the keys are ECDSA.

For client certificates, the CA certificate and the CRL go in the server block:

```nginx
ssl_client_certificate /etc/miniSSL/ca/ca.crt;
ssl_verify_client      on;
ssl_crl                /etc/miniSSL/crl.pem;   # revocation of CLIENT certificates
```

`ssl_crl` applies to client verification only: nginx does not check the CRL of
its own server certificate, and neither do browsers.

Revocation checking is opt-in per client — see
[Revocation and the CRL](#revocation-and-the-crl).

## CLI

Every command accepts `--state DIR` (before or after the command name) and
`--json`.

| command | what it does |
|---|---|
| `ca init` | create the root CA, the CRL and the server leaf |
| `ca show` | root fingerprint and validity, CRL state, listener addresses |
| `ca key` | print the root private key, to move it to an offline machine |
| `ca san` | show and edit the names of the API's own TLS certificate |
| `issue <id>` | generate a key pair, sign a leaf, store the bundle |
| `revoke <id>` | put the serial on the CRL, publish a new CRL |
| `unrevoke <id>` | take the serial off the CRL again |
| `renew <id>` | re-sign with the same key, superseding the old serial |
| `list` | every certificate, active and revoked |
| `show <id>` | one certificate; `--cert`, `--chain`, `--key` print PEM |
| `crl` | show the CRL and verify its signature; `--refresh` regenerates it |
| `token` | print the API token; `--rotate` replaces it, `--set T` sets it |
| `serve` | serve the HTTP and HTTPS API |
| `version` | print the version |

Useful flags:

```
ca init   --cn NAME --lifetime 3650d --public-url URL --server-san NAME
          --http ADDR --https ADDR --token T --crl-next-update 168h --force
ca san    --add NAME --set NAME --remove NAME   (repeatable; no flag = show)
issue     --san dns:api.local --san ip:127.0.0.1 --cn NAME --lifetime 825d
          --out DIR --print-key
revoke    --reason keyCompromise
renew     --lifetime 825d
serve     --http ADDR --https ADDR --token T --public-url URL --server-san NAME
          --log-level info
```

Subject alternative names are `dns:x`, `ip:x`, `email:x`, `uri:x`; a bare
value is guessed (`--san 10.0.0.5` is an IP, `--san api.local` is a DNS name).
Wildcards work (`--san '*.svc.local'`). Lifetimes are `825`, `825d`, `2w`,
`720h` — a bare number is days.

`ca init --force` replaces an existing CA. Nothing is deleted: the old root
key, database, CRL and client material move to `state/archive/<timestamp>/`.

## HTTP and HTTPS API

Two listeners, one handler:

| listener | default | notes |
|---|---|---|
| HTTP | `:19080` | plain, token-authenticated |
| HTTPS | `:19443` | leaf signed by this CA, auto-reissued before it expires |

Public, no token:

| endpoint | what |
|---|---|
| `GET /ca.pem` | the root certificate, PEM, with an `ETag` |
| `GET /crl.pem` | the current CRL, PEM |
| `GET /crl.der` | the current CRL, DER (the form a CRL Distribution Point points at) |
| `GET /healthz` | liveness, CRL number and staleness |
| `GET /` | endpoint index |

Authenticated with `Authorization: Bearer <token>` (or `X-Minissl-Token`):

| endpoint | what |
|---|---|
| `GET /v1/ca` | root summary, CRL state, certificate counts, config (token redacted) |
| `GET /v1/certs` | list all certificates |
| `POST /v1/certs` | issue: `{"id","cn","sans":[...],"lifetime_days":N}` → key, cert, chain, ca |
| `GET /v1/certs/{id}` | detail; `?include=cert,chain,key,ca` adds PEM bodies |
| `DELETE /v1/certs/{id}` | revoke; `?reason=keyCompromise` |
| `POST /v1/certs/{id}/renew` | renew, keeping the client's key |
| `POST /v1/revoke` | revoke by body `{"id","reason"}` |
| `POST /v1/unrevoke` | remove from the CRL by body `{"id"}` |
| `GET /v1/crl` | CRL metadata and the revoked serial numbers |
| `POST /v1/crl/refresh` | regenerate the CRL |

Errors are JSON: `{"error":{"code":"already_exists","message":"..."}}`, with
`400` for validation, `401` for a missing or bad token, `404` for an unknown
id, `409` for a duplicate or reserved id, `410` for a double revoke, `503`
when the server has no token configured (in which case `/v1` refuses to run at
all, while `/ca.pem` and `/crl.pem` keep working).

```sh
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" \
  -d '{"id":"api.local","sans":["dns:api.local","ip:127.0.0.1"]}' \
  https://ca.internal:19443/v1/certs

curl -fsS -X DELETE -H "Authorization: Bearer $TOKEN" \
  'https://ca.internal:19443/v1/certs/api.local?reason=keyCompromise'
```

## Revocation and the CRL

Revoking a certificate adds its serial to a CRL signed by the root, and
regenerates `state/crl.pem` and `state/crl.der`. The server regenerates the
list on every revocation and on an hourly timer, so a list is never served
past its `nextUpdate`. Every issued certificate carries a CRL Distribution
Point pointing at `<public-url>/crl.pem`.

The key material of a revoked client is **never deleted**: revocation is a CRL
entry, not a file removal, and `state/clients/<id>/` stays readable for
forensics.

Checking is per-client and opt-in:

```sh
# OpenSSL CLI
openssl verify -crl_check -CAfile ca.pem -CRLfile crl.pem cert.pem

# curl
curl --cacert ca.pem --crlfile crl.pem https://api.local:8443/

# nginx: CRL for client certificates
ssl_crl /etc/ssl/minissl/crl.pem;

# Go
pool := x509.NewCertPool(); pool.AddCert(root)
leaf.Verify(x509.VerifyOptions{Roots: pool, CRLs: crls})   // crls from ParseRevocationList
```

Browsers do not check CRLs of private CAs in practice (they use OCSP stapling,
and this tool has no OCSP responder). For browser-facing test environments,
treat revocation as a server-side concern: check the CRL in your application
or reverse proxy, and keep leaf lifetimes short so revocation matters less.

Renewing a certificate (`minissl renew <id>`) re-signs it with the same key and
names, a new serial, and puts the superseded serial on the CRL with reason
`superseded`.

## State directory

```
state/
  ca/ca.key            root private key, PKCS#8, mode 0600
  ca/ca.crt            root certificate
  clients/<id>/        key.pem  cert.pem  chain.pem  meta.json
  server/              the API's own TLS leaf, signed by this CA
  crl.pem  crl.der     the current CRL
  db.json              the certificate database (index.txt of a classic mini-CA)
  config.json          public URL, ports, lifetimes, server names, API token (0600)
  archive/<timestamp>/  material of a CA replaced with --force
  state.lock           flock over the whole directory
```

Everything is under one directory: back it up by copying it, move it by
copying it. `db.json` is human-readable JSON, so a state directory is auditable
with `jq`.

Concurrent `minissl` processes and the API share one state directory safely:
mutating operations take an exclusive `flock` over the directory, and every
file is written through a temporary file and renamed, so a crash cannot leave a
half-written database.

## Configuration

`state/config.json` is written by `ca init` and read by every command;
`minissl ca show` prints the effective values.

| key | default | meaning |
|---|---|---|
| `token` | generated | the API bearer token |
| `public_url` | `http://localhost:19080` | the URL clients reach the server on; baked into the CRL Distribution Point and into the server leaf's SANs |
| `http_addr` | `:19080` | HTTP listener |
| `https_addr` | `:19443` | HTTPS listener |
| `root_lifetime_days` | `3650` | root validity |
| `leaf_lifetime_days` | `825` | default leaf validity (the limit Apple enforces) |
| `crl_next_update_hours` | `168` | how long a published CRL stays valid |
| `root_cn` | `minissl Local Root CA` | root common name |
| `server_sans` | (empty) | extra names of the API's own TLS certificate, `dns:x` / `ip:y` |

Precedence: flag, then environment (`MINISSL_TOKEN`, `MINISSL_STATE`), then
`config.json`, then the default.

### Starting from config.json.example

The repository ships a documented `config.json.example`: every setting, its
default, and what it changes. Start an installation from it:

```sh
mkdir -p state && cp config.json.example state/config.json
$EDITOR state/config.json          # names, ports, lifetimes, root CN
minissl ca init                    # honours what is configured there
minissl ca show                    # the effective values
```

`ca init` keeps the `config.json` it finds and overwrites only the values you
pass as flags — the flags of `ca init` default to "not set" for exactly this
reason — so pre-editing the file is how you fix the names, ports and lifetimes
of a CA before its root key is created. Keys that start with `_` are comments
and are ignored, which is what lets the example document itself.

A test keeps the example honest: every key it documents has to be a real
setting of the configuration, so a renamed option fails the build instead of
surprising you in a deployment. The server re-reads the token from disk on
every authenticated request, so `minissl token --rotate` takes effect without a
restart.

### Which certificate carries which names

A **root CA certificate carries no hostnames**. A TLS client never matches a
trust anchor against a name — the root is matched by signature and by chain
only, so a SAN on a root certificate is meaningless for verification. The
certificate that has to carry your FQDN and address is the **server leaf**: the
one the API serves on `https://<host>:19443`, listed as `server` by
`minissl list`.

By default it covers `localhost`, `127.0.0.1`, `::1`, the machine hostname
(short and `.local`) and the host in `public_url`. Add the names your clients
actually type:

```sh
minissl ca init --public-url https://ca.example:19443                 --server-san dns:ca.example --server-san ip:10.88.13.52

# or on an existing installation; the leaf is reissued immediately
minissl ca san --add dns:ca.example --add ip:10.88.13.52
minissl ca san                       # show the configured and the served names
minissl ca san --set dns:ca.example  # replace the list
minissl ca san --remove ip:10.88.13.52
minissl serve --server-san dns:ca.example --server-san ip:10.88.13.52
```

The leaf is reissued automatically when it is missing, revoked, expiring within
30 days, or when a name that is configured is absent from the certificate in
service — for DNS names and for addresses alike. Removing a name shrinks the
configuration; the certificate in service keeps the old names until its next
reissue (`minissl renew server` forces one), which is harmless: an extra name
on a leaf is not a security problem, a missing one is.

Verify what a client will see:

```sh
openssl x509 -in state/server/cert.pem -noout -text | grep -A1 "Subject Alternative Name"
curl --cacert ca.pem https://ca.example:19443/healthz
```

Issued client certificates take their names from `--san` at issue time and are
unaffected by `server_sans`.

Crypto defaults: ECDSA P-256, SHA-256, TLS 1.2+, serial numbers from a
monotonic counter, leaves with `ServerAuth`+`ClientAuth` extended key usage and
a root that cannot mint intermediate CAs (`pathLenConstraint 0`).

## Security notes

The disclaimer at the top of this file is the summary; these are the details
behind it.

- **The API returns private keys.** Keys are generated server-side so a client
  only needs the token — convenient for test environments, and the opposite of
  what a public CA does. Anyone with the token can mint certificates your
  clients trust, and can read the keys the API hands out. Bind the server to a
  trusted network, keep the token out of shell history and logs, and rotate it
  with `minissl token --rotate`.
- **The root key stays on disk**, unencrypted, mode `0600`. For anything beyond
  a test lab, generate the CA, print the key with `minissl ca key`, move it
  offline, and re-init this instance with `ca init --force` so the online CA
  is not the trust anchor.
- **`/ca.pem` and `/crl.pem` are public.** That is the intent: they are public
  artefacts, and clients must be able to fetch them before they have any
  credentials.
- **HTTPS of the API** is signed by this CA, so a client that installed the
  root verifies the API without flags. Plain HTTP on `:19080` is offered for
  scripted issuance on a trusted network; use `:19443` when the network is not.
- The token is compared in constant time; requests are logged without
  credentials.

## Limitations

Deliberately out of scope, to stay small:

- No ACME, no OCSP responder, no EST/CSR enrollment: the server generates keys.
  A CSR-signing mode would be the natural extension.
- No roles, no per-token scopes, no audit log, no rate limiting.
- No RSA and no legacy hash support: ECDSA P-256 and SHA-256 only.
- No intermediate CAs, no cross-certificates, no CRLDP/OCSP URLs beyond the CRL
  distribution point, no HTTP-issued CRLs to browsers.
- One CRL for the whole CA (no partitioning), and revoked certificates stay on
  it after they expire.
- No clustering: one state directory, protected by a local file lock.

## Running as a user service

`packaging/systemd/minissl.service` is a **user** unit: it runs as you, inside
your login session, needs no root, and touches nothing outside your home
directory.

```sh
make user-unit                     # binary -> ~/.local/bin, unit -> ~/.config/systemd/user
~/.local/bin/minissl --state ~/.local/share/minissl ca init \
     --public-url https://ca.internal:19443 \
     --server-san dns:ca.internal --server-san ip:10.0.0.5
systemctl --user enable --now minissl
systemctl --user status minissl
journalctl --user -u minissl -f
```

`ca init` runs before the first start: it creates the root key in the state
directory.

| | |
|---|---|
| account | you — no service user, no privileges, no system unit |
| state | `~/.local/share/minissl` (`MINISSL_STATE`) |
| binary | `~/.local/bin/minissl`, static (`CGO_ENABLED=0`) |
| listeners | `127.0.0.1:19080` and `127.0.0.1:19443` (`MINISSL_HTTP`, `MINISSL_HTTPS`) |
| extra flags | `MINISSL_ARGS` |
| restart | `Restart=always`, `RestartSec=2s`, graceful `SIGTERM`, `UMask=0077` |

Ports, paths and flags are the `Environment=` lines at the top of the unit; edit
them, then `systemctl --user daemon-reload && systemctl --user restart minissl`.
A restart is graceful: `SIGTERM` lets in-flight requests finish. There is no
reload on purpose — the token and the server certificate settings are re-read
from disk while the service runs, so rotating a token needs no restart at all,
and the changes that do need one (the listen addresses) are not something a
reload can apply either.

To keep the service up when you are logged out, and to have it start at boot:

```sh
loginctl enable-linger $USER       # your own account, no privileges needed
```

The unit applies **no sandboxing**, deliberately: this is a CA for test
environments, and the directives a user manager offers (`PrivateTmp`,
`Protect*`, `SystemCallFilter`, `MemoryDenyWriteExecute`, ...) need unprivileged
user namespaces, which many hosts refuse. Add them yourself if your host allows
them (`cat /proc/sys/user/max_user_namespaces` > 0, and
`kernel.unprivileged_userns_clone` = 1 where the knob exists); a host that says
no fails the service in a loop with `status=218/CAPABILITIES`.

- If you do enable `PrivateTmp`, it covers `/tmp` **and** `/var/tmp`, so keep
  the state directory out of both.
- Ports below 1024 need privileges a user service does not have. Keep 19080 and
  19443, or put nginx in front.
- Ports below 1024 need privileges a user service does not have. Keep 19080 and
  19443, or put nginx in front.
- Back up `~/.local/share/minissl`: the root key is the crown.

## Development

```
cmd/minissl/         the binary
config.json.example  a documented starting point for state/config.json
packaging/systemd/   a user service unit
internal/ca/         the CA: root, issuance, revocation, CRL, state, locking
internal/api/        the HTTP/HTTPS API: routing, auth, handlers
internal/cli/        the command line: flags, commands, output
scripts/e2e.sh       end-to-end: CLI + API + openssl as an independent verifier
```

```sh
make check     # gofmt -l, go vet, go test -race ./...
make e2e       # builds and drives the real binary through the whole flow
go test -cover ./internal/...
```

The CA package tests verify the properties that matter: the root signs CRLs and
cannot mint intermediates, leaves chain to the root and verify for their SANs,
revocation puts the right serial and reason code on a CRL signed by the root,
renewal supersedes the old serial, revoked client material survives, serials
stay unique under 24 concurrent issuances, and the server leaf follows the
configured public URL. The API tests cover auth, the public endpoints, the
issue/revoke flow, validation and status codes. `scripts/e2e.sh` repeats the
whole story through the CLI, the API and `openssl verify -crl_check`.

## License

miniSSL is released under the terms of the MIT License; the full text is in
[LICENSE](LICENSE).

```
Copyright (c) 2026 Danil Shein

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

The "as is, without warranty" clause is not boilerplate here: this is a
development and testing tool, and the disclaimer at the top of this file spells
out why it must not carry any production or security responsibility.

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
IP addresses, revokes them and publishes a signed CRL — over a CLI, a
token-authenticated HTTP/HTTPS API and a browser interface that ships no
JavaScript. The point is that every machine in a test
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
minissl serve                                             # :19080 HTTP, :19443 HTTPS, UI on /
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
- [MCP endpoint](#mcp-endpoint)
- [Web interface](#web-interface)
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

Open `http://ca.internal:19080/` and log in with that same token to do all of
this in a browser — the root certificate, issuing, revocation, downloads — with
no JavaScript anywhere. See [Web interface](#web-interface).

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
| `serve` | serve the HTTP and HTTPS API, with the web interface on `/` (`--no-web` to drop it) |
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
          --log-level info --no-web
```

Subject alternative names are `dns:x`, `ip:x`, `email:x`, `uri:x`; a bare
value is guessed (`--san 10.0.0.5` is an IP, `--san api.local` is a DNS name).
Wildcards work (`--san '*.svc.local'`). Lifetimes are `825`, `825d`, `2w`,
`720h` — a bare number is days. A certificate is valid for that whole span from
the moment it is signed; `notBefore` sits five minutes in the past as an allowance
for clocks that disagree, which is leeway behind and never a debt taken out of the
lifetime — a six-minute certificate that starts with one minute left is already
inside its own renewal window and would be replaced the moment it is issued.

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
| `GET /` | endpoint index, with `--no-web`; the browser interface holds `/` when it is on |

Authenticated with `Authorization: Bearer <token>` (or `X-Minissl-Token`):

| endpoint | what |
|---|---|
| `GET /v1` | endpoint index |
| `GET /v1/ca` | root summary, CRL state, certificate counts, config (token redacted) |
| `GET /v1/certs` | list all certificates |
| `POST /v1/certs` | issue: `{"id","cn","sans":[...],"lifetime_days":N}` → key, cert, chain, ca |
| `GET /v1/certs/{id}` | detail; `?include=cert,chain,key,ca` adds PEM bodies (no key for the CA's own leaf) |
| `DELETE /v1/certs/{id}` | revoke; `?reason=keyCompromise` |
| `POST /v1/certs/{id}/renew` | renew, keeping the client's key |
| `POST /v1/revoke` | revoke by body `{"id","reason"}` |
| `POST /v1/unrevoke` | remove from the CRL by body `{"id"}` |
| `GET /v1/crl` | CRL metadata and the revoked serial numbers |
| `POST /v1/crl/refresh` | regenerate the CRL |

Errors are JSON: `{"error":{"code":"already_exists","message":"..."}}`, with
`400` for validation, `401` for a missing or bad token, `404` for an unknown id,
`405` with an `Allow` header for a known path under another method, `409` for a
duplicate or reserved id, `410` for a double revoke, `503` when the server has no
token configured (in which case `/v1` refuses to run at all, while `/ca.pem` and
`/crl.pem` keep working).

```sh
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" \
  -d '{"id":"api.local","sans":["dns:api.local","ip:127.0.0.1"]}' \
  https://ca.internal:19443/v1/certs

curl -fsS -X DELETE -H "Authorization: Bearer $TOKEN" \
  'https://ca.internal:19443/v1/certs/api.local?reason=keyCompromise'
```

## MCP endpoint

`POST /v1/mcp` speaks the **Model Context Protocol** over Streamable HTTP, so an
MCP host can drive the same CA an operator drives from the CLI. It is a route of
the API, on both listeners, with the same bearer token: no new flag, no new
config key, and it works under `serve --no-web`.

Two revisions are served, chosen per request, with no handshake to remember:

| revision | how a request says what it is |
|---|---|
| `2026-07-28` | `MCP-Protocol-Version`, `Mcp-Method` (and `Mcp-Name` for a tool call) headers, plus `params._meta` carrying the version, the client capabilities and, optionally, the client info |
| `2025-11-25` | `initialize` → `notifications/initialized`, then `MCP-Protocol-Version: 2025-11-25` on every POST |

`server/discover` answers with both versions and the server identity; a modern
client may skip it and call a tool straight away. There are no sessions, no SSE,
no resources and no prompts: one JSON object per POST. A `GET`, `HEAD`, `DELETE`
or `OPTIONS` on the endpoint is a 405 with `Allow: POST`, an `Origin` that is not
one of this server's own origins is a 403, and an `Mcp-Session-Id` is ignored.
The origins are the one the configured public URL names — a
`public_url` of `https://ca.example/pki` is reached from `https://ca.example`,
so the path is not part of the origin — plus, on a connection that really came
from loopback, the local address the request arrived on. `Host`, `Forwarded` and
`X-Forwarded-*` are never consulted.

The nine tools, in the order `tools/list` returns them:

| tool | arguments (`*` required) | what it does |
|---|---|---|
| `ca_status` | | root, counts, leaf lifetime, public URLs, CRL |
| `artifact_get` | `name*` (`ca`, `crl`) | the root or the CRL as PEM (reading the CRL refreshes it if it is stale) |
| `cert_list` | `status`, `query`, `limit`, `offset` | list, filter and page: `query` is a substring of the id, the CN or a SAN |
| `cert_get` | `id*`, `include` | one record, plus the PEM bodies named |
| `cert_issue` | `sans*`, `id`, `cn`, `lifetime`, `include` | issue a leaf |
| `cert_renew` | `id*`, `lifetime`, `include` | renew: a new serial, the same key, the old serial superseded |
| `cert_revoke` | `id*`, `reason` | revoke and publish a CRL |
| `cert_unrevoke` | `id*` | take it off the CRL again |
| `crl_refresh` | | regenerate the CRL now |

`include` names the PEM bodies the result carries — `cert`, `key`, `chain`,
`ca` — and replaces the default: nothing on `cert_get`, `cert` and `chain` on
issuance and renewal, so asking for `ca` alone gets the root and no leaf. A
**client's private key is returned only when the call names `key`** — and the
CA's own leaf key is never served, on any tool, on any route. A renewal of the
CA's own leaf that asks for a key is refused before the serial moves.

Omit `lifetime` to use the configured default. A supplied lifetime must be a
nonblank duration string. On `cert_issue`, a blank `id` or `cn` is derived from
the SANs. Use `"include": []` to return metadata only. Every element of `sans`
and `include` must be a nonblank string.

A successful call answers with `structuredContent` (the data, shaped by the
tool's `outputSchema`) and one short text block that summarises it. PEM is in
`structuredContent` only. A call the tool refused is a result with `isError:
true` and one text block of `code: what to do next`, e.g.
`already_exists: Choose another ID or call cert_renew to extend the existing
certificate.` A call the *request* got wrong is a JSON-RPC error instead. The
advice is the one for the tool that answered: a renewal of a revoked certificate
says that renewal reuses the private key and points at a replacement under a new
id, and never at `cert_unrevoke`, which would put a revoked key back in service.

```sh
curl --fail-with-body --cacert ca.pem https://ca.internal:19443/v1/mcp \
  -H "Authorization: Bearer ${MINISSL_TOKEN}" \
  -H 'Accept: application/json, text/event-stream' \
  -H 'Content-Type: application/json' \
  -H 'MCP-Protocol-Version: 2026-07-28' \
  -H 'Mcp-Method: tools/list' \
  --data-binary '{"jsonrpc":"2.0","id":"list-1","method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
```

A tool call adds `-H 'Mcp-Name: ca_status'` and `"name":"ca_status"` in `params`;
the header and the body have to agree, and a mismatch is refused.

In an MCP host, configure the URL of the endpoint, the bearer header, and the
trust anchor. **The shape of these settings is specific to each host** — this is
one client's spelling, not a miniSSL format:

```jsonc
{
  "mcpServers": {
    "minissl": {
      "url": "https://ca.internal:19443/v1/mcp",
      "headers": { "Authorization": "Bearer ${MINISSL_TOKEN}" },
      "transport": "streamable-http"
    }
  }
}
```

The endpoint is authenticated, so the host needs the token: `minissl token` prints
the stored one, `minissl token --rotate` replaces it, and a running server picks
the new value up on the next request — the same on-disk rotation the REST API
uses, so a rotation applies to MCP without a restart. Trust the root the way the
[HTTP API](#http-and-https-api) section describes (`/ca.pem`), and talk HTTPS to
the endpoint: the bearer token travels in a header.

`tools/call` is rate-limited per server process — a burst of 20 calls, refilled at
10 a second, shared by both listeners because the CA behind them has one
credential. Over the limit the answer is HTTP 429 with `Retry-After: 1`, and no
work reaches the CA. `tools/list` and `server/discover` are outside the limit.

JSON-RPC request IDs are not replay protection: a client that loses the answer to
`cert_issue` should call `cert_get` or `ca_status` before retrying it.

## Web interface

`minissl serve` also serves a browser interface **on the root of both listeners**:
`http://ca.internal:19080/` and `https://ca.internal:19443/`. It is a view of the
API — every page is one of the documented calls, and nothing on a page does what
the API cannot — so it covers the whole surface: the root certificate, the
certificate database, issuing, revocation, renewal, the CRL and the state of the
server.

The API keeps every path it has always had, and ServeMux matches them more
specifically than the interface's `/`: `/healthz`, `/ca.pem`, `/crl.pem`,
`/crl.der` and `/v1/*` are unchanged. The JSON endpoint index, which used to
answer on `/`, is on **`GET /v1`** while the interface holds `/`.

There is **no JavaScript**: a page is a form, a link and a reload, so the
interface works with scripts blocked and can be driven with `curl`. The layout
is fluid and mobile-first: one column on a phone, tables turning into cards
under 720px, 44px tap targets, 16px inputs so a phone does not zoom the field.

| page | what it does |
|---|---|
| `/` | root summary, certificate counts, CRL state, server state |
| `/ca` | the root certificate: subject, public key, validity, fingerprint, PEM, download |
| `/certs` | every certificate, with status and expiry warnings |
| `/certs/new` | issue: names, id, common name, lifetime → the key, shown once. One name per line: nothing inside a line splits a value, so `uri:https://x.test/a,b` and `email:"a b"@example.test` each stay one name |
| `/certs/{id}` | one certificate: record, PEM, downloads, revoke / unrevoke / renew |
| `/certs/id/{id}` | the same page, for any id: the form owns `/certs/new`, so a certificate carrying that id — which the CA derives from a `dns:new` name when the field is blank — is read here |
| `/certs/{id}/file/{name}` | download `cert.pem`, `chain.pem` or `ca.pem`, plus `key.pem` of a client certificate |
| `/crl` | CRL number, validity, staleness, the revoked serials, a refresh button |
| `/status` | version, uptime, listeners, configuration (token redacted), endpoint list |

### Screenshots

| Overview | Certificate list |
|---|---|
| [![miniSSL overview with root CA, certificate counts, and CRL status](docs/screenshots/overview.png)](docs/screenshots/overview.png) | [![Certificate list with active, expiring, and revoked sample certificates](docs/screenshots/certificates.png)](docs/screenshots/certificates.png) |

| Issue a certificate | Certificate revocation list |
|---|---|
| [![Issue form filled in with a sample certificate name and lifetime](docs/screenshots/issue.png)](docs/screenshots/issue.png) | [![CRL page showing one revoked sample certificate](docs/screenshots/crl.png)](docs/screenshots/crl.png) |

Firefox trusts this demo app over HTTPS after importing the miniSSL demo root.
The browser’s certificate viewer shows the app certificate and its issuing root.

[![Demo app over HTTPS next to the Firefox certificate viewer showing Demo App and miniSSL Demo Root](docs/screenshots/trusted-app.png)](docs/screenshots/trusted-app.png)

### Logging in

A page with no scripts cannot set an `Authorization` header, so the login form
takes **the same API token** and the server answers with a session cookie:

```
POST /login   token=<api token>   ->  303, Set-Cookie: minissl_session=…
```

The cookie is `HttpOnly`, `SameSite=Strict`, scoped to `/`, and `Secure` when the
request arrived over TLS. Its value is an HMAC-signed ticket — a nonce and a
validity window — signed with a key derived from the per-process secret **and the
API token**, and never written to disk: 12 hours of idle time, 24 hours at most,
sliding as you work. **Log out** drops it. An `Authorization: Bearer <token>`
header on an interface path is accepted as well, which keeps scripted links
working.

Because the ticket is signed with the token, a token rotated with
`minissl token --rotate` ends every browser session **on the next request**: the
tickets it signed stop verifying, rather than living out the rest of their 24
hours. The new token signs a browser in immediately.

Because a cookie authenticates a browser on its own, every mutating form carries
two values, and a form posted without them is refused with `403`:

| field | what it proves |
|---|---|
| `_csrf` | the request came from a page this session was shown (cross-site posts cannot set it) |
| `_form` | this is the first submission of *this* form: it is bound to the session, to the page's action and to one rendering of the page, and is spent when used |

`_form` is what stops a resubmission — the browser's "resend the form?" prompt
after a reload of a result page — from issuing a second certificate or renewing
over the one the user just downloaded. Reloading the page and submitting is a
fresh form and works. A caller authenticated with an `Authorization` header posts
by hand and needs neither value, as on the API.

### From the shell

```sh
BASE=http://ca.internal:19080
JAR=$(mktemp)
curl -fsS -c "$JAR" -X POST --data-urlencode "token=$TOKEN" "$BASE/login"
curl -fsS -b "$JAR" "$BASE/certs"                                          # the list

# A mutation needs both form values of the page the form is on.
form() { # form PAGE ACTION -> sets CSRF and FORM
  local body; body=$(curl -fsS -b "$JAR" "$BASE$1")
  CSRF=$(printf '%s' "$body" | sed -n 's/.*name="_csrf" value="\([0-9a-f]*\)".*/\1/p' | head -1)
  FORM=$(printf '%s' "$body" | grep -o "name=\"_form\" value=\"[^\"]*|$2|[^\"]*\"" | sed 's/.*value="//; s/"$//')
}

form /certs/new /certs
curl -fsS -b "$JAR" -X POST --data-urlencode "id=web.local" \
     --data-urlencode "_csrf=$CSRF" --data-urlencode "_form=$FORM" \
     --data-urlencode "sans=dns:web.local
ip:127.0.0.1" "$BASE/certs"                                                # issue
curl -fsS -b "$JAR" "$BASE/certs/web.local/file/key.pem" -o key.pem

form /certs/web.local /certs/web.local/revoke
curl -fsS -b "$JAR" -X POST --data-urlencode "reason=keyCompromise" \
     --data-urlencode "_csrf=$CSRF" --data-urlencode "_form=$FORM" \
     "$BASE/certs/web.local/revoke"                                        # revoke
```

The root certificate page links to the public `/ca.pem`, so installing the root
needs no session at all; the same goes for `/crl.pem` and `/crl.der`.

`minissl serve --no-web` serves the API alone: no interface page is routed, and
`/` goes back to being the JSON index. Nothing else changes.

### What is never served

The root private key signs the certificates **and** the CRL — there is no separate
CRL key — and it is on no page, in no link and in no download, on either
interface. The public `/ca.pem`, `/crl.pem` and `/crl.der` are signed artefacts,
which is all the server publishes for the CA side.

The CA's own TLS leaf (`/certs/server`, record `server`) is CA-side material too:
its certificate and chain are offered, and its key is refused — `403` from
`/certs/server/file/key.pem`, and `403` from `GET /v1/certs/server?include=key`;
the MCP tools answer the same refusal with a `forbidden` tool error, and refuse a
`cert_renew` of `server` that asks for a key before they touch the serial;
renewing it returns the new certificate and no `key_pem`. `minissl ca key`, on the
machine holding the state directory, is the only way to read a CA-side key.

A client certificate does offer its key, because handing a client a key is the
point of a test CA and `POST /v1/certs` returns the same key. Over MCP it is
opt-in: the key appears only in a result whose call named `key` in `include`.

### Headers

Every interface response carries

```
Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self';
                         form-action 'self'; base-uri 'none'; frame-ancestors 'none'
X-Frame-Options: DENY   X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer   Cache-Control: no-store
```

The pages show private keys, so nothing here is cacheable, and the one embedded
stylesheet is the only subresource a page loads.

## Revocation and the CRL

Revoking a certificate adds its serial to a CRL signed by the root, and
regenerates `state/crl.der` and `state/crl.pem`. The server regenerates the
list on every revocation and on an hourly timer, so a list is never served
past its `nextUpdate`.

Every issued certificate carries a CRL Distribution Point at
`<public-url>/crl.der`. The DER file is the one the certificate points at:
RFC 5280 §4.2.1.13 fixes the encoding at an HTTP distribution point as DER,
because a client fetches that URL and hands the bytes straight to its CRL
parser, with no decoding step in between. A point naming the PEM copy hands
that client ASCII armour its parser refuses, and revocation becomes
uncheckable through the certificate: the list exists and nobody can reach it.
`GET /crl.pem` publishes the same list in the encoding `openssl -CRLfile` and a
text editor want.

The key material of a revoked client is **never deleted**: revocation is a CRL
entry, not a file removal, and `state/clients/<id>/` stays readable for
forensics.

Checking is per-client and opt-in:

```sh
# OpenSSL CLI, with the list supplied by hand, in either encoding
openssl verify -crl_check -CAfile ca.pem -CRLfile crl.pem cert.pem
openssl crl -inform DER -in crl.der -outform PEM -out crl.pem   # the one conversion

# curl
curl --cacert ca.pem --crlfile crl.pem https://api.local:8443/

# nginx: CRL for client certificates
ssl_crl /etc/ssl/minissl/crl.pem;
```

**Go has no revocation checking to opt into.** `x509.VerifyOptions` has no CRL
field, and `Certificate.Verify` validates the chain and stops: signatures,
validity, key usages, name constraints — and no list lookup anywhere in the
standard library. A Go client that wants revocation reads the distribution
point out of the certificate, fetches it over a transport that trusts the root,
and makes the checks that matter itself:

```go
// The chain: all Verify does, and all it is asked to do.
pool := x509.NewCertPool()
pool.AddCert(root) // the trust anchor
if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
	return err
}

// A certificate with no distribution point has nothing to check against. That
// is a finding, not a pass, and indexing the list without asking panics on it.
if len(leaf.CRLDistributionPoints) == 0 {
	return errors.New("the certificate carries no CRL Distribution Point")
}

// The point serves DER, per RFC 5280. The point of a private CA is served by a
// leaf that CA signed, so the root joins the transport's trust — with the
// system pool kept beside it, and the server's name still checked.
sys, err := x509.SystemCertPool()
if err != nil || sys == nil {
	sys = x509.NewCertPool()
}
sys.AddCert(root)
transport := http.DefaultTransport.(*http.Transport).Clone()
transport.TLSClientConfig = &tls.Config{RootCAs: sys, MinVersion: tls.VersionTLS12}
defer transport.CloseIdleConnections()
client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
resp, err := client.Get(leaf.CRLDistributionPoints[0])
if err != nil {
	return err
}
defer resp.Body.Close()
if resp.StatusCode != http.StatusOK {
	return fmt.Errorf("fetch CRL: %s", resp.Status)
}
body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
if err != nil {
	return err
}
rl, err := x509.ParseRevocationList(body)
if err != nil {
	return err
}
if err := rl.CheckSignatureFrom(root); err != nil {
	return fmt.Errorf("not our list: %w", err) // signed by somebody else
}

// Both ends of the validity window, RFC 5280 §5.1.2.4: a list past its
// nextUpdate, and a list whose thisUpdate is still in the future, are lists
// whose silence about a serial proves nothing.
if now := time.Now(); now.Add(5*time.Minute).Before(rl.ThisUpdate) || now.After(rl.NextUpdate) {
	return errors.New("the CRL is not the issuer's current list")
}

for _, e := range rl.RevokedCertificateEntries {
	if e.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
		return fmt.Errorf("revoked at %s, reason code %d", e.RevocationTime, e.ReasonCode)
	}
}
return nil
```

`examples/revoked` is that program, whole and tested, over the URL in the
certificate and not a file handed to it:

```sh
$ go build -o revoked ./examples/revoked
$ ./revoked -ca ca.pem state/clients/db.local/cert.pem
certificate  state/clients/db.local/cert.pem
subject      CN=db.local
serial       3
chain        verifies against CN=miniSSL Local Root CA
crl          https://ca.internal:19443/crl.der (241 bytes, DER)
signature    verified against the root
crl          #4, thisUpdate 2026-05-01T09:00:00Z, nextUpdate 2026-05-08T09:00:00Z, 2 entries
revoked      yes, at 2026-05-01T09:12:33Z, reason keyCompromise
$ echo $?
1
```

The exit status is the answer: `1` revoked, `0` a certificate that stands, `2` a
check that could not be made — which is not the same answer as "not revoked",
and is the distinction a script that treats a fetch failure as a pass gets
wrong. Build the binary to read it: `go run` collapses every non-zero status of
the program to `1`, so under `go run` a revoked certificate and an unmakeable
check are the same number.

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
  crl.der  crl.pem     the current CRL: DER at the distribution point, PEM for openssl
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

The leaf is reissued automatically when it is missing, revoked, nearing expiry,
or missing a configured name or address. Its renewal window is the last third
of its lifetime after signing, capped at 30 days. A one-minute leaf, for example,
enters its renewal window 40 seconds after signing.

The listener caches the leaf for an hour, and drops that cache the moment the file
on disk changes — a renewal from the CLI, the API or the interface is serving its
new serial on the next handshake, with no restart. The cache is never kept past
the deadline of the leaf inside it, so a leaf renewed for fifteen minutes is not
presented past its expiry. Removing a name shrinks the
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
- **`/ca.pem`, `/crl.der` and `/crl.pem` are public.** That is the intent: they
  are public artefacts, and clients must be able to fetch them before they have
  any credentials — a client fetching the CRL from the distribution point in a
  certificate has no token to present.
- **HTTPS of the API** is signed by this CA, so a client that installed the
  root verifies the API without flags. Plain HTTP on `:19080` is offered for
  scripted issuance on a trusted network; use `:19443` when the network is not.
- **The token is compared in constant time**; requests are logged without
  credentials.
- **The web interface is the API in another skin.** It logs in with the same
  token, shows the same private keys, and is served on the same listeners —
  plain HTTP on `:19080` included, where the token crosses the wire in clear
  text. Use `:19443` when the network is not trusted, and `--no-web` when no
  browser needs to be involved. The session cookie is `HttpOnly`,
  `SameSite=Strict` and `Secure` over TLS, mutating forms carry a per-session
  CSRF value and a single-use value, the pages send the headers above, and there
  is no JavaScript to inject. The interface has no separate credential: whoever
  holds the API token holds the interface. Session tickets are signed with that
  token, so `minissl token --rotate` ends every browser session at once.
- **No CA-side key is served, on either interface.** The root key — the key that
  signs certificates and the CRL alike, there is no separate CRL key — is
  reachable only through `minissl ca key`, on the machine holding the state
  directory. The CA's own TLS leaf key is refused with `403` by the interface and
  by `GET /v1/certs/server?include=key` alike, and renewing that leaf returns no
  `key_pem`. Client keys are served, by design: that is what the API does with
  them.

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
internal/web/        the browser interface: templates, session, no JavaScript
internal/cli/        the command line: flags, commands, output
examples/revoked/    a Go client that checks revocation, which the stdlib does not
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
issue/revoke flow, validation and status codes. The web tests drive a real
server over HTTP with a cookie jar: login, the session ticket and its signature,
the CSRF value, every page, every download, and the fact that no page ships a
script. The example's tests sign a root, a leaf and a list in memory and check
the answers: revoked, standing, a list the root did not sign, a stale list, and
the list discovered through the certificate's own distribution point.
`scripts/e2e.sh` repeats the whole story through the CLI, the API, the web
interface and `openssl verify -crl_check`, and checks the distribution point as
a client does: read the URL out of the leaf, fetch it, prove the bytes are DER,
signed by the root, and enough to reject the revoked leaf.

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

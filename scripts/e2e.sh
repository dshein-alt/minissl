#!/usr/bin/env bash
# End-to-end test of the whole minissl flow, driven through the CLI and the
# HTTP/HTTPS API, and cross-checked with the openssl command line as an
# independent verifier.
#
#   scripts/e2e.sh                        # build ./minissl and test it
#   BIN=/path/to/minissl scripts/e2e.sh   # test an existing binary
set -uo pipefail

cd "$(dirname "$0")/.."

BIN=${BIN:-./minissl}
HTTP_PORT=${HTTP_PORT:-19080}
HTTPS_PORT=${HTTPS_PORT:-19443}
APP_PORT=${APP_PORT:-18443}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/minissl-e2e.XXXXXX")
STATE="$WORK/state"
SRV_PID=""
APP_PID=""
FAILURES=0

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mok\033[0m   %s\n' "$*"; }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; FAILURES=$((FAILURES + 1)); }
note() { printf '       %s\n' "$*"; }

cleanup() {
  if [[ -n "$SRV_PID" ]]; then kill "$SRV_PID" 2>/dev/null || true; fi
  if [[ -n "$APP_PID" ]]; then kill "$APP_PID" 2>/dev/null || true; fi
  # KEEP=1 leaves the state directory, the logs and the downloaded material
  # behind, so a failure can be inspected after the run.
  if [[ "${KEEP:-0}" == "1" ]]; then note "kept $WORK"; else rm -rf "$WORK"; fi
}
trap cleanup EXIT

need() { command -v "$1" >/dev/null 2>&1 || { echo "e2e: $1 is required" >&2; exit 2; }; }
need curl; need openssl; need python3

# The run owns the addresses it talks to: 127.0.0.1 and the synthetic names it
# signs certificates for. A shell with a corporate proxy exported would have
# curl send those requests out through the proxy, which has never heard of
# minissl.test, and every check would fail on the way to the server. The bypass
# is NO_PROXY, so the script names the hosts it owns in it; anything already set
# is kept.
NO_PROXY="${NO_PROXY:+$NO_PROXY,}127.0.0.1,localhost,::1,minissl.test,api.local,db.local,web.local,odd.local,mcp.local"
no_proxy="$NO_PROXY"
export NO_PROXY no_proxy

# json <expression> reads one JSON document on stdin and prints one value.
json() { python3 -c 'import sys,json;d=json.load(sys.stdin);print('"$1"')'; }
mode() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }

if [[ ! -x "$BIN" ]]; then
  step "build"
  go build -o "$BIN" ./cmd/minissl || { bad "build failed"; exit 1; }
  ok "built $BIN"
fi

M=("$BIN" --state "$STATE")

# ------------------------------------------------------------------ 1. init
step "1. create a root CA"
"${M[@]}" ca init --public-url "http://127.0.0.1:$HTTP_PORT" --cn "e2e Local Root CA" >"$WORK/init.log" 2>&1
TOKEN=$("${M[@]}" token 2>/dev/null | head -1)
[[ -n "$TOKEN" ]] && ok "root CA created, API token issued" || bad "no API token"
[[ -f "$STATE/ca/ca.key" && -f "$STATE/ca/ca.crt" ]] && ok "ca.key and ca.crt exist" || bad "CA material missing"
[[ "$(mode "$STATE/ca/ca.key")" == "600" ]] && ok "the root key is mode 600" || bad "the root key is not 0600"

# ------------------------------------------------------------------ 2. serve
step "2. serve the API over HTTP and HTTPS"
# The script talks to fixed ports, so refuse to run over a server that is not
# ours: a squatter on :19080 answers with another CA and another token, and every
# check downstream then fails against the wrong process.
for p in "$HTTP_PORT" "$HTTPS_PORT"; do
  if curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$p/healthz" 2>/dev/null; then
    echo "e2e: something already serves :$p — stop it, or run with HTTP_PORT/HTTPS_PORT set" >&2
    exit 2
  fi
done
MINISSL_STATE="$STATE" "${M[@]}" serve \
  --http "127.0.0.1:$HTTP_PORT" --https "127.0.0.1:$HTTPS_PORT" >"$WORK/serve.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 60); do
  curl -fsS "http://127.0.0.1:$HTTP_PORT/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done
kill -0 "$SRV_PID" 2>/dev/null || { bad "the server died: $(tail -1 "$WORK/serve.log")"; exit 1; }
HEALTH=$(curl -fsS "http://127.0.0.1:$HTTP_PORT/healthz")
[[ "$(echo "$HEALTH" | json "d['status']")" == "ok" ]] && ok "GET /healthz reports ok" || bad "healthz: $HEALTH"
# The served root must be the one this run created, not a foreign server's.
[[ "$(echo "$HEALTH" | json "d['ca']")" == *"e2e Local Root CA"* ]] \
  && ok "the server on :$HTTP_PORT answers for this test CA" \
  || bad "the server on :$HTTP_PORT is not ours (ca=$(echo "$HEALTH" | json "d['ca']"))"

# ------------------------------------------------------------------ 3. ca.pem
step "3. distribute the root certificate"
curl -fsS "http://127.0.0.1:$HTTP_PORT/ca.pem" -o "$WORK/ca.pem"
openssl x509 -in "$WORK/ca.pem" -noout -subject >/dev/null && ok "ca.pem is a parsable certificate" || bad "ca.pem is not a certificate"
openssl x509 -in "$WORK/ca.pem" -noout -text | grep -q "CA:TRUE" && ok "ca.pem is a CA certificate" || bad "ca.pem is not a CA"
note "root SHA-256 $(openssl x509 -in "$WORK/ca.pem" -noout -fingerprint -sha256 | sed 's/.*=//')"

# The API's own leaf is signed by this CA: no -k, ca.pem is the trust anchor.
curl -fsS --cacert "$WORK/ca.pem" "https://127.0.0.1:$HTTPS_PORT/healthz" >/dev/null \
  && ok "HTTPS verifies against the installed root" || bad "HTTPS did not verify against ca.pem"

step "3b. the names of the API's own certificate"
"${M[@]}" ca san --add dns:minissl.test --add ip:127.0.0.1 >"$WORK/san.log" 2>&1 \
  && ok "ca san --add accepted" || { bad "ca san --add failed"; cat "$WORK/san.log"; }
curl -fsS --cacert "$WORK/ca.pem" --resolve "minissl.test:$HTTPS_PORT:127.0.0.1" \
  "https://minissl.test:$HTTPS_PORT/healthz" >/dev/null \
  && ok "a running server serves the new name, no restart" \
  || bad "the configured FQDN is not served by the running API"
openssl x509 -in "$STATE/server/cert.pem" -noout -text | grep -q "minissl.test" \
  && ok "the server leaf carries the configured FQDN" || bad "the server leaf lacks the FQDN"
openssl x509 -in "$STATE/server/cert.pem" -noout -text | grep -q "CA:TRUE" \
  && bad "the server leaf is a CA certificate" || ok "the server leaf is a leaf"

# ------------------------------------------------------------------ 4. issue
step "4. issue a certificate from the CLI"
if "${M[@]}" issue api.local --san dns:api.local --san ip:127.0.0.1 --lifetime 30d >"$WORK/issue.log" 2>&1; then
  ok "issued api.local"
else
  bad "issue failed"; cat "$WORK/issue.log"
fi
CERT="$STATE/clients/api.local/cert.pem"
KEY="$STATE/clients/api.local/key.pem"
openssl verify -CAfile "$WORK/ca.pem" "$CERT" >/dev/null && ok "openssl verifies the leaf against the root" || bad "openssl rejects the leaf"
TEXT=$(openssl x509 -in "$CERT" -noout -text)
echo "$TEXT" | grep -q "127.0.0.1" && ok "the leaf carries the IP SAN" || bad "the leaf has no IP SAN"
echo "$TEXT" | grep -q "api.local" && ok "the leaf carries the DNS SAN" || bad "the leaf has no DNS SAN"
echo "$TEXT" | grep -q "CRL Distribution Points" && ok "the leaf points at the CRL" || bad "the leaf has no CRL Distribution Point"
PUBKEY=$(openssl pkey -in "$KEY" -pubout 2>/dev/null | sha1sum)
CERTPUB=$(openssl x509 -in "$CERT" -noout -pubkey | sha1sum)
[[ "$PUBKEY" == "$CERTPUB" ]] && ok "the private key matches the certificate" || bad "key and certificate do not match"

step "5. terminate HTTPS with the issued certificate"
openssl s_server -accept "$APP_PORT" -cert "$CERT" -key "$KEY" -www -quiet >"$WORK/app.log" 2>&1 &
APP_PID=$!
sleep 0.6
curl -fsS --cacert "$WORK/ca.pem" "https://127.0.0.1:$APP_PORT/" -o /dev/null \
  && ok "an application certificate from this CA serves HTTPS for 127.0.0.1" \
  || bad "the application HTTPS connection failed"
kill "$APP_PID" 2>/dev/null || true; APP_PID=""

# ------------------------------------------------------------------ 6. API
step "6. issue and revoke over the API"
AUTH="Authorization: Bearer $TOKEN"
curl -fsS -H "$AUTH" "http://127.0.0.1:$HTTP_PORT/v1/certs" >/dev/null && ok "GET /v1/certs with the token" || bad "authenticated list failed"
CODE=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/v1/certs")
[[ "$CODE" == "401" ]] && ok "GET /v1/certs without a token is refused (401)" || bad "unauthenticated access returned $CODE"

ISSUED=$(curl -fsS -X POST -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"id":"db.local","sans":["dns:db.local","ip:127.0.0.1"],"lifetime_days":30}' \
  "http://127.0.0.1:$HTTP_PORT/v1/certs")
echo "$ISSUED" | json "d['cert_pem']" > "$WORK/db.pem"
echo "$ISSUED" | json "d['key_pem']"  > "$WORK/db.key"
[[ -s "$WORK/db.pem" && -s "$WORK/db.key" ]] && ok "POST /v1/certs returned the key and the certificate" || bad "API issue returned no material"
openssl verify -CAfile "$WORK/ca.pem" "$WORK/db.pem" >/dev/null && ok "the API-issued leaf verifies against the root" || bad "the API-issued leaf does not verify"

curl -fsS -X DELETE -H "$AUTH" "http://127.0.0.1:$HTTP_PORT/v1/certs/db.local?reason=keyCompromise" >/dev/null \
  && ok "DELETE /v1/certs/db.local revoked it" || bad "revoke over the API failed"

# ------------------------------------------------------------------ 6b. web
step "6b. the web interface"
# The interface holds the root of the server; the API keeps its own paths beside
# it, so both are checked from one base address.
UI="http://127.0.0.1:$HTTP_PORT"
JAR="$WORK/jar.txt"; HEADERS="$WORK/headers.txt"
rm -f "$JAR" "$HEADERS"

# form_of PAGE ACTION reads the two values a page carries for the form that posts
# to ACTION: the per-session _csrf and the single-use _form. They land in CSRF and
# FORM; a form is not submittable without both.
form_of() {
  local page="$1" action="$2" body
  CSRF=""; FORM=""
  body=$(curl -fsS -b "$JAR" "$UI$page") || return 1
  CSRF=$(printf '%s' "$body" | grep -o 'name="_csrf" value="[0-9a-f]*"' | head -1 | sed 's/.*value="//; s/"$//')
  FORM=$(printf '%s' "$body" | grep -o "name=\"_form\" value=\"[^\"]*|${action}|[^\"]*\"" | head -1 | sed 's/.*value="//; s/"$//')
  [[ -n "$CSRF" && -n "$FORM" ]]
}

curl -fsS "$UI/" | grep -q "Log in" && ok "GET / asks for the API token" || bad "no login page"
curl -fsS "$UI/" | grep -q "<!doctype html>" && ok "GET / is the interface" || bad "/ is not the interface"
curl -fsS "$UI/" | grep -q 'name="viewport"' && ok "the pages carry a viewport (usable on a phone)" || bad "no viewport meta"
curl -fsS "$UI/" | grep -qi '<script' && bad "the interface ships JavaScript" || ok "no JavaScript in the markup"
curl -fsS -D "$HEADERS" -o /dev/null "$UI/"
grep -qi "content-security-policy:" "$HEADERS" && ok "the pages carry a Content-Security-Policy" || bad "no CSP header"
grep -qi "cache-control: no-store" "$HEADERS" && ok "the pages are not cacheable" || bad "no Cache-Control"

# The API keeps every path it has always had, next door.
curl -fsS "$UI/v1" | json "d['name']" | grep -q "^minissl$" \
  && ok "GET /v1 is the JSON index, with the interface on /" || bad "/v1 is not the index"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "$AUTH" "$UI/v1/nothing")
[[ "$CODE" == "404" ]] && ok "an unknown /v1 path is a 404 (404)" || bad "unknown /v1 path returned $CODE"
curl -s -H "$AUTH" "$UI/v1/nothing" | grep -q '"error"' \
  && ok "and it answers a scripted client in JSON, not in HTML" || bad "the /v1 404 is not JSON"

CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-urlencode "token=not-the-token" "$UI/login")
[[ "$CODE" == "401" ]] && ok "a wrong token is refused (401)" || bad "a wrong token returned $CODE"

CODE=$(curl -s -D "$HEADERS" -o /dev/null -w '%{http_code}' -c "$JAR" -X POST --data-urlencode "token=$TOKEN" "$UI/login")
[[ "$CODE" == "303" ]] && ok "the API token logs a browser in (303)" || bad "login returned $CODE"
grep -qi "set-cookie: minissl_session=" "$HEADERS" && ok "a session cookie was set" || bad "no session cookie"
grep -qi "httponly" "$HEADERS" && ok "the session cookie is HttpOnly" || bad "the session cookie is not HttpOnly"
grep -qi "samesite=strict" "$HEADERS" && ok "the session cookie is SameSite=Strict" || bad "the cookie is not SameSite=Strict"
grep -qi "path=/;" "$HEADERS" && ok "the cookie is scoped to the interface" || bad "the cookie is not scoped to /"

# Keep a copy of this session: section 9 checks what a rotation does to it.
cp "$JAR" "$WORK/jar_keep.txt"
curl -fsS -b "$JAR" "$UI/certs" | grep -q "api.local" && ok "GET /certs lists the certificates" || bad "the list is missing"
curl -fsS -b "$JAR" "$UI/ca" | grep -q "BEGIN CERTIFICATE" && ok "GET /ca shows the root certificate" || bad "no root PEM"
curl -fsS -b "$JAR" "$UI/ca" | grep -q "PRIVATE KEY" && bad "the root page serves a private key" || ok "the root page serves no key"
curl -fsS -b "$JAR" "$UI/ca" | grep -Eqi 'href="[^"]*key' && bad "the root page links to a key file" || ok "the root page links to no key file"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$JAR" "$UI/certs/server/file/key.pem")
[[ "$CODE" == "403" ]] && ok "the CA's own private key is refused (403)" || bad "the CA's own key was served ($CODE)"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "$AUTH" "$UI/v1/certs/server?include=key")
[[ "$CODE" == "403" ]] && ok "the JSON API refuses it too (403)" || bad "the API served the CA's own key ($CODE)"
curl -s -H "$AUTH" "$UI/v1/certs/api.local?include=key" | grep -q "PRIVATE KEY" \
  && ok "the API still serves a client key, as documented" || bad "the API refused a client key"
curl -fsS -b "$JAR" "$UI/certs/server" | grep -q "key.pem" && bad "the CA's own page offers a key" || ok "the CA's own page offers no key"
curl -fsS -b "$JAR" "$UI/certs/server/file/chain.pem" | grep -q "BEGIN CERTIFICATE" && ok "the CA's own public chain still downloads" || bad "the CA's chain is missing"
grep -q "PRIVATE KEY" "$STATE/ca/ca.key" && ok "the root key is untouched on disk, mode $(mode "$STATE/ca/ca.key")"
BASE="http://127.0.0.1:$HTTP_PORT"
curl -fsS -b "$JAR" "$UI/crl" | grep -Eqi 'href="[^"]*key' && bad "the CRL page links to a key file" || ok "the CRL page links to no key file"
for f in ca.pem crl.pem crl.der; do
  curl -fsS "$BASE/$f" -o "$WORK/pub.$f" || bad "GET /$f failed"
  grep -aq "PRIVATE KEY" "$WORK/pub.$f" && bad "/$f carries key material" || ok "/$f is public signed data"
done
openssl crl -in "$WORK/pub.crl.pem" -noout >/dev/null 2>&1 && ok "the public crl.pem parses as a CRL" || bad "crl.pem is not a CRL"
openssl crl -inform DER -in "$WORK/pub.crl.der" -noout >/dev/null 2>&1 \
  && ok "the public crl.der parses as a CRL, the encoding the distribution point serves" \
  || bad "crl.der is not a CRL"

# The two values of the issue form: every mutating form carries both.
form_of "/certs/new" "/certs" && ok "the issue form carries a per-session value and a single-use one" \
  || bad "no form values on the issue form"

curl -fsS -b "$JAR" -X POST --data-urlencode "id=web.local" --data-urlencode "_csrf=$CSRF" \
  --data-urlencode "_form=$FORM" \
  --data-urlencode "sans=dns:web.local
ip:127.0.0.1" "$UI/certs" >"$WORK/issue.html"
grep -q "Certificate issued" "$WORK/issue.html" && ok "the issue form issued a certificate" || bad "the issue form failed"
grep -q "PRIVATE KEY" "$WORK/issue.html" && ok "the key is shown on the result page" || bad "no key on the result page"
"${M[@]}" show web.local >/dev/null 2>&1 && ok "the certificate is in the CA database" || bad "web.local is missing from the database"

for f in cert.pem key.pem chain.pem ca.pem; do
  curl -fsS -b "$JAR" "$UI/certs/web.local/file/$f" -o "$WORK/web.$f" || bad "downloading $f failed"
done
openssl x509 -in "$WORK/web.cert.pem" -noout -subject >/dev/null 2>&1 && ok "cert.pem is a certificate" || bad "cert.pem is not a certificate"
openssl verify -CAfile "$WORK/ca.pem" "$WORK/web.cert.pem" >/dev/null && ok "the web-issued leaf verifies against the root" || bad "the web-issued leaf does not verify"
grep -q "PRIVATE KEY" "$WORK/web.key.pem" && ok "key.pem downloads" || bad "key.pem is not a key"
[[ "$(grep -c 'BEGIN CERTIFICATE' "$WORK/web.chain.pem")" == "2" ]] && ok "chain.pem carries the leaf and the root" || bad "chain.pem is wrong"
cmp -s "$WORK/web.ca.pem" "$WORK/ca.pem" && ok "ca.pem from the interface is the distributed root" || bad "ca.pem differs from the root"

# The interface at the root must not swallow the API's method handling: a known
# path under another method is 405 with an Allow header, not the interface's 404.
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "$AUTH" -X PUT "$UI/v1/certs")
[[ "$CODE" == "405" ]] && ok "a wrong method on a known API path is 405 (405)" || bad "PUT /v1/certs returned $CODE"
curl -s -D - -o /dev/null -H "$AUTH" -X PUT "$UI/v1/certs" | grep -qi "^allow: GET, HEAD, POST" \
  && ok "with an Allow header naming the methods, HEAD included" || bad "the 405 carries no Allow header"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "$AUTH" -X POST "$BASE/ca.pem")
[[ "$CODE" == "405" ]] && ok "the public files answer a POST the same way (405)" || bad "POST /ca.pem returned $CODE"

# One name per line: a comma inside a URI and a space inside a quoted mailbox
# belong to the value, and the form must hand the line over whole.
form_of "/certs/new" "/certs" && curl -fsS -b "$JAR" -X POST --data-urlencode "id=odd.local" \
  --data-urlencode "_csrf=$CSRF" --data-urlencode "_form=$FORM" \
  --data-urlencode 'sans=email:"a b"@example.test
uri:https://odd.local/a,b' "$UI/certs" | grep -q "Certificate issued" \
  && ok "the form issued a mailbox with a space and a URI with a comma" || bad "the form split a value"
"${M[@]}" show odd.local | grep -q 'email:"a b"@example.test' \
  && ok "the leaf carries the mailbox whole" || bad "the mailbox SAN was split"
"${M[@]}" show odd.local | grep -q 'uri:https://odd.local/a,b' \
  && ok "the leaf carries the URI whole" || bad "the URI SAN was split"

# The form owns /certs/new, so a certificate carrying that id — which the CA
# derives from a dns:new name when the field is blank — is read through the alias.
form_of "/certs/new" "/certs" && curl -fsS -b "$JAR" -X POST --data-urlencode "id=new" \
  --data-urlencode "sans=dns:new" --data-urlencode "_csrf=$CSRF" --data-urlencode "_form=$FORM" \
  "$UI/certs" | grep -q "Certificate issued" \
  && ok "the form issued a certificate with the id new" || bad "issuing id new failed"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$JAR" "$UI/certs/id/new")
[[ "$CODE" == "200" ]] && ok "GET /certs/id/new serves it" || bad "/certs/id/new returned $CODE"
curl -fsS -b "$JAR" "$UI/certs/new" | grep -q "Issue a certificate" \
  && ok "and /certs/new is still the issue form" || bad "/certs/new is no longer the form"

# The fallback covers the exact index path too: ServeMux redirects a PUT /v1 to
# /v1/ when only "GET /v1" is registered, and names HEAD for a GET route.
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "$AUTH" -X PUT "$UI/v1")
[[ "$CODE" == "405" ]] && ok "PUT /v1 reports the method, no redirect (405)" || bad "PUT /v1 returned $CODE"
curl -s -D - -o /dev/null -H "$AUTH" -X PUT "$UI/v1" | grep -qi "^allow: GET, HEAD" \
  && ok "the index names HEAD in Allow, as the mux does" || bad "PUT /v1 names no HEAD"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "$AUTH" -X PUT "$UI/v1/%63erts")
[[ "$CODE" == "405" ]] && ok "an escaped spelling of a known path is that path (405)" \
  || bad "PUT /v1/%63erts returned $CODE"

# A renewal resubmitted by the browser (the "resend the form?" prompt) must not
# supersede the certificate the user is holding.
form_of "/certs/web.local" "/certs/web.local/renew" && ok "the renew form carries both values" \
  || bad "no form values on the renew form"
curl -fsS -b "$JAR" -X POST --data-urlencode "lifetime=30d" --data-urlencode "_csrf=$CSRF" --data-urlencode "_form=$FORM" \
  "$UI/certs/web.local/renew" | grep -q "Certificate renewed" && ok "the renew form renewed it" || bad "the renew form failed"
SERIAL=$("${M[@]}" show web.local --json | json "d['serial']")
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$JAR" -X POST --data-urlencode "lifetime=30d" \
  --data-urlencode "_csrf=$CSRF" --data-urlencode "_form=$FORM" "$UI/certs/web.local/renew")
[[ "$CODE" == "403" ]] && ok "resubmitting that form is refused (403)" || bad "a resubmitted form ran again ($CODE)"
[[ "$("${M[@]}" show web.local --json | json "d['serial']")" == "$SERIAL" ]] \
  && ok "and it superseded nothing: the downloaded certificate stands" || bad "the resubmitted form renewed again"

CSRF_REVOKE_PAGE="/certs/web.local"
form_of "$CSRF_REVOKE_PAGE" "/certs/web.local/revoke" && ok "the certificate page carries a per-session form value" \
  || bad "no csrf value on the page"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$JAR" -X POST --data-urlencode "reason=keyCompromise" "$UI/certs/web.local/revoke")
[[ "$CODE" == "403" ]] && ok "a form post without those values is refused (403)" || bad "an unsigned form post returned $CODE"
[[ "$("${M[@]}" show web.local --json | json "d['status']")" == "active" ]] && ok "and it revoked nothing" || bad "an unsigned form post revoked the certificate"

form_of "/certs/web.local" "/certs/web.local/revoke"
curl -fsS -b "$JAR" -X POST --data-urlencode "reason=keyCompromise" --data-urlencode "_csrf=$CSRF" \
  --data-urlencode "_form=$FORM" "$UI/certs/web.local/revoke" | grep -q "Revoked for keyCompromise" \
  && ok "the signed form revoked the certificate" || bad "the signed revoke form failed"
curl -fsS -b "$JAR" "$UI/crl" | grep -q "keyCompromise" && ok "the CRL page lists the revocation" || bad "the CRL page has no entry"
curl -fsS -b "$JAR" "$UI/certs/web.local" | grep -q "Unrevoke" && ok "a revoked certificate offers unrevoke" || bad "no unrevoke form"

form_of "/certs" "/logout"
curl -s -o /dev/null -b "$JAR" -c "$JAR" -X POST --data-urlencode "_csrf=$CSRF" --data-urlencode "_form=$FORM" "$UI/logout"
curl -fsS -b "$JAR" "$UI/certs" | grep -q "Log in" && ok "logout ends the session" || bad "the session survived logout"

# ------------------------------------------------------------------ 6c. MCP
step "6c. the MCP endpoint"
# One POST per message, one JSON object per answer, the same bearer token as the
# REST API. The two revisions are checked as two clients use them: the modern one
# calls a tool straight away, the legacy one shakes hands first.
MCP_HTTP="http://127.0.0.1:$HTTP_PORT/v1/mcp"
MCP_HTTPS="https://127.0.0.1:$HTTPS_PORT/v1/mcp"

# mcp_body ID METHOD PARAMS prints one modern request: the per-request metadata
# the revision carries in params._meta, plus the members the tool takes.
mcp_body() {
  python3 - "$1" "$2" "$3" <<'PY'
import json, sys
mid, method, params = sys.argv[1], sys.argv[2], sys.argv[3]
p = {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
               "io.modelcontextprotocol/clientCapabilities": {}}}
if params:
    p.update(json.loads(params))
print(json.dumps({"jsonrpc": "2.0", "id": mid, "method": method, "params": p}))
PY
}

# mcp METHOD BODY [NAME] [URL] posts one modern request and prints the answer.
mcp() {
  local method="$1" body="$2" name="${3:-}" url="${4:-$MCP_HTTP}"
  local -a tls=()
  [[ "$url" == https* ]] && tls=(--cacert "$WORK/ca.pem")
  local -a mirror=()
  [[ -n "$name" ]] && mirror=(-H "Mcp-Name: $name")
  curl -sS --max-time 30 "${tls[@]}" -X POST "$url" \
    -H "Authorization: Bearer $TOKEN" \
    -H 'Accept: application/json, text/event-stream' \
    -H 'Content-Type: application/json' \
    -H 'MCP-Protocol-Version: 2026-07-28' \
    -H "Mcp-Method: $method" "${mirror[@]}" \
    --data-binary "$body"
}

# mcp_code METHOD [EXTRA CURL ARGS...] prints the HTTP status of one request.
mcp_code() {
  local method="$1"; shift
  curl -sS --max-time 20 -o /dev/null -w '%{http_code}' -X POST "$MCP_HTTP" \
    -H "Authorization: Bearer $TOKEN" \
    -H 'Accept: application/json, text/event-stream' \
    -H 'Content-Type: application/json' \
    -H 'MCP-Protocol-Version: 2026-07-28' \
    -H "Mcp-Method: $method" "$@"
}

DISCOVERY=$(mcp "server/discover" "$(mcp_body disc-1 server/discover '')")
echo "$DISCOVERY" | json "'2026-07-28' in d['result']['supportedVersions']" | grep -q True \
  && ok "server/discover offers the modern revision" || bad "discovery: $DISCOVERY"
echo "$DISCOVERY" | json "'2025-11-25' in d['result']['supportedVersions']" | grep -q True \
  && ok "and the initialize-era revision" || bad "discovery: $DISCOVERY"
echo "$DISCOVERY" | json "d['result']['_meta']['io.modelcontextprotocol/serverInfo']['name']" \
  | grep -q minissl && ok "discovery names the server" || bad "discovery: $DISCOVERY"

TOOLS=$(mcp "tools/list" "$(mcp_body list-1 tools/list '')")
echo "$TOOLS" | json "len(d['result']['tools'])" | grep -q '^9$' \
  && ok "tools/list answers on a fresh endpoint with the nine tools" || bad "tools/list: $(echo "$TOOLS" | head -c 200)"
for tool in ca_status artifact_get cert_list cert_get cert_issue cert_renew cert_revoke cert_unrevoke crl_refresh; do
  echo "$TOOLS" | json "[t['name'] for t in d['result']['tools']]" | grep -q "$tool" \
    && ok "  $tool" || bad "the endpoint does not advertise $tool"
done

# A tool call mirrors its name in a header, and the body has to agree with it.
STATUS=$(mcp_code "tools/call" -H 'Mcp-Name: cert_list' --data-binary "$(mcp_body call-1 tools/call '{"name":"ca_status"}')")
[[ "$STATUS" == "400" ]] && ok "a tool call whose Mcp-Name disagrees is refused (400)" \
  || bad "a mismatched Mcp-Name returned $STATUS, want 400"
STATUS=$(mcp_code "tools/list" -H 'Origin: https://evil.example' --data-binary "$(mcp_body list-2 tools/list '')")
[[ "$STATUS" == "403" ]] && ok "a foreign Origin is refused (403)" || bad "Origin check returned $STATUS, want 403"
STATUS=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "$MCP_HTTP")
[[ "$STATUS" == "405" ]] && ok "GET /v1/mcp is refused (405)" || bad "GET /v1/mcp returned $STATUS, want 405"
STATUS=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$MCP_HTTP" -H 'Content-Type: application/json' \
  -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/list' --data-binary '{}')
[[ "$STATUS" == "401" ]] && ok "an unauthenticated MCP call is refused (401)" || bad "no-token call returned $STATUS, want 401"

# The initialize-era client, over TLS, with ca.pem as the only trust anchor.
LEGISH=(-sS --max-time 20 --cacert "$WORK/ca.pem" -X POST "$MCP_HTTPS" -H "Authorization: Bearer $TOKEN"
        -H 'Accept: application/json, text/event-stream' -H 'Content-Type: application/json')
INIT=$(curl "${LEGISH[@]}" --data-binary '{"jsonrpc":"2.0","id":"init-1","method":"initialize",
  "params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}')
echo "$INIT" | json "d['result']['protocolVersion']" | grep -q '2025-11-25' \
  && ok "initialize negotiates 2025-11-25 over HTTPS" || bad "initialize: $INIT"
CODE=$(curl "${LEGISH[@]}" -o /dev/null -w '%{http_code}' --data-binary \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}')
[[ "$CODE" == "202" ]] && ok "notifications/initialized is accepted (202)" || bad "initialized returned $CODE"
LEGTOOLS=$(curl "${LEGISH[@]}" -H 'MCP-Protocol-Version: 2025-11-25' \
  --data-binary '{"jsonrpc":"2.0","id":"list-1","method":"tools/list"}')
echo "$LEGTOOLS" | json "len(d['result']['tools'])" | grep -q '^9$' \
  && ok "the legacy client lists the same nine tools" || bad "legacy tools/list: $LEGTOOLS"
LEGSTATUS=$(curl "${LEGISH[@]}" -H 'MCP-Protocol-Version: 2025-11-25' --data-binary \
  '{"jsonrpc":"2.0","id":"call-1","method":"tools/call","params":{"name":"ca_status"}}')
echo "$LEGSTATUS" | json "d['result']['structuredContent']['root']['subject']" | grep -q "e2e Local Root CA" \
  && ok "ca_status answers over the legacy wire" || bad "legacy ca_status: $LEGSTATUS"
CODE=$(curl "${LEGISH[@]}" -o /dev/null -w '%{http_code}' \
  --data-binary '{"jsonrpc":"2.0","id":"list-2","method":"tools/list"}')
[[ "$CODE" == "400" ]] && ok "a legacy POST without the version header is refused (400)" \
  || bad "a legacy POST with no version returned $CODE, want 400"

# Issue a leaf over MCP, with no key in the answer, and verify it as a client
# would: the served PEM against the served root, by openssl.
ISSUED=$(mcp "tools/call" "$(mcp_body call-2 tools/call '{"name":"cert_issue","arguments":{"id":"mcp.local","sans":["dns:mcp.local","ip:127.0.0.1"],"lifetime":"30d","include":["cert","chain","ca"]}}')" cert_issue)
echo "$ISSUED" | json "'key_pem' in d['result']['structuredContent']" | grep -q False \
  && ok "issuing over MCP served no private key" || bad "issuing served a key: $(echo "$ISSUED" | head -c 200)"
echo "$ISSUED" | json "d['result']['structuredContent']['cert']['id']" | grep -q mcp.local \
  && ok "the tool returned the record" || bad "issue: $ISSUED"
echo "$ISSUED" | json "d['result']['structuredContent']['cert_pem']" | tr -d '\r' > "$WORK/mcp.pem"
echo "$ISSUED" | json "d['result']['structuredContent']['ca_pem']" | tr -d '\r' > "$WORK/mcp-ca.pem"
MCP_SERIAL=$(echo "$ISSUED" | json "d['result']['structuredContent']['cert']['serial']")
[[ "$(openssl x509 -in "$WORK/mcp-ca.pem" -noout -fingerprint 2>/dev/null)" == \
     "$(openssl x509 -in "$WORK/ca.pem" -noout -fingerprint)" ]] \
  && ok "the tool served the same root as /ca.pem" || bad "the tool served a different root"
openssl verify -CAfile "$WORK/ca.pem" "$WORK/mcp.pem" >/dev/null \
  && ok "openssl verifies the MCP-issued leaf against the root" || bad "the MCP-issued leaf does not verify"
WITHKEY=$(mcp "tools/call" "$(mcp_body call-3 tools/call '{"name":"cert_get","arguments":{"id":"mcp.local","include":["cert","key"]}}')" cert_get)
echo "$WITHKEY" | json "d['result']['structuredContent']['key_pem']" | grep -q "PRIVATE KEY" \
  && ok "a client key arrives when the call names key" || bad "cert_get served no key"
echo "$WITHKEY" | json "d['result']['structuredContent']['key_pem']" | tr -d '\r' > "$WORK/mcp.key"
[[ "$(openssl pkey -in "$WORK/mcp.key" -pubout 2>/dev/null | sha1sum)" ==      "$(openssl x509 -in "$WORK/mcp.pem" -noout -pubkey | sha1sum)" ]] \
  && ok "and it is the key of that certificate" || bad "the served key does not match the certificate"

# The CA's own leaf key stays unserved here too.
FORBID=$(mcp "tools/call" "$(mcp_body call-4 tools/call '{"name":"cert_get","arguments":{"id":"server","include":["key"]}}')" cert_get)
echo "$FORBID" | json "d['result']['isError']" | grep -q True \
  && ok "the CA's own leaf key is refused over MCP" || bad "the server key was served"
echo "$FORBID" | grep -q "PRIVATE KEY" && bad "the refusal carried a key" || ok "and the refusal carries no key"

# Revoke and un-revoke over MCP, and watch the published list.
mcp "tools/call" "$(mcp_body call-5 tools/call '{"name":"cert_revoke","arguments":{"id":"mcp.local","reason":"keyCompromise"}}')" cert_revoke \
  | json "d['result']['structuredContent']['cert']['status']" | grep -q revoked \
  && ok "cert_revoke revoked it" || bad "revoke over MCP failed"
curl -fsS "http://127.0.0.1:$HTTP_PORT/crl.pem" -o "$WORK/mcp-crl.pem"
openssl crl -in "$WORK/mcp-crl.pem" -noout -text | grep -qi "$MCP_SERIAL" \
  && ok "the published CRL names the serial" || bad "the CRL lacks $MCP_SERIAL"
openssl verify -crl_check -CAfile "$WORK/ca.pem" -CRLfile "$WORK/mcp-crl.pem" "$WORK/mcp.pem" >/dev/null 2>&1 \
  && bad "openssl verifies a revoked leaf" || ok "and openssl rejects the revoked leaf"
mcp "tools/call" "$(mcp_body call-6 tools/call '{"name":"cert_unrevoke","arguments":{"id":"mcp.local"}}')" cert_unrevoke \
  | json "d['result']['structuredContent']['cert']['status']" | grep -q active \
  && ok "cert_unrevoke put it back" || bad "unrevoke over MCP failed"
curl -fsS "http://127.0.0.1:$HTTP_PORT/crl.pem" -o "$WORK/mcp-crl2.pem"
openssl verify -crl_check -CAfile "$WORK/ca.pem" -CRLfile "$WORK/mcp-crl2.pem" "$WORK/mcp.pem" >/dev/null \
  && ok "the leaf verifies again" || bad "the un-revoked leaf still fails"
mcp "tools/call" "$(mcp_body call-7 tools/call '{"name":"crl_refresh","arguments":{}}')" crl_refresh \
  | json "d['result']['structuredContent']['crl']['number']" | grep -q . \
  && ok "crl_refresh reports the new list" || bad "crl_refresh failed"

# A field the client wrote over two field lines is one value: the second Accept
# line counts as much as the first.
CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$MCP_HTTP" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -H 'Accept: text/event-stream' -H 'Accept: application/json' \
  -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/list' \
  --data-binary "$(mcp_body list-5 tools/list '')")
[[ "$CODE" == "200" ]] && ok "an Accept split over two lines, the second JSON, is served (200)" \
  || bad "a split Accept was answered with $CODE, want 200"
CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$MCP_HTTP" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -H 'Accept: text/event-stream' -H 'Accept: text/html' \
  -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/list' \
  --data-binary "$(mcp_body list-6 tools/list '')")
[[ "$CODE" == "406" ]] && ok "a split Accept that names no JSON is refused (406)" \
  || bad "a JSON-less split Accept was answered with $CODE, want 406"

# An argument that is present and empty is not an argument that is absent: a call
# that cannot be honoured must not issue anything at all.
for ARGS in '{"id":"strict.local","sans":["dns:strict.local"],"lifetime":""}' \
            '{"id":"strict.local","sans":["dns:strict.local",null]}' \
            '{"id":"strict.local","sans":["dns:strict.local",5]}'; do
  mcp "tools/call" "$(mcp_body call-9 tools/call "$(printf '{"name":"cert_issue","arguments":%s}' "$ARGS")")" cert_issue \
    | grep -q '"isError": *true' && ok "a call with $ARGS was refused" \
    || bad "a call with $ARGS was not refused"
done
mcp "tools/call" "$(mcp_body call-10 tools/call '{"name":"cert_get","arguments":{"id":"strict.local"}}')" cert_get \
  | grep -q 'not_found: ' && ok "and none of them issued a certificate" \
  || bad "one of the refused calls issued strict.local after all"

# The advice a refused renewal carries is the interface an agent acts on: a
# renewal reuses the key, so it must point at a replacement and never at taking
# the certificate off the CRL.
mcp "tools/call" "$(mcp_body call-11 tools/call '{"name":"cert_issue","arguments":{"id":"renewadvice.local","sans":["dns:renewadvice.local"]}}')" cert_issue >/dev/null
mcp "tools/call" "$(mcp_body call-12 tools/call '{"name":"cert_revoke","arguments":{"id":"renewadvice.local","reason":"keyCompromise"}}')" cert_revoke >/dev/null
ADVICE=$(mcp "tools/call" "$(mcp_body call-13 tools/call '{"name":"cert_renew","arguments":{"id":"renewadvice.local"}}')" cert_renew)
echo "$ADVICE" | grep -q "already_revoked" && ok "renewing a revoked certificate is refused" \
  || bad "renewing a revoked certificate: $ADVICE"
echo "$ADVICE" | grep -q "cert_unrevoke" && bad "the renewal advice sends the agent to cert_unrevoke" \
  || ok "and it does not advise un-revoking the revoked key"
echo "$ADVICE" | grep -q "cert_issue" && ok "it points at a replacement issued under a new id" \
  || bad "the renewal advice does not name the way out: $ADVICE"

# ------------------------------------------------------------------ 7. CRL
step "7. the certificate revocation list"
curl -fsS "http://127.0.0.1:$HTTP_PORT/crl.pem" -o "$WORK/crl.pem"
openssl crl -in "$WORK/crl.pem" -noout -text >"$WORK/crl.txt" 2>/dev/null && ok "the served CRL parses" || bad "the served CRL does not parse"
openssl crl -in "$WORK/crl.pem" -CAfile "$WORK/ca.pem" -noout >"$WORK/crlverify.txt" 2>&1 \
  && ok "openssl verifies the CRL signature against the root" || bad "the CRL signature does not verify"
grep -qi "Reason" "$WORK/crl.txt" && ok "the CRL carries a revocation reason" || bad "no reason code in the CRL"

if openssl verify -crl_check -CAfile "$WORK/ca.pem" -CRLfile "$WORK/crl.pem" "$WORK/db.pem" >/dev/null 2>&1; then
  bad "openssl accepted a revoked certificate"
else
  ok "openssl rejects the revoked certificate"
fi
if openssl verify -crl_check -CAfile "$WORK/ca.pem" -CRLfile "$WORK/crl.pem" "$CERT" >/dev/null 2>&1; then
  ok "openssl accepts the certificate that was not revoked"
else
  bad "openssl rejected a certificate that is not on the CRL"
fi
[[ -f "$STATE/clients/db.local/key.pem" ]] && ok "the revoked client kept its key material" || bad "revocation deleted client material"

CRLDP=$(echo "$TEXT" | grep -A2 "CRL Distribution Points" | grep -o 'http://[^)]*' | head -1)
[[ "$CRLDP" == "http://127.0.0.1:$HTTP_PORT/crl.der" ]] \
  && ok "the leaf advertises $CRLDP" || bad "unexpected CRL Distribution Point: $CRLDP"

# The point a leaf advertises is the only way a client that trusts the root
# reaches revocation on its own, so it is checked the way a client checks it:
# read the URL out of the certificate, fetch it, and verify the leaf with what
# comes back. RFC 5280 §4.2.1.13 fixes the encoding that must be waiting there:
# DER, the bytes a client hands its CRL parser with no decoding step between.
# Handing openssl the local PEM file, as the checks above do, proves the list
# works and leaves the URL in the certificate untested.
if curl -fsS "$CRLDP" -o "$WORK/crl-from-cert.der"; then
  ok "a client reaches the list through the certificate alone"
else
  bad "the CRL Distribution Point of the leaf is not fetchable"
fi
openssl crl -inform DER -in "$WORK/crl-from-cert.der" -noout >/dev/null 2>&1 \
  && ok "the bytes at the point are DER, as RFC 5280 requires" || bad "the distribution point does not serve DER"
openssl crl -inform DER -in "$WORK/crl-from-cert.der" -CAfile "$WORK/ca.pem" -noout >/dev/null 2>&1 \
  && ok "the discovered CRL is signed by the root" || bad "the discovered CRL is not signed by the root"
curl -fsSI "$CRLDP" | grep -qi 'content-type: *application/pkix-crl' \
  && ok "the point answers as a CRL (application/pkix-crl)" || bad "the distribution point answers with another media type"

# The one decoding step openssl asks for that a DER client does not have: -CRLfile
# wants PEM. The list a client fetched is the same list, in the other encoding.
openssl crl -inform DER -in "$WORK/crl-from-cert.der" -outform PEM -out "$WORK/crl-from-cert.pem" 2>/dev/null
if openssl verify -crl_check -CAfile "$WORK/ca.pem" -CRLfile "$WORK/crl-from-cert.pem" "$WORK/db.pem" >/dev/null 2>&1; then
  bad "openssl accepted the revoked certificate with the discovered CRL"
else
  ok "the CRL discovered through the certificate rejects the revoked leaf"
fi
if openssl verify -crl_check -CAfile "$WORK/ca.pem" -CRLfile "$WORK/crl-from-cert.pem" "$CERT" >/dev/null 2>&1; then
  ok "and accepts the leaf that is not on it"
else
  bad "the discovered CRL rejects a certificate that is not on it"
fi
openssl crl -in "$WORK/crl.pem" -outform DER 2>/dev/null | cmp -s - "$WORK/crl-from-cert.der" \
  && ok "the point serves the same list as /crl.pem, in the other encoding" \
  || bad "the DER at the point and the served PEM are not the same list"

# The check Go's standard library leaves to the caller, as an application does
# it: x509.VerifyOptions has no CRL field and no revocation check exists in the
# library, so the client reads the point out of the certificate, fetches it and
# answers from the list. examples/revoked is that code, run here against the
# live server over the URL in the certificate. The binary is built rather than
# started with `go run`, which collapses every non-zero status of the program to
# 1 and would erase the difference the program exists to make: 1 revoked, 0 it
# stands, 2 the check could not be made.
if command -v go >/dev/null 2>&1; then
  if go build -o "$WORK/revoked" ./examples/revoked; then
    "$WORK/revoked" -ca "$WORK/ca.pem" "$WORK/db.pem" >"$WORK/go-revoked.log" 2>&1
    rc=$?
    [[ "$rc" == "1" ]] \
      && ok "the Go example rejects the revoked leaf through the point (exit 1)" \
      || bad "the Go example returned $rc for the revoked leaf, want 1: $(tail -1 "$WORK/go-revoked.log")"
    grep -q "revoked      yes" "$WORK/go-revoked.log" \
      || bad "the Go example gave no answer: $(tail -1 "$WORK/go-revoked.log")"

    "$WORK/revoked" -ca "$WORK/ca.pem" "$CERT" >"$WORK/go-active.log" 2>&1
    rc=$?
    [[ "$rc" == "0" ]] \
      && ok "the Go example accepts the leaf that stands (exit 0)" \
      || bad "the Go example returned $rc for a leaf that is not revoked, want 0: $(tail -1 "$WORK/go-active.log")"

    # A list that cannot be reached is a check that could not be made, which is
    # not the answer "not revoked": a script that cannot tell the two apart lets
    # a dead CA server wave every certificate through.
    "$WORK/revoked" -ca "$WORK/ca.pem" -crl "$WORK/no-such-crl.der" "$CERT" \
      >"$WORK/go-gone.log" 2>&1
    rc=$?
    [[ "$rc" == "2" ]] \
      && ok "an unreachable list is a failed check, not a pass (exit 2)" \
      || bad "the Go example returned $rc for an unreachable list, want 2: $(tail -1 "$WORK/go-gone.log")"
  else
    bad "the Go example does not build"
  fi
else
  note "go is not installed: the examples/revoked check is skipped"
fi

# ------------------------------------------------------------------ 8. renew
step "8. renew"
"${M[@]}" renew api.local --lifetime 60d >/dev/null 2>&1 && ok "renewed api.local" || bad "renew failed"
REVOKED=$("${M[@]}" crl --json | json "d['crl']['revoked']")
[[ "$REVOKED" -ge 1 ]] && ok "the superseded serial is on the CRL ($REVOKED entries)" || bad "renewal published no CRL entry"

# A short renewal of the CA's own leaf is what the listener serves: the serial the
# renewal returned, for the span that was asked for. An auto-renewal window of a
# fixed 30 days reissued it on the next handshake, with a serial nobody returned.
NEWSER=$(curl -fsS -H "$AUTH" -X POST -H "Content-Type: application/json" \
  -d '{"lifetime":"10d"}' "$UI/v1/certs/server/renew" | json "d['serial']")
[[ -n "$NEWSER" ]] && ok "the API renewed the CA's own leaf for 10 days (serial $NEWSER)" \
  || bad "renewing the CA's own leaf failed"
echo | openssl s_client -connect "127.0.0.1:$HTTPS_PORT" -CAfile "$WORK/ca.pem" 2>/dev/null \
  | openssl x509 -out "$WORK/tls.pem" 2>/dev/null
SERVED=$(openssl x509 -in "$WORK/tls.pem" -noout -serial | cut -d= -f2)
hex2int() { python3 -c "print(int('$1', 16))"; }
[[ "$(hex2int "$SERVED")" == "$(hex2int "$NEWSER")" ]] \
  && ok "the TLS listener serves that serial, no restart" \
  || bad "the listener serves serial $SERVED; the renewal returned $NEWSER"
if openssl x509 -in "$WORK/tls.pem" -noout -checkend $((9 * 86400)) >/dev/null 2>&1 &&
   ! openssl x509 -in "$WORK/tls.pem" -noout -checkend $((11 * 86400)) >/dev/null 2>&1; then
  ok "and it is the 10-day leaf, not a reissue with the default lifetime"
else
  bad "the served leaf is not the 10-day leaf that was renewed"
fi

# Six minutes is the span where the clock-skew allowance used to eat the
# certificate whole: it came back with a minute left, already inside its own
# renewal window, and the listener served a reissue instead of the serial it gave back.
MIN6=$(curl -fsS -H "$AUTH" -X POST -H "Content-Type: application/json" \
  -d '{"lifetime":"6m"}' "$UI/v1/certs/server/renew" | json "d['serial']")
[[ -n "$MIN6" ]] && ok "the API renewed the CA's own leaf for six minutes (serial $MIN6)" \
  || bad "renewing the CA's own leaf for six minutes failed"
echo | openssl s_client -connect "127.0.0.1:$HTTPS_PORT" -CAfile "$WORK/ca.pem" 2>/dev/null \
  | openssl x509 -out "$WORK/tls6.pem" 2>/dev/null
SERVED6=$(openssl x509 -in "$WORK/tls6.pem" -noout -serial | cut -d= -f2)
[[ "$(hex2int "$SERVED6")" == "$(hex2int "$MIN6")" ]] \
  && ok "the listener serves the six-minute leaf it was given" \
  || bad "the listener serves serial $SERVED6; the renewal returned $MIN6"
if openssl x509 -in "$WORK/tls6.pem" -noout -checkend $((5 * 60)) >/dev/null 2>&1 &&
   ! openssl x509 -in "$WORK/tls6.pem" -noout -checkend $((7 * 60)) >/dev/null 2>&1; then
  ok "and it has the six minutes that were asked for"
else
  bad "the served leaf is not the six-minute leaf that was renewed"
fi

# ------------------------------------------------------------------ 9. token
step "9. rotate the API token"
NEW=$("${M[@]}" token --rotate 2>/dev/null | head -1)
[[ -n "$NEW" && "$NEW" != "$TOKEN" ]] && ok "token rotated" || bad "token rotation failed"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$HTTP_PORT/v1/certs")
[[ "$CODE" == "401" ]] && ok "the old token stops working" || bad "the old token still works ($CODE)"
curl -fsS -H "Authorization: Bearer $NEW" "http://127.0.0.1:$HTTP_PORT/v1/certs" >/dev/null \
  && ok "the new token works" || bad "the new token does not work"

# A browser session is signed with a key derived from the token, so a rotation ends
# it on the next request — not at some point in the following 24 hours.
CODE=$(curl -s -o /dev/null -w '%{http_code}' -b "$WORK/jar_keep.txt" "$UI/certs")
[[ "$CODE" == "200" ]] && ok "the page answers as the login form (200)" || bad "the logged-out page returned $CODE"
curl -fsS -b "$WORK/jar_keep.txt" "$UI/certs" | grep -q "Log out" \
  && bad "a browser session survived the token rotation" || ok "no browser session survives the token rotation"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -c "$WORK/jar_new.txt" -X POST --data-urlencode "token=$NEW" "$UI/login")
[[ "$CODE" == "303" ]] && ok "the new token signs a browser in (303)" || bad "the new token cannot sign a browser in ($CODE)"
curl -fsS -b "$WORK/jar_new.txt" "$UI/certs" | grep -q "Log out" \
  && ok "and that session works" || bad "the new session does not work"

# The endpoint reads the same token file the REST API documents, so a rotation
# reaches MCP with no restart: the old bearer token stops, the new one starts.
CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$MCP_HTTP" -H "Authorization: Bearer $TOKEN" \
  -H 'Accept: application/json, text/event-stream' -H 'Content-Type: application/json' \
  -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/list' \
  --data-binary "$(mcp_body list-3 tools/list '')")
[[ "$CODE" == "401" ]] && ok "the pre-rotation token is refused on MCP (401)" \
  || bad "the old token still works on MCP ($CODE)"
CODE=$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$MCP_HTTP" -H "Authorization: Bearer $NEW" \
  -H 'Accept: application/json, text/event-stream' -H 'Content-Type: application/json' \
  -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/list' \
  --data-binary "$(mcp_body list-4 tools/list '')")
[[ "$CODE" == "200" ]] && ok "the rotated token works on MCP, no restart" \
  || bad "the new token returned $CODE on MCP"

# ------------------------------------------------------------------ 9b. --no-web
step "9b. serve --no-web"
kill "$SRV_PID" 2>/dev/null; sleep 0.4
MINISSL_STATE=$STATE "${M[@]}" serve --http 127.0.0.1:$HTTP_PORT --https 127.0.0.1:$HTTPS_PORT \
  --no-web >"$WORK/serve-noweb.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 50); do
  curl -fsS "http://127.0.0.1:$HTTP_PORT/healthz" >/dev/null 2>&1 && break
  sleep 0.2
done
curl -fsS "http://127.0.0.1:$HTTP_PORT/healthz" >/dev/null 2>&1 && ok "the API-only server is up" \
  || bad "the --no-web server did not come up"
curl -fsS "http://127.0.0.1:$HTTP_PORT/" | grep -q "/v1/mcp" \
  && ok "the index on / names the MCP endpoint" || bad "the index does not name /v1/mcp"
curl -s "http://127.0.0.1:$HTTP_PORT/" | grep -qi "<html" && bad "the browser interface is served with --no-web" \
  || ok "and serves no browser interface"
TOKEN=$NEW   # the MCP helpers sign with $TOKEN, which rotation replaced
NOWEB=$(mcp "tools/call" "$(mcp_body call-8 tools/call '{"name":"ca_status"}')" ca_status)
echo "$NOWEB" | json "d['result']['structuredContent']['root']['subject']" | grep -q "e2e Local Root CA" \
  && ok "the MCP endpoint works with the interface off" || bad "MCP with --no-web: $NOWEB"
CODE=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$HTTP_PORT/certs")
[[ "$CODE" == "404" ]] && ok "the interface paths are gone, not redirected" \
  || bad "/certs returned $CODE with --no-web, want 404"
curl -s "http://127.0.0.1:$HTTP_PORT/certs" | grep -qi "<html" && bad "the interface answered on /certs" \
  || ok "and no page answers there"

# ------------------------------------------------------------------ 10. stop
step "10. shutdown"
kill "$SRV_PID" 2>/dev/null; SRV_PID=""
sleep 0.4
grep -q "shutting down" "$WORK/serve.log" && ok "graceful shutdown" || note "no shutdown line in the log"

printf '\n'
if [[ "$FAILURES" -eq 0 ]]; then
  printf '\033[32mall e2e checks passed\033[0m\n'
  exit 0
fi
printf '\033[31m%d e2e checks failed\033[0m\n' "$FAILURES"
exit 1

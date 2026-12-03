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
  rm -rf "$WORK"
}
trap cleanup EXIT

need() { command -v "$1" >/dev/null 2>&1 || { echo "e2e: $1 is required" >&2; exit 2; }; }
need curl; need openssl; need python3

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
MINISSL_STATE="$STATE" "${M[@]}" serve \
  --http "127.0.0.1:$HTTP_PORT" --https "127.0.0.1:$HTTPS_PORT" >"$WORK/serve.log" 2>&1 &
SRV_PID=$!
for _ in $(seq 1 60); do
  curl -fsS "http://127.0.0.1:$HTTP_PORT/healthz" >/dev/null 2>&1 && break
  sleep 0.1
done
HEALTH=$(curl -fsS "http://127.0.0.1:$HTTP_PORT/healthz")
[[ "$(echo "$HEALTH" | json "d['status']")" == "ok" ]] && ok "GET /healthz reports ok" || bad "healthz: $HEALTH"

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
curl -fsS --cacert "$WORK/ca.pem" --resolve minissl.test:19443:127.0.0.1 \
  "https://minissl.test:19443/healthz" >/dev/null \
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
[[ "$CRLDP" == "http://127.0.0.1:$HTTP_PORT/crl.pem" ]] \
  && ok "the leaf advertises $CRLDP" || bad "unexpected CRL Distribution Point: $CRLDP"

# ------------------------------------------------------------------ 8. renew
step "8. renew"
"${M[@]}" renew api.local --lifetime 60d >/dev/null 2>&1 && ok "renewed api.local" || bad "renew failed"
REVOKED=$("${M[@]}" crl --json | json "d['crl']['revoked']")
[[ "$REVOKED" -ge 1 ]] && ok "the superseded serial is on the CRL ($REVOKED entries)" || bad "renewal published no CRL entry"

# ------------------------------------------------------------------ 9. token
step "9. rotate the API token"
NEW=$("${M[@]}" token --rotate 2>/dev/null | head -1)
[[ -n "$NEW" && "$NEW" != "$TOKEN" ]] && ok "token rotated" || bad "token rotation failed"
CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$HTTP_PORT/v1/certs")
[[ "$CODE" == "401" ]] && ok "the old token stops working" || bad "the old token still works ($CODE)"
curl -fsS -H "Authorization: Bearer $NEW" "http://127.0.0.1:$HTTP_PORT/v1/certs" >/dev/null \
  && ok "the new token works" || bad "the new token does not work"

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

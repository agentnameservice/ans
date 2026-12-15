#!/usr/bin/env bash
# Walk the V1 management API through registration and revocation.
# Activation seals a V3 event before the RA reports ACTIVE. The outbox
# delivers the V3 revocation. Both use the existing public badge URL.
#
# Usage:
#   scripts/demo/run-lifecycle-v1.sh                            # random host, version 1.0.0
#   scripts/demo/run-lifecycle-v1.sh myagent.example.com        # specific host, 1.0.0
#   scripts/demo/run-lifecycle-v1.sh myagent.example.com 2.1.0  # specific host + version
#
# Env:
#   AGENT_HOST      override the host component
#   AGENT_VERSION   override the version component (default 1.0.0)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

# ----- arg parsing (same shape as run-lifecycle.sh) -----
ARG1="${1:-}"
ARG2="${2:-}"
if [[ "$ARG1" == ans://* ]]; then
  rest="${ARG1#ans://}"
  if [[ "$rest" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)\.(.+)$ ]]; then
    ARG_VERSION="${BASH_REMATCH[1]}"
    ARG_HOST="${BASH_REMATCH[2]}"
  else
    fail "ANS name must be ans://vMAJOR.MINOR.PATCH.host; got $ARG1"
  fi
else
  ARG_HOST="$ARG1"
  ARG_VERSION="$ARG2"
fi

AGENT_VERSION="${AGENT_VERSION:-${ARG_VERSION:-1.0.0}}"
if [ -n "${AGENT_HOST:-}" ]; then
  :
elif [ -n "$ARG_HOST" ]; then
  AGENT_HOST="$ARG_HOST"
else
  # "v1demo-" prefix so V1 demo agents are distinguishable from V2
  # agents in shared outbox / log output.
  AGENT_HOST="v1demo-$(openssl rand -hex 4).example.com"
fi
ANS_NAME="ans://v${AGENT_VERSION}.${AGENT_HOST}"

header "V1 demo target"
printf "  ansName   %s\n" "$ANS_NAME" >&2
printf "  host      %s\n" "$AGENT_HOST" >&2
printf "  version   %s\n" "$AGENT_VERSION" >&2

if ! curl -sSf "$RA_URL/v2/admin/ready" >/dev/null 2>&1; then
  fail "ans-ra isn't reachable at $RA_URL — run scripts/demo/start.sh first"
fi

# ----- 0. Build a matching CSR -----
header "0. Generate identity CSR"
CSR_DIR="$DATA/csr"
rm -rf "$CSR_DIR"
mkdir -p "$CSR_DIR"
cat >"$CSR_DIR/openssl.cnf" <<CNF
[req]
distinguished_name = req_dn
req_extensions     = v3_req
prompt             = no
[req_dn]
CN = $ANS_NAME
[v3_req]
subjectAltName = URI:$ANS_NAME
CNF
openssl ecparam -name prime256v1 -genkey -noout -out "$CSR_DIR/key.pem" 2>/dev/null
openssl req -new -key "$CSR_DIR/key.pem" \
  -config "$CSR_DIR/openssl.cnf" \
  -out "$CSR_DIR/csr.pem" 2>/dev/null
CSR_PEM=$(cat "$CSR_DIR/csr.pem")
ok "CSR for $ANS_NAME written to $CSR_DIR/csr.pem"

# Server CSR — V1 register now exercises the serverCsrPEM path where
# the RA's configured server CA signs the TLS cert.
cat >"$CSR_DIR/server.cnf" <<CNF
[req]
distinguished_name = req_dn
req_extensions     = v3_req
prompt             = no
[req_dn]
CN = $AGENT_HOST
[v3_req]
subjectAltName = DNS:$AGENT_HOST
CNF
openssl ecparam -name prime256v1 -genkey -noout -out "$CSR_DIR/server.key" 2>/dev/null
openssl req -new -key "$CSR_DIR/server.key" \
  -config "$CSR_DIR/server.cnf" \
  -out "$CSR_DIR/server.csr" 2>/dev/null
SERVER_CSR_PEM=$(cat "$CSR_DIR/server.csr")

# ----- 1. V1 Register -----
#
# Note the different URL path: /v1/agents/register (byte-for-byte
# parity with the reference RA's path) vs the V2 shape
# /v2/ans/agents.
header "1. POST /v1/agents/register"
REG_REQ=$(jq -n \
  --arg host "$AGENT_HOST" \
  --arg version "$AGENT_VERSION" \
  --arg csr "$CSR_PEM" \
  --arg srvCsr "$SERVER_CSR_PEM" '
  {
    agentDisplayName: "v1-demo-agent",
    agentDescription: "V1 lane demo — same domain logic, different wire shape + TL lane",
    version:          $version,
    agentHost:        $host,
    endpoints: [{
      agentUrl:   ("https://" + $host + "/mcp"),
      protocol:   "MCP",
      transports: ["SSE"]
    }],
    identityCsrPEM: $csr,
    serverCsrPEM:   $srvCsr
  }')

REG_RESP=$(curl_json POST /v1/agents/register "$REG_REQ")
AGENT_ID=$(printf '%s' "$REG_RESP" | jq -r '.agentId // empty')
if [ -z "$AGENT_ID" ]; then
  fail "no agentId in V1 register response — see the RESP above"
fi
echo "$AGENT_ID" >"$DATA/last-agent-id-v1"
ok "V1 agentId=$AGENT_ID"

# ----- 2. V1 Detail (pending) -----
header "2. GET /v1/agents/$AGENT_ID  (expect PENDING_VALIDATION)"
curl_json GET "/v1/agents/$AGENT_ID" >/dev/null

# ----- 3. V1 verify-acme -----
#
# When ans-dns is bundled (start.sh --with-dns), publish the ACME
# DNS-01 challenge TXT into the local authoritative zone first — the
# RA's lookup verifier checks it before answering the challenge.
# Mirrors run-lifecycle.sh; `ans-dns install` cannot do this stage
# because the pending dnsRecords[] block is intentionally empty
# during PENDING_VALIDATION (the challenge rides in challenges[]).
# Falls through silently in noop mode.
if [ -n "${ANS_DNS_ZONE:-}" ] && [ -x "$BIN/ans-dns" ]; then
  note "publishing ACME challenge TXT into $ANS_DNS_ZONE"
  PENDING_RESP=$(curl_json GET "/v1/agents/$AGENT_ID")
  CH_NAME=$(printf '%s' "$PENDING_RESP" | jq -r '.registrationPending.challenges[0].dnsRecord.name // empty')
  CH_VALUE=$(printf '%s' "$PENDING_RESP" | jq -r '.registrationPending.challenges[0].dnsRecord.value // empty')
  [ -n "$CH_NAME" ] || fail "no ACME challenge dnsRecord in pending block"
  [ -f "$ANS_DNS_ZONE" ] || printf '{"records":{}}' >"$ANS_DNS_ZONE"
  jq --arg id "$AGENT_ID-acme" --arg name "$CH_NAME" --arg value "$CH_VALUE" \
    '.records[$id] = [{name:$name, type:"TXT", value:$value, ttl:60}]' \
    "$ANS_DNS_ZONE" >"$ANS_DNS_ZONE.tmp" && mv "$ANS_DNS_ZONE.tmp" "$ANS_DNS_ZONE"
fi
header "3. POST /v1/agents/$AGENT_ID/verify-acme  (→ PENDING_DNS, no TL event; issues identity + server certs)"
curl_json POST "/v1/agents/$AGENT_ID/verify-acme" >/dev/null
assert_2xx "verify-acme"

# ----- 4. V1 Detail (pending DNS) -----
#
# Now that verify-acme has issued the server cert, the GET detail
# response surfaces the full production record set the operator must
# publish before verify-dns will succeed.
header "4. GET /v1/agents/$AGENT_ID  (PENDING_DNS — production dnsRecords now materialized)"
curl_json GET "/v1/agents/$AGENT_ID" >/dev/null

# ----- 5. V1 verify-dns -----
#
header "5. POST /v1/agents/$AGENT_ID/verify-dns  (→ ACTIVE; seals V3 AGENT_REGISTERED inline)"
if [ -n "${ANS_DNS_ZONE:-}" ] && [ -x "$BIN/ans-dns" ]; then
  note "installing agent records into $ANS_DNS_ZONE via ans-dns"
  "$BIN/ans-dns" install --zone "$ANS_DNS_ZONE" --api-key "$RA_API_KEY" "$RA_URL" "$AGENT_ID"
else
  note "noop DNS verifier accepts any operator DNS state; production plugs in a real verifier"
fi
curl_json POST "/v1/agents/$AGENT_ID/verify-dns" >/dev/null
assert_2xx "verify-dns"

# ----- 6. V1 Detail (active) -----
header "6. GET /v1/agents/$AGENT_ID  (now ACTIVE)"
curl_json GET "/v1/agents/$AGENT_ID" >/dev/null

# ----- 7. V1 identity certs -----
header "7. GET /v1/agents/$AGENT_ID/certificates/identity"
curl_json GET "/v1/agents/$AGENT_ID/certificates/identity" >/dev/null

# The audit must already contain exactly one event after activation.
header "8. Confirm the inline-sealed V3 AGENT_REGISTERED leaf is durable in the TL"
poll_tl_audit "$AGENT_ID" 1 30
ok "TL has the single V3 AGENT_REGISTERED leaf (sealed inline at activation)"

header "9. TL: GET /v1/agents/$AGENT_ID/audit  (expect schemaVersion=V3)"
AUDIT_JSON=$(curl_tl GET "/v1/agents/$AGENT_ID/audit")
audit_version=$(printf '%s' "$AUDIT_JSON" | jq -r '.records[0].schemaVersion // empty')
if [ "$audit_version" != "V3" ]; then
  fail "V1 audit response missing schemaVersion=V3 (got '$audit_version')"
fi
audit_event_type=$(printf '%s' "$AUDIT_JSON" | jq -r '.records[0].payload.producer.event.eventType // empty')
if [ "$audit_event_type" != "AGENT_REGISTERED" ]; then
  fail "V1 audit event_type should be AGENT_REGISTERED; got '$audit_event_type'"
fi
ok "audit confirms schemaVersion=V3, eventType=AGENT_REGISTERED"

# ----- 10. V1 badge -----
header "10. TL: GET /v1/agents/$AGENT_ID  (badge; expect schemaVersion=V3)"
BADGE_JSON=$(curl_tl GET "/v1/agents/$AGENT_ID")
badge_version=$(printf '%s' "$BADGE_JSON" | jq -r '.schemaVersion // empty')
badge_status=$(printf '%s' "$BADGE_JSON" | jq -r '.status // empty')
if [ "$badge_version" != "V3" ]; then
  fail "V1 badge response missing schemaVersion=V3 (got '$badge_version')"
fi
ok "badge confirms schemaVersion=V3, status=$badge_status"

# ----- 11. V1 revoke -----
header "11. POST /v1/agents/$AGENT_ID/revoke  (emits V3 AGENT_REVOKED)"
REV_REQ=$(jq -n '{reason: "CESSATION_OF_OPERATION", comments: "V1 demo teardown"}')
curl_json POST "/v1/agents/$AGENT_ID/revoke" "$REV_REQ" >/dev/null

# Wait for the second V3 event to land.
poll_tl_audit "$AGENT_ID" 2 30

# Confirm the audit now shows both events on the V3 schema.
AUDIT_JSON=$(curl_tl GET "/v1/agents/$AGENT_ID/audit")
printf '%s' "$AUDIT_JSON" | jq -e 'all(.records[]; .schemaVersion == "V3")' >/dev/null \
  || fail "expected V3 activation and revocation"
event_types=$(printf '%s' "$AUDIT_JSON" | jq -r '[.records[].payload.producer.event.eventType] | sort | join(",")')
expected="AGENT_REGISTERED,AGENT_REVOKED"
if [ "$event_types" != "$expected" ]; then
  fail "V1 audit eventTypes='$event_types'; expected '$expected'"
fi
ok "audit now shows both V3 terminal events (AGENT_REGISTERED + AGENT_REVOKED)"

# ----- summary -----
header "V1 Lifecycle complete"
printf "  agentId     %s\n" "$AGENT_ID" >&2
printf "  ansName     %s\n" "$ANS_NAME" >&2
printf "  saved to    %s\n" "$DATA/last-agent-id-v1" >&2
printf "\n" >&2
printf "  V1 management operations verified with V3 events\\n" >&2
printf "    - %s\n" "AGENT_REGISTERED emitted ONCE at verify-dns ACTIVE" >&2
printf "    - %s\n" "AGENT_REVOKED emitted at revoke" >&2
printf "    - %s\n" "badge + audit responses stamp schemaVersion=V3" >&2
printf "    - %s\n" "revocation delivered to /v3/internal/agents/event" >&2

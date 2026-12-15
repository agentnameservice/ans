#!/usr/bin/env bash
# Build ans-ra + ans-tl and start them both against a demo data dir.
#
# The two binaries need a small bootstrap: the RA auto-generates its
# signer key on first run, and the TL needs that pubkey in its
# `producerKeys[]` trust list before it will accept events. This
# script starts the RA first, waits for readiness (which materializes
# the pubkey file), then composes a demo-tl.yaml with that pubkey
# inlined and starts the TL against it.
#
# Usage:
#   scripts/demo/start.sh                # wipe data/demo, fresh start
#   scripts/demo/start.sh --keep         # reuse existing data/demo
#   scripts/demo/start.sh --with-dns     # bundled ans-dns + lookup verifier
#   scripts/demo/start.sh --with-acme    # Let's Encrypt STAGING issues server certs
#
#   ANS_ENS_TYPE=rpc ANS_ENS_CHAIN_ID=11155111 \
#   ANS_ENS_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com \
#     scripts/demo/start.sh              # real on-chain ens owner lookup
#                                        # (default: noop, no chain)
#
#   ANS_DNS_TYPE=lookup ANS_DNS_SERVER=1.1.1.1:53 \
#     scripts/demo/start.sh              # lookup verifier against real public
#                                        # DNS — register with a domain you
#                                        # control, publish the records that
#                                        # scripts/demo/dns-records.sh prints,
#                                        # then dns-records.sh --verify
#
# --with-acme swaps the server certificate issuer from the demo's
# self-signed CA to a real RFC 8555 provider (Let's Encrypt staging
# by default). Registrations then relay the provider's real
# challenges, and the agent's server cert is provider-issued. This
# needs a public domain you control: register with your FQDN
# (register.sh --v2 --register-only agent.yourdomain.com), publish
# the relayed _acme-challenge TXT record, then drive verify-acme —
# scripts/demo/acme-verify.sh walks that loop. The DNS verifier
# defaults to "lookup" via the OS resolver in this mode so the RA
# fail-fasts locally before answering the provider (a wrongly
# answered challenge invalidates the provider order). Knobs:
#   ANS_ACME_DIRECTORY_URL   default Let's Encrypt staging; set the
#                            production directory only when you mean
#                            it — its rate limits are unforgiving
#   ANS_ACME_EMAIL           optional account contact for expiry mail
#   ANS_SERVER_ROOTS_FILE    additional trusted roots PEM; required
#                            for Let's Encrypt staging certificates
#
# Prerequisites: go, curl, jq, openssl (openssl only needed by
# run-lifecycle.sh, but checked here for early-failure UX).

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# The env hand-off file ($DATA/env) is this script's output — never
# its input. Skip common.sh's sourcing of it so a previous run's DNS
# verifier mode can't silently re-apply to this run.
ANS_DEMO_SKIP_ENV=1
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

# ----- args -----
KEEP_DATA=0
WITH_DNS=0
WITH_ACME=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP_DATA=1; shift ;;
    --with-dns)
      # Start the bundled `ans-dns` authoritative server on
      # 127.0.0.1:15353 and flip the RA to "lookup" mode pointed at
      # it. Lets run-lifecycle.sh drive verify-dns end-to-end
      # without noop-ing.
      WITH_DNS=1
      export ANS_DNS_TYPE=lookup
      export ANS_DNS_SERVER="127.0.0.1:15353"
      shift
      ;;
    --with-acme)
      # Server certs come from a real RFC 8555 provider (Let's
      # Encrypt staging unless ANS_ACME_DIRECTORY_URL overrides).
      WITH_ACME=1
      shift
      ;;
    -h|--help)
      sed -n '2,47p' "$0"
      exit 0
      ;;
    *) fail "unknown arg: $1" ;;
  esac
done

if [ "$WITH_ACME" -eq 1 ] && [ "$WITH_DNS" -eq 1 ]; then
  # --with-dns points the RA's lookup verifier at the local ans-dns
  # server, which knows nothing about the public domain a real ACME
  # provider validates — the two modes contradict each other.
  fail "--with-acme and --with-dns are mutually exclusive (ACME needs real public DNS)"
fi

ACME_DIRECTORY_URL="${ANS_ACME_DIRECTORY_URL:-https://acme-staging-v02.api.letsencrypt.org/directory}"
ACME_EMAIL="${ANS_ACME_EMAIL:-}"
# Optional additional server trust roots, e.g. Let's Encrypt staging.
SERVER_ROOTS_FILE="${ANS_SERVER_ROOTS_FILE:-}"
if [ -n "$SERVER_ROOTS_FILE" ] && [ ! -r "$SERVER_ROOTS_FILE" ]; then
  fail "ANS_SERVER_ROOTS_FILE is not readable"
fi
if [ "$WITH_ACME" -eq 1 ]; then
  # The RA's challenge gate must check the real records the owner
  # publishes — a noop gate would answer the provider's challenge
  # before the artifact exists and invalidate the order. The OS
  # resolver (empty ANS_DNS_SERVER) is the right default; honor an
  # explicit ANS_DNS_TYPE if the caller insists.
  export ANS_DNS_TYPE="${ANS_DNS_TYPE:-lookup}"
fi

# ----- preflight -----
header "Preflight"
for cmd in go curl jq openssl; do
  require_cmd "$cmd"
done
ok "all required tools present"

# ----- build -----
header "Build"
cd "$ROOT"
make build >&2
ok "binaries in $ROOT/bin"

# ----- data dir -----
header "Data dir"
mkdir -p "$DATA"
if [ "$KEEP_DATA" -eq 0 ]; then
  # Clean everything except the .log files from a prior run — keep
  # those around in case the user was inspecting them.
  rm -rf \
    "$DATA/ra" "$DATA/tl" "$DATA/finder" \
    "$DATA/demo-ra.yaml" "$DATA/demo-tl.yaml" "$DATA/demo-finder.yaml" \
    "$DATA/last-agent-id" "$DATA/csr"
  # pid files (if the daemons were still running, stop.sh handles them;
  # here we just remove the stale files).
  rm -f "$DATA"/*.pid
  ok "cleared $DATA (kept log files)"
else
  note "keeping existing data under $DATA"
  # Guard against silently re-pointing in-flight certificate orders at
  # a different issuer: a self-CA order ref or an ACME account/order
  # under $DATA/ra means nothing to the other issuer, so re-using the
  # data dir across an issuer-type switch leaves un-finalizable orders.
  PRIOR_ISSUER=""
  [ -f "$DATA/issuer-mode" ] && PRIOR_ISSUER="$(cat "$DATA/issuer-mode")"
  CURRENT_ISSUER=$([ "$WITH_ACME" -eq 1 ] && echo acme || echo self)
  if [ -n "$PRIOR_ISSUER" ] && [ "$PRIOR_ISSUER" != "$CURRENT_ISSUER" ]; then
    fail "this data dir was last run with the '$PRIOR_ISSUER' server issuer but you requested '$CURRENT_ISSUER'; re-run without --keep to start fresh (in-flight orders can't move between issuers)"
  fi
fi
# Refuse to start if the ports already have something on them. This
# guard must run before ANY state writes below: a refused start must
# change nothing, or re-running start.sh against a live stack would
# clobber the env hand-off file and issuer-mode marker the RUNNING
# stack's scripts still depend on.
for url in "$RA_URL/v2/admin/health" "$TL_URL/v2/admin/health" "$FINDER_URL/v1/admin/health"; do
  if curl -sSf "$url" >/dev/null 2>&1; then
    fail "something is already running at $url (run scripts/demo/stop.sh first)"
  fi
done

# Record the issuer mode for the --keep guard above on the next run.
echo "$([ "$WITH_ACME" -eq 1 ] && echo acme || echo self)" >"$DATA/issuer-mode"

# Reset the per-run env hand-off file. common.sh sources it in every
# demo script, so whatever this run appends below (ans-dns zone path,
# DNS verifier mode/server) is what downstream scripts see — stale
# values from a previous run must not leak into this one.
# The operator provisions a fresh (raId, kid) on each start, including --keep.
RUN_ID=$(openssl rand -hex 16)
RA_ID="ans-ra-$RUN_ID"
RA_KEY_ID="ans-ra-signer-$RUN_ID"
echo "RA_ID=$RA_ID" >"$DATA/env"

# ----- RA config -----
header "Compose RA config"

# Server certificate issuer block: the in-process self-signed CA by
# default, or a real RFC 8555 provider with --with-acme. Either way
# the serverCsrPEM registration/renewal path is enabled; the issuer
# behind it is what changes.
if [ "$WITH_ACME" -eq 1 ]; then
  SERVER_ISSUER_BLOCK=$(cat <<YAML
  server:
    type: acme
    acme:
      directory-url: "$ACME_DIRECTORY_URL"
      email: "$ACME_EMAIL"
      data-dir: "$DATA/ra/acme"
YAML
)
else
  SERVER_ISSUER_BLOCK=$(cat <<YAML
  server:
    type: self
    org: "ANS Demo Server CA"
    validity-days: 365
    data-dir: "$DATA/ra/server-ca"
YAML
)
fi

cat >"$DATA/demo-ra.yaml" <<YAML
server:
  host: "127.0.0.1"
  port: 18080

auth:
  type: static
  static:
    api-key: "$RA_API_KEY"
    # ANS SDKs send 'Authorization: sso-key <apiKey>:<apiSecret>'.
    # Configuring this secret enables that format alongside the
    # simple Bearer format the demo curl scripts use.
    api-secret: "$RA_API_SECRET"

ca:
  type: self
  validation:
    roots-file: "$SERVER_ROOTS_FILE"
  self:
    org: "ANS Demo CA"
    validity-days: 365
    data-dir: "$DATA/ra/ca"
  # Server issuer: enables the serverCsrPEM registration/renewal
  # path. "self" signs with a demo private CA; "acme" delegates to a
  # real RFC 8555 provider (--with-acme).
$SERVER_ISSUER_BLOCK

dns:
  # Flip to "lookup" + set DNS_SERVER to point at ans-dns for
  # end-to-end verify-dns testing:
  #   ANS_DNS_TYPE=lookup ANS_DNS_SERVER=127.0.0.1:15353 scripts/demo/start.sh
  type: ${ANS_DNS_TYPE:-noop}
  server: "${ANS_DNS_SERVER:-}"

identity:
  # Verified identities (the "who" behind agents). The "noop"
  # resolver synthesizes did:web documents from the keys embedded in
  # submitted proofs — real signature verification, no hosting
  # needed; flip to "web" for the hardened HTTPS did.json fetch.
  resolver:
    type: ${ANS_IDENTITY_RESOLVER:-noop}
  challenge-ttl: 1h

vlei:
  # The lei (vLEI) control verifier behind the "lei" identifier kind.
  # "noop" accepts the same full-chain CESR presentation but waives the
  # external bindings — GLEIF authorization, the AID↔LEI binding, and the
  # signature check (structural only); "verifier" routes CESR/KERI
  # questions to a real vlei-verifier (scripts/demo/vlei brings one up on
  # :7676).
  #   ANS_VLEI_TYPE=verifier ANS_VLEI_BASE_URL=http://localhost:7676 \
  #     scripts/demo/start.sh
  type: ${ANS_VLEI_TYPE:-noop}
  base-url: "${ANS_VLEI_BASE_URL:-}"

ens:
  # The ens control verifier behind the "ens" identifier kind (.eth
  # names). "noop" verifies the Ethereum signature for real but waives
  # the on-chain owner binding (the signer is taken as the owner), so the
  # demo needs no chain and no wallet; "rpc" resolves the owner on-chain
  # through the ENSv2 UniversalHelper and requires the name's real owner
  # to sign (identity-lifecycle.sh reads ANS_ENS_NAME + ANS_ENS_PRIVATE_KEY).
  #   ANS_ENS_TYPE=rpc ANS_ENS_CHAIN_ID=11155111 \
  #   ANS_ENS_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com \
  #     scripts/demo/start.sh
  type: ${ANS_ENS_TYPE:-noop}
  chain-id: ${ANS_ENS_CHAIN_ID:-11155111}
  rpc-url: "${ANS_ENS_RPC_URL:-}"
  universal-helper: "${ANS_ENS_UNIVERSAL_HELPER:-}"

keys:
  type: file
  file:
    path: "$DATA/ra/keys"

store:
  type: sqlite
  sqlite:
    path: "$DATA/ra/ans.db"

tl-client:
  base-url: "$TL_URL"
  public-base-url: "$TL_PUBLIC_URL"
  api-key: "tl-internal-key"
  timeout: 10s

signer:
  keyId: "$RA_KEY_ID"
  raId: "$RA_ID"

log:
  level: info
  format: text
YAML
ok "wrote $DATA/demo-ra.yaml"

# Persist the DNS verifier mode for downstream scripts: dns-records.sh
# reads these (via common.sh's env-file sourcing) to point its dig
# hints at the same server the RA's lookup verifier queries and to
# tell the operator whether --verify means anything (noop accepts any
# state).
if [ "${ANS_DNS_TYPE:-noop}" != "noop" ]; then
  echo "ANS_DNS_TYPE=$ANS_DNS_TYPE" >>"$DATA/env"
  if [ -n "${ANS_DNS_SERVER:-}" ]; then
    echo "ANS_DNS_SERVER=$ANS_DNS_SERVER" >>"$DATA/env"
  fi
fi

# Persist the ens verifier mode: identity-lifecycle.sh's ens leg signs
# with an ephemeral key under noop, but needs the name's real owner key
# under rpc.
echo "ANS_ENS_TYPE=${ANS_ENS_TYPE:-noop}" >>"$DATA/env"
echo "ANS_ENS_CHAIN_ID=${ANS_ENS_CHAIN_ID:-11155111}" >>"$DATA/env"

# ----- start ans-dns (optional, --with-dns) -----
if [ "$WITH_DNS" -eq 1 ]; then
  header "Start ans-dns"
  ANS_DNS_ZONE="$DATA/ans-dns.zone.json"
  # Start fresh: empty zone; the lifecycle script installs records
  # just before verify-dns via `ans-dns install`.
  printf '{"records":{}}\n' >"$ANS_DNS_ZONE"
  "$ROOT/bin/ans-dns" serve --addr 127.0.0.1:15353 --zone "$ANS_DNS_ZONE" --dnssec \
    >"$DATA/ans-dns.log" 2>&1 &
  DNS_PID=$!
  echo "$DNS_PID" >"$DATA/ans-dns.pid"
  # Persist the zone path so run-lifecycle.sh (a separate process)
  # picks it up via common.sh's env-file sourcing.
  echo "ANS_DNS_ZONE=$ANS_DNS_ZONE" >>"$DATA/env"
  note "logs → $DATA/ans-dns.log (zone=$ANS_DNS_ZONE, addr=127.0.0.1:15353)"
  sleep 1
  ok "ans-dns ready (pid $DNS_PID)"
fi

# ----- start RA -----
header "Start ans-ra"
"$ROOT/bin/ans-ra" --config "$DATA/demo-ra.yaml" >"$DATA/ra.log" 2>&1 &
RA_PID=$!
echo "$RA_PID" >"$DATA/ra.pid"
note "logs → $DATA/ra.log"
wait_ready "$RA_URL/v2/admin/ready"
ok "ans-ra ready (pid $RA_PID) at $RA_URL"

RA_PUB="$DATA/ra/keys/$RA_KEY_ID.pub"
if [ ! -f "$RA_PUB" ]; then
  fail "expected RA pubkey at $RA_PUB but it wasn't written"
fi

# ----- compose TL config with the RA pubkey trusted -----
header "Compose TL config (with RA pubkey in producerKeys)"
{
  cat <<YAML
server:
  host: "127.0.0.1"
  port: 18081

auth:
  type: static
  static:
    api-key: "tl-internal-key"
  public-read: true

keys:
  type: file
  file:
    path: "$DATA/tl/keys"

store:
  type: sqlite
  sqlite:
    path: "$DATA/tl/tl.db"

merkle:
  origin: "ans-demo"
  tile-storage:
    type: filesystem
    filesystem:
      path: "$DATA/tl/tiles"
  checkpoint-interval: 2s

attestation:
  keyId: "ans-tl-attestation"

producerKeys:
  - raId: "$RA_ID"
    keyId: "$RA_KEY_ID"
    algorithm: "ES256"
    publicKeyPem: |
YAML
  # Inline the PEM indented to match the YAML block scalar — 6 spaces
  # so it sits under `publicKeyPem: |` in the producerKeys list entry.
  sed 's/^/      /' "$RA_PUB"
  cat <<'YAML'

log:
  level: info
  format: text
YAML
} >"$DATA/demo-tl.yaml"
ok "wrote $DATA/demo-tl.yaml (RA signer trusted)"

# ----- start TL -----
header "Start ans-tl"
mkdir -p "$DATA/tl/tiles" "$DATA/tl/keys"
"$ROOT/bin/ans-tl" --config "$DATA/demo-tl.yaml" >"$DATA/tl.log" 2>&1 &
TL_PID=$!
echo "$TL_PID" >"$DATA/tl.pid"
note "logs → $DATA/tl.log"
wait_ready "$TL_URL/v2/admin/ready"
ok "ans-tl ready (pid $TL_PID) at $TL_URL"

# ----- compose finder config -----
#
# The Finder polls the RA's events feed (allow-http for the demo's
# plaintext RA), projects each event into its own SQLite FTS5 index, and
# serves POST /v1/search + /v1/explore. Its tl.public-base-url is woven
# into each entry's ANS-Registration receipt URI.
header "Compose finder config"
cat >"$DATA/demo-finder.yaml" <<YAML
server:
  host: "127.0.0.1"
  port: 18082

store:
  type: sqlite
  sqlite:
    path: "$DATA/finder/finder.db"

feed:
  base-url: "$RA_URL"
  allow-http: true
  poll-interval: 2s
  page-size: 100
  timeout: 10s
  stale-bound: 60s

tl:
  public-base-url: "$TL_URL"

search:
  rate: 50
  burst: 100
  max-page-size: 100
  default-page-size: 10

referrals: []

log:
  level: info
  format: text
YAML
ok "wrote $DATA/demo-finder.yaml"

# ----- start finder -----
header "Start ans-finder"
mkdir -p "$DATA/finder"
"$ROOT/bin/ans-finder" --config "$DATA/demo-finder.yaml" >"$DATA/finder.log" 2>&1 &
FINDER_PID=$!
echo "$FINDER_PID" >"$DATA/finder.pid"
note "logs → $DATA/finder.log"
wait_ready "$FINDER_URL/v1/admin/ready"
ok "ans-finder ready (pid $FINDER_PID) at $FINDER_URL"

# ----- summary -----
header "Ready"
printf "  %s ans-ra      %s   (pid %s, log %s)\n" "${C_GREEN}✔${C_RESET}" "$RA_URL" "$RA_PID" "$DATA/ra.log" >&2
printf "  %s ans-tl      %s   (pid %s, log %s)\n" "${C_GREEN}✔${C_RESET}" "$TL_URL" "$TL_PID" "$DATA/tl.log" >&2
printf "  %s ans-finder  %s   (pid %s, log %s)\n" "${C_GREEN}✔${C_RESET}" "$FINDER_URL" "$FINDER_PID" "$DATA/finder.log" >&2
printf "\n" >&2
if [ "$WITH_ACME" -eq 1 ]; then
  printf "  ACME issuer: %s\n" "$ACME_DIRECTORY_URL" >&2
  printf "  next: %s\n" "scripts/demo/register.sh --v2 --register-only agent.yourdomain.com" >&2
  printf "        %s\n" "publish the relayed _acme-challenge TXT, then scripts/demo/acme-verify.sh" >&2
else
  printf "  next: %s\n" "scripts/demo/run-lifecycle.sh" >&2
fi
printf "  stop: %s\n" "scripts/demo/stop.sh          (or --clean to wipe data)" >&2

# ans — Agent Name Service

`ans` is an open-source implementation of the Agent Name Service
(ANS), a registry + transparency log for discovering and verifying
AI agents by name. A registration has a public history in the append-only
log, SCITT COSE_Sign1 receipts and a DNS-style name. For the host
`my-agent.example.com`, the V2 management API assigns
`ans://my-agent.example.com` when you omit `version` and
`ans://v1.0.0.my-agent.example.com` when you supply `"1.0.0"`. V1 requests
require a version.

**Upgrading a live installation?** Follow the [v0.2.1 upgrade guide](docs/operations/deployment-fix-upgrade.md)
before replacing binaries. Upgrade mixed-version readers and the TL before
starting the RA. Operators manage DANE (TLSA) independently.

The wire shape — event envelope, SCITT COSE receipts, sumdb-note
checkpoints, `/root-keys` format — is the public contract. Offline
verifiers and TL clients depend on it byte-for-byte.

## Binaries

| Binary | Port | Role |
| --- | --- | --- |
| `ans-ra` | 18080 | Registration Authority — accepts registrations, issues identity certs, tracks lifecycle |
| `ans-tl` | 18081 | Transparency Log — durable Merkle-tree append log, serves badges + receipts |
| `ans-finder` | 18082 | Indexes published agent events for endpoint discovery |
| `ans-verify` | — | Offline CLI verifier for SCITT COSE receipts and status tokens |
| `ans-dns` | 15353 | Dev-only authoritative DNS server with `install` / `clear` subcommands for local end-to-end verify-dns testing |

Both daemons (`ans-ra`, `ans-tl`) serve Swagger UI at `/docs` —
browse <http://localhost:18080/docs> (RA) and
<http://localhost:18081/docs> (TL) after `make build &&
scripts/demo/start.sh`. The raw OpenAPI bytes live at
`/docs/openapi.yaml` on each host.

The RA and TL specs use relative server URLs so Swagger requests target the
host serving the document: `/v2` for RA management, and `/` for the RA events
feed and TL. Generated clients must be configured with an absolute deployment
base URL, preserving those path prefixes; the specs provide no default host.

To call protected endpoints from Swagger UI's "Try it out" button:
click **Authorize** in the top-right and paste the static API key.
The quickstart defaults are:

- RA: `ans-dev-key-change-me` (from `config/ra-local.yaml`)
- TL: `tl-internal-key` (from `config/tl-local.yaml`)

The RA writes signed events; the TL verifies, ingests, and publishes
them. An operator can run just the TL (for read-only verification) or
both together (full registry).

For a native Ubuntu host with systemd, Caddy, OIDC, and Let’s Encrypt, see
the [RA/TL deployment guide](deploy/ubuntu/README.md).

## Quickstart (60 seconds)

```bash
# Prereqs: Go 1.26+, openssl, curl, jq
git clone https://github.com/agentnameservice/ans
cd ans
make build                        # builds bin/ans-ra, bin/ans-tl, bin/ans-verify, bin/ans-dns
scripts/demo/start.sh             # starts both daemons against ./data/demo
scripts/demo/run-lifecycle.sh     # registers an agent, verifies the receipt end-to-end
```

Expected output (last few lines):

```
━━━ 13. Offline verify (bin/ans-verify) ━━━
  ✓ Fetched 2 verification key(s) from /root-keys
  ✓ 1602 bytes (Content-Type: application/scitt-receipt+cose)
  ✓ VERIFIED (kid <8-char-hex> matched key directly)
```

Tear down with `scripts/demo/stop.sh` or `scripts/demo/stop.sh --clean`
to wipe the data directory.

### Local DNS testing with `ans-dns`

The default DNS verifier in `config/ra-local.yaml` is `noop`, which
accepts any DNS state. To exercise the real `lookup` verifier
end-to-end without touching public DNS, run the bundled
authoritative server:

```bash
# In one terminal: start the dev DNS server (serves ./data/demo/dns)
bin/ans-dns serve --addr 127.0.0.1:15353

# In another: install the records the RA expects after verify-acme
bin/ans-dns install --api-key <api-key> http://localhost:18080 <agentId>

# Switch ra-local.yaml to dns.type=lookup pointed at 127.0.0.1:15353
# and re-run verify-dns; ans-tl observes the AGENT_REGISTERED event.

# Tear down:
bin/ans-dns clear <agentId>
```

`ans-dns` is dev-only. Production deployments use the `lookup`
verifier against the operator's existing authoritative DNS.

## Docker

```bash
# Build images for the long-running daemons
make docker-build

# Or bring the stack up with compose (RA + TL, with healthchecks)
docker compose up --build
```

Compose persists `ra-data`, `ra-keys`, and `tl-data` volumes so
restarts are cheap; `docker compose down -v` wipes them. `ans-verify`
and `ans-dns` are local-development binaries and ship from `make
build` only — they are not in the compose stack.

## Architecture

![Agent Name Service: how the pieces fit](docs/architecture/overview.svg)

*The overview. [docs/architecture](docs/architecture/README.md) zooms
into each component and walks through registering an agent, then
finding and trusting one.*

Hexagonal / ports-and-adapters. The domain model (`internal/domain`)
has zero framework or storage dependencies. Services depend on port
interfaces (`internal/port`) which adapters in `internal/adapter/`
implement against real drivers: `cmd/ans-ra` and `cmd/ans-tl` wire
`internal/ra/service` and `internal/tl/service` to the SQLite, file
key-manager, DNS, and certificate adapters; `cmd/ans-verify` verifies
receipts through `internal/tl/receipt` and checkpoints through
`internal/lognote`, with no dependency on the TL's storage or service
layer; `cmd/ans-dns` is a miekg/dns authoritative server with
RA-driven record `install` / `clear`.

The [RA](spec/api-spec-v2.yaml), [TL](spec/api-spec-tl-v2.yaml) and
[Finder](spec/api-spec-finder-v1.yaml) OpenAPI documents describe the
deployed endpoints. The [public ANS specifications](https://github.com/agentnameservice/ans-spec/tree/dbb8fd4737d4088d1e9c5a69e4d6e83eeb0a9211/spec)
define the name, credential and event rules.

## Certificate admission

The owner supplies a server certificate or requests issuance with a CSR.
A caller identity is optional. Supply `identityCertificatePEM` with optional
`identityCertificateChainPEM`, request private issuance with `identityCsrPEM`,
or add an identity later at `POST /v2/ans/agents/{agentId}/certificates/identity`
using a leaf or `csrPEM`. [Owner proof](docs/operations/acme-owner-upgrade.md#refresh-domain-proof)
is reusable for up to 30 days. Issuers may require separate validation.

- The RA accepts RSA keys of at least 2048 bits and ECDSA P-256 or
  P-384. CSR and leaf signatures must use RSA (PKCS#1 or PSS) or ECDSA
  with SHA-256, SHA-384 or SHA-512. A leaf must be a current signing-capable
  end entity. Server TLS requires server authentication and mTLS callers
  require client authentication. A P-256 caller can use Method B (ES256)
  with serverAuth, clientAuth, unrestricted EKU or no EKU.
- Both roles require a DNS SAN covering the registered host. A wildcard
  covers exactly one leftmost label. Each ANS URI on an identity leaf
  or CSR must match the full assigned name. The private issuer can accept
  a matching URI-only CSR and adds the verified DNS name to the leaf.
- The RA uses system roots plus operator roots from `ca.validation.roots-file`.
  Selecting the self issuer also trusts its server root. The private identity
  CA is trusted for callers. Owner-supplied intermediates do not add roots.
  The RA checks its identity issuer and locally configured, issuer-signed
  `X509 CRL` blocks in the roots bundle. Refresh that file and restart
  the RA to load updates. Known revoked leaves fail admission. An imported
  identity records `good` with a current covering CRL or `unknown` without
  one. This is an admission-time check.
- Identity key reuse is limited to one owner account. For planned rotation,
  add the new leaf, confirm it in a fresh TL status token, switch keys, then
  `DELETE /v2/ans/agents/{agentId}/certificates/{role}/{fingerprint}`.
  Use `identity` or `server` and the 64 lowercase hex digits of SHA-256
  over the DER leaf. Retirement affects only that binding. The owner can
  retire it even after domain proof expires. Previously issued tokens
  remain subject to their own expiry and certificate validity.

## Core contracts

The RA signs the JCS-canonical inner event with a detached JWS. The TL
adds the log ID and its own signature. New agent events use
[the V3 payload schema](internal/tl/service/schemas/V3.json). Historical
V1 and V2 events keep their original bytes, and Verified Identity events
retain their separate V2 format. Select the decoder per entry.

**Receipts (SCITT COSE_Sign1, RFC 8152 tag 18):**

- Protected header: `{1:-7 (ES256), 4:<kid 4-byte SPKI hash>, 395:1 (RFC 9162), 15:{1:<issuer>, 6:<iat>}}`
- Unprotected header: `{396:{-1:treeSize, -2:leafIndex, -3:path[][], -4:rootHash}}`
- Payload: the JCS-canonical event bytes (the *same bytes* the leaf hash is computed over)
- Signature: ES256 over the RFC 8152 §4.4 Sig_structure

**Leaf hash:** RFC 6962 — `SHA-256(0x00 || payload)`.

**Root-keys endpoint** (`GET /root-keys`) emits the
sumdb-note verification-key format (one line per key):

```
<origin>+<keyhash-hex>+<base64(0x02 || SPKI-DER)>
```

where `keyhash-hex` is the first 4 bytes of `SHA-256(SPKI-DER)` as
zero-padded big-endian hex. Verifiers match this against the `kid`
in the receipt's protected header for O(1) key lookup.

The TL signs every outbound artifact (checkpoints, attestations,
receipts, status tokens) with a single ECDSA P-256 key. `/root-keys`
advertises exactly one line.

## Verification workflow

Any third party can verify an agent's state cryptographically without
trusting the TL operator beyond the advertised verifier keys:

```bash
# Fetch receipt + keys + verify
ans-verify -url https://tl.example.com -agent <agentId>

# Or by name — resolves _ans-badge.<fqdn> for the agentId:
ans-verify -fqdn agent.example.com

# Or, air-gapped (receipt already on disk, key pinned in CI):
ans-verify -pubkey ./trusted-tl.pub -agent <agentId> \
  -url file://./receipt.cbor
```

`-fqdn` locates the registration and binds the result back to it. It
resolves the `_ans-badge.<fqdn>` TXT record the RA provisions, reads the
`agentId` out of its `url=`, runs the steps below unchanged, and then
requires the signed registration to name the host that was asked about.
A name with no resolvable badge exits nonzero: there is no fallback to
SVCB endpoint discovery, no agent-card fetch, and no verdict for a name
that is reachable but not registered in ANS. The badge also names a log,
but it is published by the same operator as the agent, so an explicit
`-url` wins and a badge that disagrees is reported; the badge's log is
adopted only when `-url` was left at its default. Adopting it is a
convenience, not a trust decision: the keys are fetched from the same log
the badge names, so a pass proves the receipt is internally consistent
with that log, not that the log is one you trust. Pass `-url` to select
the log yourself, or `-pubkey` to pin the keys, when the verification
authority has to be yours rather than the badge's. `-dns host:port` aims
the lookup at a specific resolver, which is how the local `ans-dns` dev
server is reached.

The verifier:

1. Fetches `/root-keys` (or reads a pinned PEM).
2. Fetches the receipt CBOR.
3. Parses COSE_Sign1, extracts the inclusion proof from label 396.
4. Maps the receipt's 4-byte `kid` → verifier key in O(1).
5. Walks the Merkle path from `SHA-256(0x00 || payload)` to
   `rootHash`; rejects any mismatch.
6. ES256-verifies the signature over Sig_structure.
7. Cross-checks that the receipt's computed leaf hash matches the
   badge's `merkleProof.leafHash` (same leaf in the same tree).
8. For every metadata hash the leaf attests, fetches the descriptor at
   the URL the attested SVCB row carries (`key65400`) and compares its
   SHA-256 with the attested value. A mismatch fails verification; an
   unreachable descriptor is reported only. `-check-metadata=false`
   skips this step.

## Configuration

Both daemons read YAML via [koanf](https://github.com/knadh/koanf).
The shipped quickstart configs are under `config/`:

- `config/ra-local.yaml` — local-filesystem dev config (SQLite, self-CA, noop DNS)
- `config/tl-local.yaml` — same for the TL
- `config/ra-docker.yaml` / `config/tl-docker.yaml` — compose-friendly paths + log format

Environment overrides use `__` between path components, for example
`ANS_RA_SERVER__PORT=18090`. Configure a fresh producer enrollment per RA
run. Where the RA already has TL enrollment permission, set
`signer.enroll-on-start` to `true` and start the TL first. The default
uses operator-provided IDs and keys. See [producer enrollment](docs/operations/deployment-fix-upgrade.md#producer-enrollment).

## Auth

Two providers ship today:

- **Static API key** (quickstart): accepts both `Authorization: Bearer
  <key>` (ans-native form) and `Authorization: sso-key
  <apiKey>:<apiSecret>` (the form generated SDK clients use). The
  static key is treated as admin, so it can hit
  `/internal/v1/producer-keys`.
- **OIDC**: standard bearer-token validation against an issuer URL.
  Configure admin groups with `auth.oidc.admin-groups[]`.

Every GET under `/v1/agents/`, `/v1/log/`, and the tlog-tiles paths
(`/checkpoint`, `/root-keys`, `/tile/*`) is anonymous when
`auth.public-read: true` (the default for the TL quickstart config) —
verifiers never need credentials.

## Pluggable architecture

Every external dependency lives behind a port interface in
`internal/port/`. Defaults target local development; you can swap any
of them at the port boundary without touching the service layer.

| Concern | Default adapter | Common production swap |
| --- | --- | --- |
| Auth | Static API key + OIDC | OIDC against your IdP |
| Identity certificates | File-backed private CA or BYOC | Operator-approved issuer |
| Server cert issuance | Self-signed CA + BYOC PEM | ACME / public CA / BYOC PEM |
| DNS verification | `noop` and `lookup` (real miekg/dns queries with DNSSEC AD-bit propagation) | `lookup` against your authoritative DNS |
| Signing keys | File-based ECDSA P-256 | AWS KMS (`keys.type: aws-kms`) |
| Storage | SQLite | Postgres / managed RDBMS |

Other cloud-KMS, Postgres, and managed-DNS adapters are
contribution-shaped — see `CONTRIBUTING.md`.

### Signing keys in AWS KMS

`keys.type: aws-kms` signs with existing AWS KMS keys instead of PEM
files. Each key ID the service signs with (`attestation.keyId` on the
TL, `signer.keyId` on the RA) maps to a KMS key ID, key ARN, or alias.
With operator provisioning the RA sends `signer.keyId` as the JWS `kid`.
Automatic enrollment appends the run UUID to the published ID. In both
modes the KMS reference stays inside the process.

```yaml
keys:
  type: aws-kms
  aws-kms:
    region: us-east-1               # optional; defaults to the credential chain's region
    timeout: 10s                    # optional; limit for each KMS call, retries included
    keys:
      ans-tl-attestation: alias/ans-tl-signing
```

- Create each key as `ECC_NIST_P256` with key usage `SIGN_VERIFY`. The
  service checks spec, usage, and state at startup and does not create
  keys.
- Credentials come from the standard AWS credential chain (environment,
  shared config, IAM role). The service needs `kms:DescribeKey`,
  `kms:GetPublicKey`, and `kms:Sign` on its own key only:

  ```json
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": ["kms:DescribeKey", "kms:GetPublicKey", "kms:Sign"],
      "Resource": "arn:aws:kms:us-east-1:111122223333:key/<key-id>"
    }]
  }
  ```

- The RA does not write `ans-ra-signer.pub` when its key is in KMS.
  Take the PEM for the TL's `producerKeys` from KMS instead:

  ```bash
  { echo "-----BEGIN PUBLIC KEY-----"
    aws kms get-public-key --key-id alias/ans-ra-signer \
      --query PublicKey --output text | fold -w 64
    echo "-----END PUBLIC KEY-----"; } > ans-ra-signer.pub
  ```

- Changing the KMS key behind a key ID, by editing the map or by
  re-pointing an alias, takes effect on the next restart: the service
  resolves an alias to its key ARN at startup.
- Do not change the TL signing key, and never re-point its alias.
  `/root-keys` publishes only the key the TL loaded at startup, so
  after a restart on a different key every receipt, checkpoint, and
  event attestation signed with the old key stops verifying. AWS
  manual rotation (a new key behind the same alias) is not supported
  for the TL key. Switching an existing TL from a PEM key to a
  different KMS key is also a rotation. After restart, `/root-keys`
  publishes only the new public key, so a verifier fetching keys there
  can no longer verify receipts signed with the old key.
- For operator provisioning, rotate the RA key under a new key ID. The TL seeds `producerKeys`
  only for key IDs it does not already store, so a new public key under
  an existing ID is skipped and the TL rejects events signed with it.
  1. Register the new public key with the TL under the new key ID,
     and fresh `raId` through `POST /internal/v1/producer-keys` or a new
     `producerKeys` entry.
  2. Add the new key ID to the RA's `keys.aws-kms.keys`, set
     `signer.keyId` and `signer.raId` to the enrolled pair, and restart the RA.
  3. Keep the old key registered until the RA has delivered every event
     it signed with the old key. The outbox replays those events with
     their original signatures.
  4. Revoke the old key with `DELETE /internal/v1/producer-keys/{key_id}`.
- Each `GET /v1/agents/{agentId}/status-token` for a live agent sends one
  billed `kms:Sign` request. ECC signing shares one request quota (1,000
  requests per second by default) across every ECC key and caller in the AWS
  account and Region, including the TL's checkpoint and event signatures.
  Rate-limit the public TL routes in front of the service, and keep the TL
  and RA keys in separate accounts or raise the quota. See #168.

## Development

```bash
make test         # unit tests
make test-cover   # with coverage, enforces internal ≥90%, domain 100%, crypto ≥95%
make test-race    # race detector
make check        # fmt + vet + lint + test-cover (pre-commit gate)
```

Test coverage targets: 100% on `internal/domain` and `internal/crypto`
(with annotated SAFETY exceptions for unreachable defensive
branches), ≥90% overall across `internal/` (enforced by `make
test-cover`). Adapter packages under `internal/adapter/` are the
primary remaining gap — contributions welcome, see
`CONTRIBUTING.md`.

Contributing guide: [`CONTRIBUTING.md`](CONTRIBUTING.md).
Project conventions for code generation tools: [`CLAUDE.md`](CLAUDE.md).

## Contributing

This repository follows [ANS governance](https://github.com/agentnameservice/governance/blob/main/GOVERNANCE.md).
See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidance and
[MAINTAINERS.md](MAINTAINERS.md) for the repository's Maintainers.
The [Code of Conduct](CODE_OF_CONDUCT.md) applies to participation;
report vulnerabilities privately using [SECURITY.md](SECURITY.md).

## License

ANS uses the [Apache License, Version 2.0](LICENSE) for new original
contributions under the [contribution policy](CONTRIBUTING.md#licensing-new-contributions).
Pre-existing MIT-licensed contributions retain their [MIT license](LICENSES/MIT.txt)
and copyright notices; see [NOTICE](NOTICE).

Distributions containing both kinds of material must comply with the applicable
terms of both licenses (`Apache-2.0 AND MIT`). New contributions are not offered
under MIT as an alternative. Separately licensed material retains its own terms.

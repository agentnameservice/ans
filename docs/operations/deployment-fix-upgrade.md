# Upgrade from v0.2.1 to V3 agent events

The management API stays at V2. Both V1 and V2 clients create V3 agent
events. A registration keeps its ID, name, owner, certificates and badge
URL. Its next new event uses V3. There is no bulk re-registration, DNS
rewrite or log replay. Plan to [rotate URI-only caller certificates](#rotate-uri-only-caller-certificates)
before peers enforce the DNS SAN requirement.

## Before the maintenance window

1. Upgrade readers first. Check that clients handle mixed V1/V2/V3 audit
   history, omitted versions, empty certificate lists, `X509-EXTERNAL`
   and absent TLSA records. Status tokens remain signed CBOR. Readers
   need to accept text fingerprints and historical 32-byte digests.
   Treat `410` with `Cache-Control: no-store` as a current result.
   Replacement certificates can restore an expired registration.
   Set `-url` on remote [`ans-verify`](../../README.md#verification-workflow)
   calls. A DNS badge locates a registration within the configured log.
   Without `-url` the verifier contacts the local demo log.
2. Check the [owner-scoped ACME configuration](acme-owner-upgrade.md).
   Keep existing ACME accounts, issuer keys, trust bundles and KMS mappings.
   Inventory outstanding orders, prepared activations, pending and parked
   outbox rows, producer key IDs and their validity windows. Resolve
   delivery errors before retiring any producer key. Preserve all signed
   work, including rows with a lost acknowledgement.
3. Rehearse on isolated copies with no access to production CAs, DNS or
   live publication endpoints. Check `PRAGMA integrity_check` returns `ok`
   and `PRAGMA foreign_key_check` returns no rows. Allow room for replacement
   tables and indexes, WAL and journal files. Measure startup against
   the actual log size. Migration 018 parses historical identity PEM
   to index the leaf and public key. A parse error identifies the row
   and rolls back that migration. Restore the original certificate from
   a verified copy before retrying. Never discard an unreadable binding.

## Cutover

1. Pause writes and stop the RA, its workers, Finder and the TL. Save a
   matching offline backup of the SQLite databases with any WAL files,
   the complete TL tile directory, issuer and ACME state, signing keys,
   configuration and previous binaries. Record the last signed checkpoint,
   `/root-keys` and representative receipts. Keep the same TL origin and key.
2. Start the new TL first. [Migration 007 and log recovery](tl-recovery-upgrade.md)
   run before service. Check `/v2/admin/ready`, the published root keys,
   the saved checkpoint at its tree size and a pre-upgrade receipt. Check
   `GET /v1/log/schema/V3` and allow `POST /v3/internal/agents/event` on the
   private RA-to-TL route alongside the V1 and V2 routes. Set
   `tl-client.base-url` to the direct TL origin. The RA rejects redirects.
   Automatic enrollment also needs the private producer-key route below.
3. Upgrade Finder before resuming RA traffic. Migration 003 retains
   suppression by registration ID and preserves the feed cursor. A
   temporary poll failure while the RA is stopped is expected.
4. Start the new RA with the enrollment mode below. Migrations 016–021
   retain versioned reservations, pending commands, proof inputs and
   outbox payloads. They add domain proofs, certificate binding indexes,
   cancellation recovery and publication positions for the events feed.
   Run one writer per SQLite database and TL tile directory. Never run
   old workers on migrated storage.
5. Check RA readiness, queued deliveries and the Finder cursor. Verify
   an existing badge, status token and receipt. On an operator-owned
   test registration, confirm activation and a rotation seal as V3, the
   new fingerprint appears in the TL, and Finder sees the update. Resume
   traffic only after those checks succeed.

**Rollback** is safe from the matched offline copies only while no new
state has been accepted or published. Workers can publish as soon as the
RA starts. After any append, retain the advanced log, database and keys
and roll forward. Restoring an older public tree would fork the log.

## Producer enrollment

Each run needs a fresh `raId` and an enrolled ES256 public key. The TL
requires a unique key ID per enrollment. Use one of the following modes.

- **Operator provisioning** is the default. Existing configured IDs
  keep working for the transition. Before each subsequent start, provision
  a fresh pair via the TL operator or `POST /internal/v1/producer-keys`.
  Supply the matching `signer.raId` and `signer.keyId` in YAML or set
  `ANS_RA_SIGNER__RAID` and `ANS_RA_SIGNER__KEYID`. The key ID must select
  the corresponding file key or KMS mapping. This mode needs no enrollment
  permission in the RA.
- **Automatic enrollment** uses the existing `tl-client.api-key` when it
  already has TL administrator rights. Set `enroll-on-start: true` inside
  the existing `signer` block. The configured file or KMS key stays in
  place. The RA appends a fresh UUID to both configured identifiers,
  enrolls only the public key and logs the active IDs at startup. Start
  the TL first. A missing or conflicting acknowledgement stops RA startup.
  Each enrollment lasts one year. Schedule a restart or rotation before
  expiry. Leave this setting off for an ingest-only credential.

Keep old enrollments active until every submission they signed is resolved.
Then revoke the unused key IDs. Exact retries use the original route, bytes
and signature. A new runtime signs only new work. A pending Verified Identity
challenge retains its signing input. Request a fresh challenge if a pre-upgrade
client and the new runtime cannot reproduce the same input.

## Existing owners

- Keep using the same agent ID. Retain the version on existing registrations.
  Omit `version` in a new V2 registration to request a versionless name.
  Empty strings and `null` are invalid. V1 still requires a version.
- Issuance and credential additions need current owner proof. A historical
  method or event timestamp alone cannot establish freshness. On
  `409 DOMAIN_VALIDATION_REQUIRED`, follow [the validation steps](acme-owner-upgrade.md#refresh-domain-proof)
  and retry the original operation. An already signed activation can be
  retried without refreshing proof. Reading, retiring a binding and
  revoking the registration require no new challenge.
- Manage TLSA independently. The RA never updates or removes an operator's
  TLSA records. Coordinate DANE overlap with certificate rotation and DNS TTLs.
  Renewals preserve the other signed DNS and metadata attestations.

## Rotate URI-only caller certificates

The built-in v0.2.1 private issuer put the ANS URI alone in the caller
certificate. The migration preserves those bindings and signed history.
Complete the following steps on the same registration before requiring a
DNS SAN for peer authentication.

1. As the owner, list `GET /v2/ans/agents/{agentId}/certificates/identity`.
   Save each `certificatePEM` as a separate file. Check the SANs and record
   the SHA-256 digest of the leaf for retirement.

   ```sh
   openssl x509 -in caller.pem -noout -ext subjectAltName
   openssl x509 -in caller.pem -outform DER | openssl dgst -sha256
   ```

2. For each caller missing a DNS SAN covering the host, [refresh domain
   proof](acme-owner-upgrade.md#refresh-domain-proof) if needed. Send
   `POST` to the same collection with `csrPEM` or `identityCertificatePEM`
   under the [admission policy](../../README.md#certificate-admission).
   For issuance, match the returned `csrId` to the new certificate in
   the list. Check its DNS SAN and any ANS URI.
3. A `202` acknowledges the request. Wait for a fresh signed TL status
   token to list the replacement and the still-valid old fingerprint
   in `validIdentityCerts` (CBOR key 6). Switch the caller and test
   authentication with the new key.
4. Send `DELETE /v2/ans/agents/{agentId}/certificates/identity/{fingerprint}`
   with the old digest as 64 lowercase hex digits without a prefix.
   After `202`, verify a fresh token lists the replacement and omits the
   retired leaf. Earlier tokens retain their own expiration times.

See [revocation delivery](revocation-delivery.md) for reconciliation,
delivery alerts and retry procedures, and [TL acceptance](tl-feedback-contract.md)
for snapshot and status selection.

# TL lifecycle acceptance and recovery boundaries

The [TL API](../../spec/api-spec-tl-v2.yaml) accepts signed V1, V2 and V3
agent events. The original route, body and signature identify a retry.
An authenticated, already sealed event returns its original log ID even
after the registration moves to V3. New V1/V2 events then conflict.
Verified Identity events use their own route and retain the V2 format.

A registration ID keeps its host and assigned name. An enrolled V3
producer can take over from another instance. Keep the TL's enrollment
authority within the intended operator trust boundary. Legacy submissions
retain the original producer check. Versioned names remain assigned.
A versionless name can pass to a new registration ID only after
revocation of its previous public holder.

State and timestamp conflicts return `409 AGENT_STATE_CONFLICT` or
`409 STALE_AGENT_EVENT`. Structural and signature checks return 422.
A `422 INVALID_EVENT` with `details.unsealedEventHash` identifies a
rejected snapshot by the lowercase SHA-256 digest of the canonical inner
event. The TL returns it only after verifying the producer, checking the
recovered log for a prior seal and rejecting the snapshot before append.
The RA checks that digest against its signed event. Any other rejection
leaves the delivery unresolved. See [rejected renewals](revocation-delivery.md#rejected-renewals).

Revocation is terminal and takes precedence over clock ordering.
Deprecation survives renewal. A successful replacement can restore
eligibility after expiry on the same registration ID.

## Selecting current evidence

The badge and signed status token use the same eligible snapshot.
An incomplete or unsuccessful legacy renewal stays in the audit trail
with its own inclusion proof. It cannot replace earlier eligible
evidence. Every new V3 renewal includes `renewalStatus: SUCCESS` and
both certificate arrays. Explicitly retiring the last server binding
makes the registration immediately expired. An empty identity array
authorizes no caller credentials.

The last expiry in each nonempty role sets its deadline. The earliest
role deadline bounds the snapshot. Each certificate is usable through
its own `notAfter` instant. A token includes only current fingerprints
and cannot outlive the snapshot or any included leaf. Revoked and
expired registrations return HTTP 410 with `Cache-Control: no-store`.

Recovery preserves every raw leaf, including duplicates. A
checkpoint-bounded read considers only leaves within that checkpoint.

The V0 schema endpoint provides historical schema lookup. This implementation
has no V0 ingest/writer codec or supported V0 tile-import workflow. V0 data from
another implementation must not be copied into its tile directory: its outer
leaf encoding, signer topology, and read semantics require a separately
validated migration. Unknown leaf schemas fail recovery/readiness closed and
are never silently skipped or re-signed. Recovery supports V1, V2 and V3 agent
leaves and Verified Identity leaves produced by this implementation.

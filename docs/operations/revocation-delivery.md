# Revocation delivery and pending-work cancellation

A successful revoke commits local state and a durable delivery intent.
Check the TL for the sealed revocation. A management response alone
cannot free an activated versionless name. The RA releases it only
after the TL acknowledges the revocation. Versioned names stay reserved.

Revocation cancels pending renewal and CSR work and prevents delivery
of queued modifications. An imported certificate is never revoked at
its issuer. The RA also preserves a leaf still bound to another role
or registration. `409 CERTIFICATES_CHANGED` asks the client to retry
when an identity rotation committed during a CA call. Repeating a
completed revoke produces no extra event.

An owner cannot cancel a request still awaiting its initial challenge.
Once cancellation is permitted, a request with no activation submission
can end locally. For an uncertain submission the RA holds the name,
checks the TL badge for the original registration and producer signature,
and queues one signed revocation if activation sealed. It never resubmits
a cancelled activation. A missing badge cannot rule out an outstanding
append. Investigate persistent `cancelled activation is still unconfirmed`
warnings with the TL operator. Preserve the journal and producer keys
until the outcome is established.

Workers select eligible events, then acquire a one-minute durable claim before
a bounded 30-second send. Unique tokens fence stale acknowledgements. Crashed
workers' claims expire; retries replay the original bytes and signature. A
request already in flight may reach the TL after cancellation, so TL terminal
state remains the final safety boundary. If it arrives first, revocation follows;
if revocation arrives first, the modification is rejected.

A parked change holds later modifications for that registration until delivery
resumes. Other registrations continue normally. Revocation bypasses pending
and parked changes and never automatically dead-letters. Malformed rows
are parked immediately. Other modifications are parked after five consecutive
permanent rejections. Transient errors reset that count. Alert on parked
rows and the oldest pending row independently of service readiness.

## Rejected renewals

A retry always uses the stored `payload_json`. An enrollment error, a lost
acknowledgement or a generic HTTP 422 cannot authorize a new signature.
When the TL [confirms that the signed renewal never sealed](tl-feedback-contract.md),
the RA can correct a successful V1 or V2 renewal that is still the last
change on an active or deprecated registration. In one transaction it
cancels the original delivery, preserves its signed bytes for audit and
queues a new V3 event using the committed bindings and previous evidence.

Check `last_error` and producer enrollment before retrying a parked row.
For `DOMAIN_VALIDATION_REQUIRED`, have the owner [refresh domain proof](acme-owner-upgrade.md#refresh-domain-proof)
first. If a later change already exists, reconcile the sequence with the TL
operator before accepting more changes. Never alter signed payloads or
bypass earlier undelivered rows.

To retry a repaired row during a maintenance window, stop the workers
and reset only the reviewed row using the following guard.

```sql
UPDATE outbox_events
SET dead_at_ms = NULL, permanent_attempts = 0, next_attempt_at_ms = 0,
    claim_token = NULL, claimed_until_ms = NULL
WHERE id = :reviewed_row_id AND dead_at_ms IS NOT NULL
  AND cancelled_at_ms IS NULL AND sent_at_ms IS NULL
  AND EXISTS (SELECT 1 FROM agent_registrations a
              WHERE a.agent_id = outbox_events.agent_id AND a.status IN ('ACTIVE','DEPRECATED'));
```

Keep cancelled rows for audit and never requeue them. Only a TL acknowledgement
provides a receipt log ID. Never mark a row sent manually.

Claims coordinate processes that share the same transactional database. The
provided SQLite adapter remains a single-host deployment; copying a database
per pod or placing SQLite WAL on an unsupported network filesystem does not
create a distributed RA. A future multi-host store must preserve atomic
cancellation, claim comparison, and state checks at the database boundary.

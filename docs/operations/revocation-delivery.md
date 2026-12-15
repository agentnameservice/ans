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
and parked changes and never automatically dead-letters.
Malformed modifications are parked immediately; other modifications are parked
after five consecutive permanent rejections. Transient errors reset that count.
ERROR logs identify parked rows; backlog WARN logs report pending/dead counts
and the oldest pending creation time. Alert on these independently of readiness.

Investigate a dead row's `last_error`, schema lane and TL producer trust before
repairing it. Preserve `payload_json`: changing or re-signing it breaks replay.
To retry a repaired nonterminal agent's dead row during an operator maintenance
window, stop workers and reset only that row, guarded against revocation:

```sql
UPDATE outbox_events
SET dead_at_ms = NULL, permanent_attempts = 0, next_attempt_at_ms = 0,
    claim_token = NULL, claimed_until_ms = NULL
WHERE id = :reviewed_row_id AND dead_at_ms IS NOT NULL
  AND cancelled_at_ms IS NULL AND sent_at_ms IS NULL
  AND EXISTS (SELECT 1 FROM agent_registrations a
              WHERE a.agent_id = outbox_events.agent_id AND a.status IN ('ACTIVE','DEPRECATED'));
```

Cancelled rows are retained as audit evidence and must not be requeued. Never
mark a row sent manually; only a TL acknowledgement provides its receipt log ID.

Claims coordinate processes that share the same transactional database. The
provided SQLite adapter remains a single-host deployment; copying a database
per pod or placing SQLite WAL on an unsupported network filesystem does not
create a distributed RA. A future multi-host store must preserve atomic
cancellation, claim comparison, and state checks at the database boundary.

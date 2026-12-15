# TL recovery and activation replay upgrade

## Activation retries

`activation_seals` retains the original event version, canonical producer
event and signature before synchronous submission. A retry of `verify-dns`
uses those exact bytes and their original TL route, even if the management
client, signer or DNS observations change. ACTIVE requires confirmation.
Include this table in backups with the ordinary outbox.

## TL migration, recovery, and readiness

Migration 007 rebuilds the event index to admit V3 alongside legacy
entries. It preserves raw signed leaves, duplicate hashes, log IDs,
indices and cursor positions. Receipts, checkpoints and producer keys
stay in place. Allow disk space for both indexes and SQLite journal/WAL
overhead. Follow the [staged cutover](deployment-fix-upgrade.md#cutover).

Recovery runs before the listener opens. Large logs can exceed the example
Compose healthcheck startup allowance; increase `start_period` and deployment
startup deadlines for the log size and storage performance. Wait for readiness
before routing traffic. The process logs recovery start, completion/failure,
restored-leaf count, and duration.

"Index extends beyond the integrated log" means the SQLite mirror refers to
leaves unavailable in this tile snapshot. Restore a consistent backup or
investigate the storage mismatch. Do not truncate signed history to make the
sizes match.

Healthy current-state reads share a read lock. Signing does not fence readers;
a submitted append does, until its outcome and mirror write are known. A caller
timeout does not cancel a potentially committed leaf. The single writer keeps
that operation fenced until completion, and runtime readiness returns 503 when
it cannot inspect a healthy index within its deadline. This deliberately
preserves fail-closed status behavior during an uncertain append.

Malformed supplied certificate-expiry timestamps are rejected at ingest.
Historical malformed evidence fails consistently when serving badges/status
rather than falling back to ACTIVE for one endpoint and erroring in another.
Absent dates in legacy records remain supported.

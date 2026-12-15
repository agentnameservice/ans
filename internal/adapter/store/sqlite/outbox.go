package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// OutboxEvent represents a row from the outbox_events table.
// It is not a port type (the outbox is an internal adapter concept)
// but it is used by the RA→TL client worker.
//
// SchemaVersion names the envelope schema the RA serialized the
// inner-event payload for ("V1", "V2" or "V3"). The worker uses it to
// route to the matching TL ingest lane. Both the column and this
// field were added together (migration 003) so the worker never
// sees an empty value.
type OutboxEvent struct {
	ID                int64
	EventType         string
	AgentID           string
	SchemaVersion     string
	PayloadJSON       []byte
	Attempts          int
	PermanentAttempts int
	ClaimToken        string
	LastError         string
	NextAttemptAt     time.Time
	SentAt            time.Time
	CreatedAt         time.Time
}

// OutboxStore manages the outbox_events table used for durable RA→TL
// delivery.
type OutboxStore struct{ db *DB }

// NewOutboxStore returns a new OutboxStore.
func NewOutboxStore(db *DB) *OutboxStore { return &OutboxStore{db: db} }

// Enqueue appends a new outbox event. When the caller wraps this
// call inside `port.UnitOfWork.Run`, the row is written through the
// active transaction (via the context-threaded tx in `extx`) and
// commits or rolls back atomically with whatever domain-state writes
// preceded it — that's how we guarantee at-least-once delivery
// without a dual-write window.
//
// schemaVersion must be "V1" or "V2"; the worker reads this value to
// pick the matching TL ingest lane. An empty value is rejected.
// Identity events do NOT ride the outbox — they seal synchronously
// (design §5.6.1: seal-before-success), so there is no "IDENTITY"
// lane here.
func (s *OutboxStore) Enqueue(
	ctx context.Context,
	eventType, agentID, schemaVersion string,
	payload []byte,
	earliestAttempt time.Time,
) (int64, error) {
	if len(payload) == 0 {
		return 0, errors.New("sqlite/outbox: payload is empty")
	}
	switch schemaVersion {
	case "V1", "V2", "V3":
	default:
		return 0, fmt.Errorf("sqlite/outbox: invalid schemaVersion %q (want V1, V2 or V3)", schemaVersion)
	}
	const q = `
        INSERT INTO outbox_events(event_type, agent_id, schema_version, payload_json,
            next_attempt_at_ms, created_at_ms)
        VALUES (?, ?, ?, ?, ?, ?)`
	now := time.Now().UnixMilli()
	res, err := s.db.extx(ctx).ExecContext(ctx, q, eventType, agentID, schemaVersion, string(payload),
		earliestAttempt.UnixMilli(), now)
	if err != nil {
		return 0, mapSQLErr(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, nil
}

// RecordSealed inserts an outbox row that is ALREADY delivered: both
// sent_at_ms and log_id are set at insert time, so the row is never
// visible to Claim (which selects `sent_at_ms IS NULL`) and the worker
// never re-sends it. It exists for events sealed INLINE
// (seal-before-success — agent activation): the TL has already acked the
// append and returned logId, but the agent-events feed is a read model
// over delivered outbox rows (`sent_at_ms IS NOT NULL AND log_id IS NOT
// NULL`, migration 006), so without this row an inline-sealed event
// would never surface on GET /v1/agents/events and the Finder would
// never discover the agent. Called inside the activation transaction so
// feed visibility commits atomically with the ACTIVE status.
func (s *OutboxStore) RecordSealed(
	ctx context.Context,
	eventType, agentID, schemaVersion string,
	payload []byte,
	logID string,
) (int64, error) {
	if len(payload) == 0 {
		return 0, errors.New("sqlite/outbox: payload is empty")
	}
	if logID == "" {
		return 0, errors.New("sqlite/outbox: logID is empty — a sealed row must carry the TL ack's logId")
	}
	switch schemaVersion {
	case "V1", "V2", "V3":
	default:
		return 0, fmt.Errorf("sqlite/outbox: invalid schemaVersion %q (want V1, V2 or V3)", schemaVersion)
	}
	const q = `
        INSERT INTO outbox_events(event_type, agent_id, schema_version, payload_json,
            next_attempt_at_ms, created_at_ms, sent_at_ms, log_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	now := time.Now().UnixMilli()
	res, err := s.db.extx(ctx).ExecContext(ctx, q, eventType, agentID, schemaVersion, string(payload),
		now, now, now, logID)
	if err != nil {
		return 0, mapSQLErr(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, nil
}

// Ready lists eligible rows without reserving them. Workers must Acquire each
// row immediately before sending. Revocations bypass earlier modifications;
// ordinary events retain per-agent ordering across retries and active claims.
func (s *OutboxStore) Ready(ctx context.Context, batchSize int) ([]OutboxEvent, error) {
	if batchSize <= 0 {
		batchSize = 10
	}
	const q = `
        SELECT id, event_type, agent_id, schema_version, payload_json, attempts, permanent_attempts,
               COALESCE(last_error, '') AS last_error,
               next_attempt_at_ms, created_at_ms
        FROM outbox_events AS candidate
        WHERE sent_at_ms IS NULL AND dead_at_ms IS NULL AND cancelled_at_ms IS NULL
          AND next_attempt_at_ms <= ? AND COALESCE(claimed_until_ms, 0) <= ?
          AND (candidate.event_type = 'AGENT_REVOKED' OR NOT EXISTS (
              SELECT 1 FROM outbox_events AS earlier
              WHERE earlier.agent_id = candidate.agent_id
                AND earlier.id < candidate.id
                AND earlier.sent_at_ms IS NULL
                AND earlier.dead_at_ms IS NULL AND earlier.cancelled_at_ms IS NULL
          ))
        ORDER BY (event_type = 'AGENT_REVOKED') DESC, id ASC
        LIMIT ?`
	rows, err := s.db.db.QueryContext(ctx, q, time.Now().UnixMilli(), time.Now().UnixMilli(), batchSize)
	if err != nil {
		return nil, mapSQLErr(err)
	}
	defer rows.Close()

	var out []OutboxEvent
	for rows.Next() {
		var e OutboxEvent
		var nextMs, createdMs int64
		var payload string
		if err := rows.Scan(&e.ID, &e.EventType, &e.AgentID, &e.SchemaVersion, &payload, &e.Attempts, &e.PermanentAttempts,
			&e.LastError, &nextMs, &createdMs); err != nil {
			return nil, err
		}
		e.PayloadJSON = []byte(payload)
		e.NextAttemptAt = msToTime(nextMs)
		e.CreatedAt = msToTime(createdMs)
		out = append(out, e)
	}
	return out, rows.Err()
}

// MarkSent records that the event was successfully delivered, writing
// the TL-assigned logId and the send timestamp in a single UPDATE so a
// row never appears delivered without its logId. The agent-events feed
// gates on both columns being non-NULL, so this atomicity is what makes
// "row is in the feed" imply "row has a resolvable receipt".
//
// logID is the value the TL echoed in its ingest response
// (AppendResult.LogID). It is also echoed on idempotent duplicate
// retries, so a re-delivered row records the same logId.
func (s *OutboxStore) MarkSent(ctx context.Context, id int64, token, logID string) error {
	res, err := s.db.db.ExecContext(ctx,
		`UPDATE outbox_events SET sent_at_ms = ?, log_id = ?, claim_token = NULL, claimed_until_ms = NULL
         WHERE id = ? AND COALESCE(claim_token, '') = ? AND sent_at_ms IS NULL
           AND dead_at_ms IS NULL AND cancelled_at_ms IS NULL`,
		time.Now().UnixMilli(), logID, id, token)
	return claimResult(res, err)
}

// MarkFailed bumps the attempt counter and schedules the next retry
// using exponential backoff capped at maxDelay.
func (s *OutboxStore) MarkFailed(ctx context.Context, id int64, token string, attempts int, lastError string, maxDelay time.Duration, permanent bool) error {
	// base 1s, doubles each attempt, capped.
	delay := time.Duration(1<<minInt(attempts, 10)) * time.Second
	if delay > maxDelay {
		delay = maxDelay
	}
	next := time.Now().Add(delay)
	const q = `
        UPDATE outbox_events SET
            attempts = ?, last_error = ?, next_attempt_at_ms = ?,
            permanent_attempts = CASE WHEN ? THEN permanent_attempts + 1 ELSE 0 END,
            claim_token = NULL, claimed_until_ms = NULL
        WHERE id = ? AND COALESCE(claim_token, '') = ? AND sent_at_ms IS NULL
          AND dead_at_ms IS NULL AND cancelled_at_ms IS NULL`
	res, err := s.db.db.ExecContext(ctx, q, attempts, lastError, next.UnixMilli(), permanent, id, token)
	return claimResult(res, err)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// Acquire conditionally reserves a ready row. A crashed worker loses ownership
// after lease; completion uses the unique token so stale workers cannot ack a
// reclaimed or cancelled row. The caller bounds its HTTP attempt below lease.
func (s *OutboxStore) Acquire(ctx context.Context, id int64, attempts int, token string, lease time.Duration) (bool, error) {
	if token == "" || lease <= 0 {
		return false, errors.New("sqlite/outbox: invalid claim")
	}
	now := time.Now()
	res, err := s.db.db.ExecContext(ctx, `UPDATE outbox_events SET claim_token = ?, claimed_until_ms = ?
 WHERE id = ? AND attempts = ? AND sent_at_ms IS NULL AND dead_at_ms IS NULL AND cancelled_at_ms IS NULL
   AND next_attempt_at_ms <= ? AND COALESCE(claimed_until_ms, 0) <= ?
   AND (event_type = 'AGENT_REVOKED' OR NOT EXISTS (
       SELECT 1 FROM outbox_events earlier WHERE earlier.agent_id = outbox_events.agent_id
       AND earlier.id < outbox_events.id AND earlier.sent_at_ms IS NULL
       AND earlier.dead_at_ms IS NULL AND earlier.cancelled_at_ms IS NULL))`,
		token, now.Add(lease).UnixMilli(), id, attempts, now.UnixMilli(), now.UnixMilli())
	if err != nil {
		return false, mapSQLErr(err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// CancelPending participates in the revocation transaction. Signed bytes remain
// available for audit, but pending modifications and their claims are fenced out.
func (s *OutboxStore) CancelPending(ctx context.Context, agentID string) error {
	_, err := s.db.extx(ctx).ExecContext(ctx, `UPDATE outbox_events
 SET cancelled_at_ms = ?, last_error = 'superseded by agent revocation',
     claim_token = NULL, claimed_until_ms = NULL
 WHERE agent_id = ? AND event_type != 'AGENT_REVOKED' AND sent_at_ms IS NULL
   AND cancelled_at_ms IS NULL`, time.Now().UnixMilli(), agentID)
	return mapSQLErr(err)
}

// MarkDead parks an undeliverable modification without blocking later snapshots.
// Revocation is deliberately excluded: it must remain deliverable indefinitely.
func (s *OutboxStore) MarkDead(ctx context.Context, id int64, token, reason string) error {
	res, err := s.db.db.ExecContext(ctx, `UPDATE outbox_events SET dead_at_ms = ?,
 last_error = ?, attempts = attempts + 1, claim_token = NULL, claimed_until_ms = NULL
 WHERE id = ? AND COALESCE(claim_token, '') = ? AND event_type != 'AGENT_REVOKED'
 AND sent_at_ms IS NULL AND dead_at_ms IS NULL AND cancelled_at_ms IS NULL`, time.Now().UnixMilli(), reason, id, token)
	return claimResult(res, err)
}

func claimResult(res sql.Result, err error) error {
	if err != nil {
		return mapSQLErr(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("sqlite/outbox: delivery claim lost or row terminal")
	}
	return nil
}

// Backlog describes pending delivery and parked rows for operator monitoring.
type Backlog struct {
	Pending  int   `db:"pending"`
	Dead     int   `db:"dead"`
	OldestMS int64 `db:"oldest_ms"`
}

func (s *OutboxStore) Backlog(ctx context.Context) (Backlog, error) {
	var b Backlog
	err := s.db.db.GetContext(ctx, &b, `SELECT
 COALESCE(SUM(dead_at_ms IS NULL), 0) AS pending,
 COALESCE(SUM(dead_at_ms IS NOT NULL), 0) AS dead,
 COALESCE(MIN(CASE WHEN dead_at_ms IS NULL THEN created_at_ms END), 0) AS oldest_ms
 FROM outbox_events WHERE sent_at_ms IS NULL AND cancelled_at_ms IS NULL`)
	return b, mapSQLErr(err)
}

// LatestAgentSnapshot includes accepted changes waiting for delivery. The
// outbox publishes them in commit order, so each new snapshot follows these facts.
func (s *OutboxStore) LatestAgentSnapshot(ctx context.Context, agentID string) (string, []byte, error) {
	var row struct {
		Lane    string `db:"schema_version"`
		Payload []byte `db:"payload_json"`
	}
	err := s.db.extx(ctx).GetContext(ctx, &row, `SELECT schema_version,payload_json FROM outbox_events
		WHERE agent_id=? AND cancelled_at_ms IS NULL AND dead_at_ms IS NULL
		  AND (event_type IN ('AGENT_REGISTERED','AGENT_UPDATED','AGENT_DEPRECATED')
		       OR (event_type='AGENT_RENEWED' AND json_extract(payload_json,'$.innerEventCanonical.renewalStatus')='SUCCESS'))
		ORDER BY id DESC LIMIT 1`, agentID)
	if errors.Is(err, sql.ErrNoRows) {
		return s.LoadActivationSeal(ctx, agentID)
	}
	return row.Lane, row.Payload, err
}

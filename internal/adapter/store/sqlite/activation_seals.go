package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/agentnameservice/ans/internal/domain"
)

// LoadActivationSeal retrieves the original lane and signed payload, if prepared.
func (s *OutboxStore) LoadActivationSeal(ctx context.Context, agentID string) (string, []byte, error) {
	var row struct {
		Lane    string `db:"schema_version"`
		Payload string `db:"payload_json"`
	}
	err := s.db.extx(ctx).GetContext(ctx, &row,
		`SELECT schema_version, payload_json FROM activation_seals WHERE agent_id = ?`, agentID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, mapSQLErr(err)
	}
	return row.Lane, []byte(row.Payload), nil
}

// PrepareActivationSeal chooses the first signed payload and starts one
// submission. The status guard applies to retries as well as the first send.
func (s *OutboxStore) PrepareActivationSeal(ctx context.Context, agentID, lane string, payload []byte) (string, []byte, error) {
	var attempt struct {
		Lane    string `db:"schema_version"`
		Payload string `db:"payload_json"`
	}
	err := s.db.extx(ctx).GetContext(ctx, &attempt,
		`INSERT INTO activation_seals (agent_id, schema_version, payload_json, created_at_ms)
         SELECT ?, ?, ?, ? WHERE EXISTS (
             SELECT 1 FROM agent_registrations WHERE agent_id = ? AND status = 'PENDING_DNS'
         ) ON CONFLICT(agent_id) DO UPDATE SET unconfirmed_attempts = unconfirmed_attempts + 1
         RETURNING schema_version, payload_json`, agentID, lane, string(payload), time.Now().UnixMilli(), agentID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, domain.NewConflictError("AGENT_STATE_CONFLICT", "registration is no longer pending activation")
	}
	if err != nil {
		return "", nil, mapSQLErr(err)
	}
	return attempt.Lane, []byte(attempt.Payload), nil
}

// RejectActivationAttempt accounts only for explicit, pre-append rejections.
// Lost responses remain unresolved even if a subsequent attempt is rejected.
func (s *OutboxStore) RejectActivationAttempt(ctx context.Context, agentID string) error {
	_, err := s.db.extx(ctx).ExecContext(ctx, `UPDATE activation_seals
	    SET unconfirmed_attempts = unconfirmed_attempts - 1 WHERE agent_id = ?`, agentID)
	return mapSQLErr(err)
}

// NextCancelledActivation leases the oldest due check. A missing badge only
// delays the next read. It cannot release the registration's name.
func (s *OutboxStore) NextCancelledActivation(ctx context.Context, now time.Time) (string, string, error) {
	var row struct {
		AgentID   string `db:"agent_id"`
		Signature string `db:"signature"`
	}
	err := s.db.extx(ctx).GetContext(ctx, &row, `UPDATE activation_seals SET next_check_at_ms = ?
		WHERE agent_id = (SELECT agent_id FROM activation_seals WHERE next_check_at_ms <= ?
			ORDER BY next_check_at_ms,agent_id LIMIT 1)
		RETURNING agent_id, json_extract(payload_json, '$.producerSignature') AS signature`,
		now.Add(time.Minute).UnixMilli(), now.UnixMilli())
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return row.AgentID, row.Signature, err
}

// ResolveCancelledActivation participates in the revocation enqueue transaction.
func (s *OutboxStore) ResolveCancelledActivation(ctx context.Context, agentID string) (bool, error) {
	res, err := s.db.extx(ctx).ExecContext(ctx, `UPDATE activation_seals SET next_check_at_ms = NULL
		WHERE agent_id = ? AND next_check_at_ms IS NOT NULL`, agentID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

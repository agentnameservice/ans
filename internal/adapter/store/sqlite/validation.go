package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/agentnameservice/ans/internal/domain"
)

// SaveDomainValidation fixes the verification time on the first successful
// check. Repeating that check or retrying issuance cannot extend its deadline.
func (s *AgentStore) SaveDomainValidation(ctx context.Context, v *domain.HostValidation) error {
	const query = `INSERT INTO domain_validations
		(validation_id, owner_id, agent_id, domain, method, token, expires_at_ms, validated_at_ms, reusable_until_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(validation_id) DO UPDATE SET
			validated_at_ms = excluded.validated_at_ms, reusable_until_ms = excluded.reusable_until_ms
		WHERE validated_at_ms IS NULL AND invalidated_at_ms IS NULL AND excluded.validated_at_ms < expires_at_ms
		  AND owner_id = excluded.owner_id AND agent_id = excluded.agent_id
		  AND domain = excluded.domain AND method = excluded.method AND token = excluded.token`
	_, err := s.db.extx(ctx).ExecContext(ctx, query, v.ID, v.OwnerID, v.AgentID, v.Domain, v.Challenge.Type,
		v.Challenge.Token, v.ExpiresAt.UnixMilli(), nullableMs(v.ValidatedAt), nullableMs(v.ReusableUntil))
	return mapSQLErr(err)
}

type validationRow struct {
	ID          string               `db:"validation_id"`
	OwnerID     string               `db:"owner_id"`
	AgentID     string               `db:"agent_id"`
	Domain      string               `db:"domain"`
	Method      domain.ChallengeType `db:"method"`
	Token       string               `db:"token"`
	Expires     int64                `db:"expires_at_ms"`
	Validated   sql.NullInt64        `db:"validated_at_ms"`
	Until       sql.NullInt64        `db:"reusable_until_ms"`
	Invalidated sql.NullInt64        `db:"invalidated_at_ms"`
}

func (r validationRow) toDomain() *domain.HostValidation {
	v := &domain.HostValidation{ID: r.ID, OwnerID: r.OwnerID, AgentID: r.AgentID, Domain: r.Domain,
		Challenge: domain.Challenge{Type: r.Method, Token: r.Token}, ExpiresAt: msToTime(r.Expires), Invalidated: r.Invalidated.Valid}
	if r.Validated.Valid {
		v.ValidatedAt, v.ReusableUntil = msToTime(r.Validated.Int64), msToTime(r.Until.Int64)
	}
	return v
}

func (s *AgentStore) FindDomainValidation(ctx context.Context, ownerID, agentID, id string) (*domain.HostValidation, error) {
	var row validationRow
	err := s.db.extx(ctx).GetContext(ctx, &row, `SELECT * FROM domain_validations
		WHERE owner_id=? AND agent_id=? AND validation_id=?`, ownerID, agentID, id)
	if err != nil {
		return nil, mapSQLErr(err)
	}
	return row.toDomain(), nil
}

// FindDomainProof prefers a currently usable proof and otherwise returns the
// latest result so the owner can inspect its deadline. DNS scope ends at a label.
func (s *AgentStore) FindDomainProof(ctx context.Context, ownerID, host string, now time.Time) (*domain.HostValidation, error) {
	// Filter by the current suffix before ranking proofs. A previously
	// verified ancestor must not displace a narrower, eligible scope.
	suffix, _ := publicsuffix.PublicSuffix(host)
	var row validationRow
	const query = `SELECT * FROM domain_validations
		WHERE owner_id=? AND validated_at_ms IS NOT NULL AND length(domain) > ?
		  AND (domain=? OR (method='DNS_01' AND substr(?, -length(domain)-1) = '.' || domain))
		ORDER BY (invalidated_at_ms IS NULL AND validated_at_ms <= ? AND reusable_until_ms > ?) DESC,
			validated_at_ms DESC, rowid DESC LIMIT 1`
	err := s.db.extx(ctx).GetContext(ctx, &row, query, ownerID, len(suffix), host, host, now.UnixMilli(), now.UnixMilli())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil //nolint:nilnil // Registrations without proof have no validation detail.
	}
	if err != nil {
		return nil, err
	}
	return row.toDomain(), nil
}

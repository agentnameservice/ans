package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/tl/event"
)

// enqueueCertificateRenewal runs in the transaction that changes the bindings.
// Preserving the preceding signed attestations avoids inventing DNS or metadata
// evidence when a resolver is unavailable or records have changed.
func (s *RegistrationService) enqueueCertificateRenewal(ctx context.Context, reg *domain.AgentRegistration, retirement bool) error {
	if s.outbox == nil || s.signer == nil {
		return domain.NewInternalError("RENEWAL_PUBLICATION_UNAVAILABLE", "renewal requires a signer and durable outbox", errors.New("renewal publication is not configured"))
	}
	lane, raw, err := s.outbox.LatestAgentSnapshot(ctx, reg.AgentID)
	if err != nil {
		return err
	}
	var payload OutboxPayload
	if len(raw) == 0 || json.Unmarshal(raw, &payload) != nil {
		return domain.NewConflictError("SNAPSHOT_REQUIRED", "previous signed registration evidence is unavailable")
	}
	prior, err := event.DecodeAgentEvent(lane, payload.InnerEventCanonical)
	if err != nil || prior.Attestations == nil || prior.AnsID != reg.AgentID || prior.AnsName != reg.AnsName.String() {
		return domain.NewConflictError("SNAPSHOT_REQUIRED", "previous attestations cannot be established")
	}
	now := s.clock()
	inner, err := s.buildAgentSnapshot(ctx, reg, nil, nil, prior.Attestations, now)
	if err != nil {
		return err
	}
	inner.EventType = event.TypeAgentRenewed
	inner.RenewalStatus = "SUCCESS"
	previous := prior.Attestations
	if retirement {
		inner.Attestations.DomainValidation = previous.DomainValidation
	}
	if err := inner.ValidateV3(previous); err != nil {
		return domain.NewConflictError("INVALID_CERTIFICATE_SNAPSHOT", err.Error())
	}
	return s.enqueueTLEvent(ctx, string(inner.EventType), reg, inner, now)
}

// CorrectRejectedRenewal publishes an already committed certificate change
// only after the TL confirms the original submission never sealed.
func (s *RegistrationService) CorrectRejectedRenewal(ctx context.Context, agentID string, id int64, token string) error {
	return s.uow.Run(ctx, func(tx context.Context) error {
		if err := s.outbox.CancelRejectedRenewal(tx, agentID, id, token); err != nil {
			return fmt.Errorf("only the latest claimed legacy renewal can be corrected: %w", err)
		}
		reg, err := s.agents.FindByAgentID(tx, agentID)
		if err != nil {
			return err
		}
		if !reg.Status.IsActivated() {
			return domain.NewConflictError("AGENT_STATE_CONFLICT", "renewal no longer applies")
		}
		if err := s.requireProof(tx, reg); err != nil {
			return err
		}
		return s.enqueueCertificateRenewal(tx, reg, false)
	})
}

// Preserve the published classification. An expired overlap leaf superseded in
// an earlier snapshot must not reappear when its replacement is retired.
func carryCertificateFacts(current, previous []event.CertificateInfo, now time.Time) []event.CertificateInfo {
	prior := make(map[string]event.CertificateInfo, len(previous))
	for _, c := range previous {
		prior[c.Fingerprint] = c
	}
	out := current[:0]
	for _, c := range current {
		if old, ok := prior[c.Fingerprint]; ok {
			c.CertType = old.CertType
			c.SharedKey = old.SharedKey
			c.IssuerRevocationStatus = old.IssuerRevocationStatus
		} else if end, err := time.Parse(time.RFC3339, c.NotAfter); err == nil && now.After(end) {
			continue
		}
		out = append(out, c)
	}
	return out
}

// attestedIdentityCerts keeps every usable overlap certificate. If the family
// has lapsed, its last-expiring certificate remains as evidence of that lapse;
// renewing the other family must not turn it into an optional, absent family.
func attestedIdentityCerts(certs []*domain.StoredCertificate, now time.Time) []*domain.StoredCertificate {
	valid := make([]*domain.StoredCertificate, 0, len(certs))
	var lastExpired *domain.StoredCertificate
	for _, c := range certs {
		if c == nil || c.Status != domain.CertStatusValid || now.Before(c.IssueTimestamp) || c.ExpirationTimestamp.IsZero() {
			continue
		}
		if !now.After(c.ExpirationTimestamp) {
			valid = append(valid, c)
		} else if lastExpired == nil || c.ExpirationTimestamp.After(lastExpired.ExpirationTimestamp) {
			lastExpired = c
		}
	}
	if len(valid) == 0 && lastExpired != nil {
		return []*domain.StoredCertificate{lastExpired}
	}
	return valid
}

func (s *RegistrationService) attestedServerCerts(ctx context.Context, agentID string, now time.Time) ([]*domain.ByocServerCertificate, error) {
	certs, err := s.byoc.FindByAgentID(ctx, agentID)
	if err != nil {
		return nil, err
	}
	return serverCertsForAttestation(certs, now), nil
}

// serverCertsForAttestation applies the same lapse-evidence rule as the identity
// family. Only certificates committed after successful proof enter this store.
func serverCertsForAttestation(certs []*domain.ByocServerCertificate, now time.Time) []*domain.ByocServerCertificate {
	valid := make([]*domain.ByocServerCertificate, 0, len(certs))
	seen := make(map[string]bool, len(certs))
	var lastExpired *domain.ByocServerCertificate
	for _, c := range certs {
		if c == nil || now.Before(c.ValidFromTimestamp) || c.ValidToTimestamp.IsZero() || seen[c.Fingerprint] {
			continue
		}
		seen[c.Fingerprint] = true
		if !now.After(c.ValidToTimestamp) {
			valid = append(valid, c)
		} else if lastExpired == nil || c.ValidToTimestamp.After(lastExpired.ValidToTimestamp) {
			lastExpired = c
		}
	}
	if len(valid) == 0 && lastExpired != nil {
		return []*domain.ByocServerCertificate{lastExpired}
	}
	return valid
}

// Logging belongs outside the transaction so success means a committed change.
func (s *RegistrationService) logCertificateFailure(err error, agentID string, renewalID int64, lane, message string) {
	ev := s.logger.Error()
	if errors.Is(err, domain.ErrValidation) || errors.Is(err, domain.ErrInvalidState) || errors.Is(err, domain.ErrConflict) {
		ev = s.logger.Warn()
	}
	ev.Err(err).Str("agentId", agentID).Int64("renewalId", renewalID).Str("schemaVersion", lane).Msg(message)
}

package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/net/publicsuffix"

	"github.com/agentnameservice/ans/internal/domain"
)

const proofWindow = 30 * 24 * time.Hour

// DomainProof exposes the verification window without exposing a challenge token.
type DomainProof struct {
	Domain        string               `json:"domain"`
	Method        domain.ChallengeType `json:"method"`
	ValidatedAt   time.Time            `json:"validatedAt"`
	ReusableUntil time.Time            `json:"reusableUntil"`
	Reusable      bool                 `json:"reusable"`
}

func proofResult(v *domain.HostValidation, now time.Time) *DomainProof {
	if v == nil {
		return nil
	}
	return &DomainProof{Domain: v.Domain, Method: v.Challenge.Type, ValidatedAt: v.ValidatedAt,
		ReusableUntil: v.ReusableUntil, Reusable: v.Reusable(now)}
}

func proofRequired(agentID string) error {
	err := domain.NewConflictError("DOMAIN_VALIDATION_REQUIRED", "Verify domain control and retry the request.")
	err.Details = map[string]string{"validationUrl": "/v2/ans/agents/" + agentID + "/domain-validation"}
	return err
}

func (s *RegistrationService) requireProof(ctx context.Context, reg *domain.AgentRegistration) error {
	now := s.clock()
	v, err := s.agents.FindDomainProof(ctx, reg.OwnerID, reg.FQDN(), now)
	if err != nil {
		return err
	}
	if !v.Reusable(now) {
		return proofRequired(reg.AgentID)
	}
	reg.CertOrder.RecordVerifiedChallenge(v.Challenge.Type)
	return nil
}

func checkProofScope(host, target string, method domain.ChallengeType) error {
	if !method.IsValid() {
		return domain.NewValidationError("INVALID_VALIDATION_METHOD", "expected DNS_01 or HTTP_01")
	}
	_, err := publicsuffix.EffectiveTLDPlusOne(target)
	if err != nil || (host != target && (method != domain.ChallengeTypeDNS01 || !strings.HasSuffix(host, "."+target))) {
		return domain.NewValidationError("INVALID_VALIDATION_DOMAIN", "use the agent host or a non-public DNS ancestor for DNS_01")
	}
	return nil
}

func (s *RegistrationService) validationAgent(ctx context.Context, ownerID, agentID string) (*domain.AgentRegistration, error) {
	reg, err := s.agents.FindByAgentID(ctx, agentID)
	if err != nil {
		return nil, err
	}
	if reg.OwnerID != ownerID {
		return nil, domain.NewUnauthorizedError("AGENT_NOT_OWNED", "validation requires the registration owner")
	}
	if reg.Status.IsTerminal() {
		return nil, domain.NewConflictError("AGENT_STATE_CONFLICT", "registration is terminal")
	}
	return reg, nil
}

// StartDomainValidation creates a challenge independently of any certificate order.
func (s *RegistrationService) StartDomainValidation(ctx context.Context, ownerID, agentID, target string, method domain.ChallengeType) (*domain.HostValidation, error) {
	reg, err := s.validationAgent(ctx, ownerID, agentID)
	if err != nil {
		return nil, err
	}
	if target == "" {
		target = reg.FQDN()
	}
	target = strings.ToLower(target)
	if method == "" {
		method = domain.ChallengeTypeDNS01
	}
	if err := checkProofScope(reg.FQDN(), target, method); err != nil {
		return nil, err
	}
	token, _, err := generateChallengeTokens()
	if err != nil {
		return nil, err
	}
	v := &domain.HostValidation{ID: uuid.NewString(), OwnerID: ownerID, AgentID: agentID, Domain: target,
		Challenge: domain.Challenge{Type: method, Token: token}, ExpiresAt: s.clock().Add(registrationChallengeWindow).UTC().Truncate(time.Millisecond)}
	if err := s.agents.SaveDomainValidation(ctx, v); err != nil {
		return nil, err
	}
	return v, nil
}

// CompleteDomainValidation never executes a pending mutation, even for a registration awaiting verification.
func (s *RegistrationService) CompleteDomainValidation(ctx context.Context, ownerID, agentID, id string) (*DomainProof, error) {
	reg, err := s.validationAgent(ctx, ownerID, agentID)
	if err != nil {
		return nil, err
	}
	v, err := s.agents.FindDomainValidation(ctx, ownerID, agentID, id)
	if err != nil {
		return nil, err
	}
	if v.Challenge.Token == "" {
		return nil, domain.NewNotFoundError("VALIDATION_NOT_FOUND", "no independent challenge found")
	}
	if err := checkProofScope(reg.FQDN(), v.Domain, v.Challenge.Type); err != nil {
		return nil, err
	}
	if !v.ValidatedAt.IsZero() {
		return proofResult(v, s.clock()), nil
	}
	if v.Invalidated || !s.clock().Before(v.ExpiresAt) {
		return nil, domain.NewValidationError("ACME_CHALLENGE_EXPIRED", "challenge no longer valid")
	}
	ok, err := s.verifyChallengeArtifact(ctx, v.Domain, v.Challenge)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, domain.NewValidationError("ACME_CHALLENGE_MISSING", "challenge artifact not found")
	}
	err = s.uow.Run(ctx, func(tx context.Context) error {
		if _, err := s.validationAgent(tx, ownerID, agentID); err != nil {
			return err
		}
		if err := s.recordProof(tx, v); err != nil {
			return err
		}
		saved, err := s.agents.FindDomainValidation(tx, ownerID, agentID, id)
		if err != nil {
			return err
		}
		if saved.ValidatedAt.IsZero() {
			return domain.NewConflictError("VALIDATION_INVALIDATED", "challenge no longer valid")
		}
		v = saved
		return nil
	})
	if err != nil {
		return nil, err
	}
	return proofResult(v, s.clock()), nil
}

// Order checks use a stable identifier. Issuance retries cannot refresh the clock.
func (s *RegistrationService) recordProof(ctx context.Context, v *domain.HostValidation) error {
	now := s.clock().UTC().Truncate(time.Millisecond)
	if !now.Before(v.ExpiresAt) {
		return domain.NewValidationError("ACME_CHALLENGE_EXPIRED", "challenge expired during verification")
	}
	v.ValidatedAt = now
	v.ReusableUntil = now.Add(proofWindow)
	return s.agents.SaveDomainValidation(ctx, v)
}

// An issuer's challenge must be completed even when the account has ANS proof.
func (s *RegistrationService) verifyOrderProof(ctx context.Context, reg *domain.AgentRegistration, id, ref string, challenges []domain.Challenge, deadline time.Time) ([]domain.ChallengeType, error) {
	// An order can outlive a change to the public suffix list.
	if err := checkProofScope(reg.FQDN(), reg.FQDN(), domain.ChallengeTypeDNS01); err != nil {
		return nil, err
	}
	if len(challenges) == 0 {
		return nil, s.requireProof(ctx, reg)
	}
	if ref == "" {
		err := s.requireProof(ctx, reg)
		if !errors.Is(err, domain.ErrConflict) {
			return nil, err
		}
	}
	verified, err := s.verifyChallengeArtifacts(ctx, reg.FQDN(), challenges)
	if err != nil {
		return nil, fmt.Errorf("acme verify: %w", err)
	}
	if len(verified) == 0 {
		return nil, domain.NewValidationError("ACME_CHALLENGE_MISSING", "publish one DNS-01 or HTTP-01 challenge artifact")
	}
	v := &domain.HostValidation{
		ID: id, OwnerID: reg.OwnerID, AgentID: reg.AgentID, Domain: reg.FQDN(),
		Challenge: domain.Challenge{Type: verified[0]}, ExpiresAt: deadline,
	}
	if err := s.recordProof(ctx, v); err != nil {
		return nil, err
	}
	reg.CertOrder.RecordVerifiedChallenge(verified[0])
	s.logger.Info().Str("agentId", reg.AgentID).Str("challengeType", string(verified[0])).Msg("domain control verified")
	return verified, nil
}

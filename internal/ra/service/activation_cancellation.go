package service

import (
	"context"
	"errors"

	"github.com/agentnameservice/ans/internal/domain"
)

// ReconcileCancelledActivation checks one uncertain seal without resubmitting it.
// The cancellation remains durable until the matching revocation is queued.
func (s *RegistrationService) ReconcileCancelledActivation(ctx context.Context, confirm func(context.Context, string, string) (bool, error)) error {
	id, signature, err := s.outbox.NextCancelledActivation(ctx, s.clock())
	if err != nil || id == "" {
		return err
	}
	found, err := confirm(ctx, id, signature)
	if err != nil {
		return err
	}
	if !found {
		s.logger.Warn().Str("agentId", id).Msg("cancelled activation is still unconfirmed")
		return nil
	}
	return s.uow.Run(ctx, func(tx context.Context) error {
		reg, err := s.agents.FindByAgentID(tx, id)
		if err != nil {
			return err
		}
		return s.revokeCancelledActivation(tx, reg)
	})
}

// The sealer and the reconciliation worker may both observe the same success.
func (s *RegistrationService) revokeCancelledActivation(ctx context.Context, reg *domain.AgentRegistration) error {
	claimed, err := s.outbox.ResolveCancelledActivation(ctx, reg.AgentID)
	if err != nil || !claimed {
		return err
	}
	if reg.Status != domain.StatusRevoked || s.signer == nil {
		return errors.New("cancelled activation requires a revoked registration and a signer")
	}
	reason := reg.CancellationReason
	if reason == "" {
		reason = domain.RevocationCessationOfOperation
	}
	return s.enqueueRevocation(ctx, reg, reason, s.clock())
}

package service

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
)

func (s *RegistrationService) createServerOrder(ctx context.Context, ownerID, fqdn string) (*domain.CertificateOrder, error) {
	order, err := s.serverCA.CreateOrder(ctx, port.CreateOrderRequest{OwnerID: ownerID, FQDN: fqdn})
	if err != nil {
		s.logger.Warn().Err(err).Str("fqdn", fqdn).Msg("certificate order creation unavailable")
		return nil, err
	}
	return order, nil
}

// prepareOrder always relays issuer challenges. When the issuer requires
// none, an eligible account proof can satisfy the RA independently.
func (s *RegistrationService) prepareOrder(ctx context.Context, ownerID, host string, created *domain.CertificateOrder, deadline time.Time) (domain.CertificateOrder, error) {
	if created == nil {
		return domain.CertificateOrder{}, errors.New("certificate issuer returned no order")
	}
	if created.State != domain.OrderStatePending && created.State != domain.OrderStateIssuing {
		return domain.CertificateOrder{}, fmt.Errorf("certificate issuer returned unusable order state %q", created.State)
	}
	order := *created
	order.VerifiedChallenge = ""
	if order.ExpiresAt.IsZero() || deadline.Before(order.ExpiresAt) {
		order.ExpiresAt = deadline
	}
	if len(order.Challenges) == 0 {
		now := s.clock()
		proof, err := s.agents.FindDomainProof(ctx, ownerID, host, now)
		if err != nil {
			return domain.CertificateOrder{}, err
		}
		if proof.Reusable(now) {
			order.State = domain.OrderStatePending
			return order, nil
		}
		dns01, http01, err := generateChallengeTokens()
		if err != nil {
			return domain.CertificateOrder{}, err
		}
		local := domain.NewSelfIssuedOrder(dns01, http01, order.ExpiresAt)
		local.OrderRef = order.OrderRef
		return local, nil
	}
	order.State = domain.OrderStatePending
	return order, nil
}

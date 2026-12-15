package service

import (
	"context"
	"regexp"

	"github.com/agentnameservice/ans/internal/domain"
)

var bindingFingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)

// RetireCertificate removes a single role binding. This does not revoke the
// leaf at its issuer and remains available after the owner's proof has lapsed.
func (s *RegistrationService) RetireCertificate(ctx context.Context, agentID string, role domain.CertificateType, fingerprint string) error {
	if !bindingFingerprint.MatchString(fingerprint) {
		return domain.NewValidationError("INVALID_FINGERPRINT", "expected 64 lowercase hexadecimal characters without a prefix")
	}
	return s.uow.Run(ctx, func(tx context.Context) error {
		reg, err := s.agents.FindByAgentID(tx, agentID)
		if err != nil {
			return err
		}
		if !reg.Status.IsActivated() {
			return domain.NewInvalidStateError("AGENT_NOT_ACTIVE", "retirement requires an activated registration")
		}
		status, err := s.retireBinding(tx, agentID, role, fingerprint)
		if err != nil {
			return err
		}
		switch status {
		case domain.CertStatusRevoked:
			return nil
		case domain.CertStatusValid:
			return s.enqueueCertificateRenewal(tx, reg, true)
		default:
			return domain.NewNotFoundError("CERTIFICATE_NOT_FOUND", "no such binding in this role")
		}
	})
}

// Return the previous status to distinguish a new retirement from a retry.
func (s *RegistrationService) retireBinding(ctx context.Context, agentID string, role domain.CertificateType, fingerprint string) (domain.CertificateStatus, error) {
	switch role {
	case domain.CertTypeServer:
		status, err := s.byoc.BindingStatus(ctx, agentID, fingerprint)
		if err != nil || status != domain.CertStatusValid {
			return status, err
		}
		return status, s.byoc.Retire(ctx, agentID, fingerprint, s.clock())
	case domain.CertTypeIdentity:
		certs, err := s.certs.FindIdentityCertificatesByAgent(ctx, agentID)
		if err != nil {
			return "", err
		}
		for _, cert := range certs {
			if cert.Fingerprint == fingerprint {
				if cert.Status != domain.CertStatusValid {
					return cert.Status, nil
				}
				retired := cert.Revoke()
				return cert.Status, s.certs.UpdateCertificateStatus(ctx, &retired)
			}
		}
	}
	return "", nil
}

package service

import (
	"context"
	"time"

	"github.com/agentnameservice/ans/internal/domain"
)

func (s *RegistrationService) validateIdentityImport(ctx context.Context, name domain.AnsName, pem, chain string) (*domain.StoredCertificate, error) {
	leaf, err := s.validator.ValidateIdentityCertificate(ctx, pem, chain, name.String())
	if err != nil {
		return nil, domain.NewCertificateError("INVALID_IDENTITY_CERT", err.Error())
	}
	return &domain.StoredCertificate{
		CertificateType: domain.CertTypeIdentity,
		CertificatePEM:  leaf.LeafPEM, ChainPEM: leaf.ChainPEM,
		SerialNumber: leaf.SerialNumber, Fingerprint: leaf.Fingerprint,
		PublicKeyHash: leaf.PublicKeyHash, External: true,
		IssuerRevocationStatus: leaf.IssuerRevocationStatus,
		IssueTimestamp:         leaf.ValidFrom, ExpirationTimestamp: leaf.ValidTo,
	}, nil
}

// A challenge may outlive the submitted leaf or the issuer's revocation evidence.
func (s *RegistrationService) initialIdentity(ctx context.Context, reg *domain.AgentRegistration, now time.Time) (*domain.AgentCSR, *domain.StoredCertificate, error) {
	csr, err := s.certs.FindLatestPendingCSRByType(ctx, reg.AgentID, domain.CSRTypeIdentity)
	if err != nil {
		return nil, nil, err
	}
	if csr != nil {
		return s.signIdentityCSR(ctx, reg, csr, now)
	}
	certs, err := s.certs.FindIdentityCertificatesByAgent(ctx, reg.AgentID)
	if err != nil {
		return nil, nil, err
	}
	for _, c := range certs {
		if c.External && c.Status == domain.CertStatusPending {
			cert, err := s.validateIdentityImport(ctx, reg.AnsName, c.CertificatePEM, c.ChainPEM)
			if err != nil {
				return nil, nil, err
			}
			cert.InternalID = c.InternalID
			return nil, cert, nil
		}
	}
	return nil, nil, nil
}

// ImportIdentityCertificate authorizes the leaf for this registration's caller role only.
func (s *RegistrationService) ImportIdentityCertificate(ctx context.Context, agentID, pem, chain string) (string, error) {
	reg, err := s.agents.FindByAgentID(ctx, agentID)
	if err != nil {
		return "", err
	}
	if !reg.Status.IsActivated() {
		return "", domain.NewInvalidStateError("AGENT_NOT_ACTIVE", "a certificate requires an activated registration")
	}
	cert, err := s.validateIdentityImport(ctx, reg.AnsName, pem, chain)
	if err != nil {
		return "", err
	}
	if err := s.commitIdentity(ctx, agentID, nil, cert); err != nil {
		return "", err
	}
	return "SHA256:" + cert.Fingerprint, nil
}

func (s *RegistrationService) commitIdentity(ctx context.Context, agentID string, csr *domain.AgentCSR, cert *domain.StoredCertificate) error {
	return s.uow.Run(ctx, func(tx context.Context) error {
		reg, err := s.agents.FindByAgentID(tx, agentID)
		if err != nil {
			return err
		}
		if !reg.Status.IsActivated() {
			return domain.NewInvalidStateError("AGENT_NOT_ACTIVE", "a certificate requires an activated registration")
		}
		existing, err := s.certs.FindIdentityCertificatesByAgent(tx, agentID)
		if err != nil {
			return err
		}
		for _, c := range existing {
			if c.Fingerprint == cert.Fingerprint {
				if c.Status == domain.CertStatusRevoked {
					return domain.NewConflictError("CERTIFICATE_RETIRED", "this identity binding has been retired")
				}
				return nil
			}
		}
		if err := s.requireProof(tx, reg); err != nil {
			return err
		}
		if csr != nil {
			reg.IdentityCSR = csr
			if err := s.agents.Save(tx, reg); err != nil {
				return err
			}
			if err := s.certs.SaveCSR(tx, agentID, csr); err != nil {
				return err
			}
		}
		if err := s.authorizeIdentity(tx, reg, cert); err != nil {
			return err
		}
		return s.enqueueCertificateRenewal(tx, reg, false)
	})
}

// Check key ownership within the transaction that grants the binding.
func (s *RegistrationService) authorizeIdentity(ctx context.Context, reg *domain.AgentRegistration, cert *domain.StoredCertificate) error {
	shared, err := s.certs.IdentityKeyShared(ctx, reg.AgentID, reg.OwnerID, cert.PublicKeyHash)
	if err != nil {
		return err
	}
	cert.SharedKey = &shared
	cert.Status = domain.CertStatusValid
	if cert.InternalID != 0 {
		return s.certs.UpdateCertificateStatus(ctx, cert)
	}
	return s.certs.SaveIdentityCertificate(ctx, reg.AgentID, cert)
}

package service

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
	"github.com/agentnameservice/ans/internal/tl/event"
	eventv1 "github.com/agentnameservice/ans/internal/tl/event/v1"
)

type certificateSet struct {
	identity []*domain.StoredCertificate
	server   []*domain.ByocServerCertificate
}

func (s *RegistrationService) loadCertificates(ctx context.Context, agentID string) (certificateSet, error) {
	identity, err := s.certs.FindIdentityCertificatesByAgent(ctx, agentID)
	if err != nil {
		return certificateSet{}, err
	}
	server, err := s.byoc.FindByAgentID(ctx, agentID)
	return certificateSet{identity: identity, server: server}, err
}

// certificateEventInputs binds the signature and DNS evidence to the same
// registration and certificate rows that the write transaction will update.
type certificateEventInputs struct {
	certs             certificateSet
	name              domain.AnsName
	status            domain.RegistrationStatus
	displayName       string
	verifiedChallenge domain.ChallengeType
	profiles          []domain.DiscoveryProfile
	endpoints         []domain.AgentEndpoint
}

func (s *RegistrationService) certificateEventInputs(ctx context.Context, reg *domain.AgentRegistration) (certificateEventInputs, error) {
	inputs := certificateEventInputs{
		name: reg.AnsName, status: reg.Status, displayName: reg.Details.DisplayName,
		verifiedChallenge: reg.CertOrder.VerifiedChallenge, profiles: reg.DiscoveryProfiles,
	}
	eps, err := s.endpoints.FindByAgentID(ctx, reg.AgentID)
	if err != nil {
		return inputs, err
	}
	if eps != nil {
		inputs.endpoints = eps.Endpoints
	}
	inputs.certs, err = s.loadCertificates(ctx, reg.AgentID)
	return inputs, err
}

func (s *RegistrationService) checkCertificateEventInputs(ctx context.Context, current *domain.AgentRegistration, signed certificateEventInputs) error {
	inputs, err := s.certificateEventInputs(ctx, current)
	if err != nil {
		return err
	}
	if reflect.DeepEqual(inputs, signed) {
		return nil
	}
	if !reflect.DeepEqual(inputs.certs, signed.certs) {
		return domain.NewConflictError("CERTIFICATES_CHANGED", "certificates changed during publication; retry the operation")
	}
	return domain.NewConflictError("AGENT_STATE_CONFLICT", "registration changed during publication; retry the operation")
}

// renewalEvidence is captured before the certificate transaction. A renewal
// must not attest that a replacement TLSA record is already published merely
// because a certificate was issued; only observed DNS enters its event.
type renewalEvidence struct {
	inputs  certificateEventInputs
	records []domain.ExpectedDNSRecord
	results []port.RecordVerification
}

func (s *RegistrationService) observeRenewalDNS(ctx context.Context, reg *domain.AgentRegistration) (*renewalEvidence, error) {
	inputs, err := s.certificateEventInputs(ctx, reg)
	if err != nil {
		return nil, err
	}
	reg.Endpoints = inputs.endpoints
	reg.ServerCert = nil
	now := s.clock()
	for _, cert := range inputs.certs.server {
		if cert.IsValid(now) {
			reg.ServerCert = cert
			break
		}
	}
	evidence := &renewalEvidence{inputs: inputs}
	if s.dnsVerifier == nil {
		return evidence, nil
	}
	expected := s.ComputeRequiredDNSRecords(reg)
	result, err := s.dnsVerifier.VerifyRecords(ctx, reg.FQDN(), expected)
	// Observation is not fresh domain proof. A resolver outage does not
	// prohibit rotation, but must never become positive DNS attestation.
	if err != nil || result == nil {
		s.logger.Warn().Err(err).Str("agentId", reg.AgentID).Str("fqdn", reg.FQDN()).
			Msg("renewal DNS observation unavailable; no DNS records attested")
		evidence.results = []port.RecordVerification{}
		return evidence, nil
	}
	evidence.results = result.Results
	if evidence.results == nil {
		evidence.results = []port.RecordVerification{}
	}
	attested, dropped := attestedDNSRecords(expected, evidence.results)
	evidence.records = attested
	if len(dropped) > 0 {
		ev := s.logger.Info()
		if droppedForLookupError(dropped) {
			ev = s.logger.Warn()
		}
		ev.Str("agentId", reg.AgentID).Str("fqdn", reg.FQDN()).
			Int("expectedCount", len(expected)).Int("attestedCount", len(attested)).
			Interface("droppedRecords", dropped).
			Msg("omitting unverified DNS records from renewal attestation")
	}
	for _, result := range evidence.results {
		if result.DNSSECVerified && !result.Found && result.Actual != "" {
			// Renewal may repair DNS/certificate drift. Surface the authenticated
			// mismatch without sealing the expected value or blocking rotation.
			s.logger.Error().Str("agentId", reg.AgentID).Str("fqdn", reg.FQDN()).
				Interface("record", result.Record).Str("actual", result.Actual).
				Msg("authenticated DNS mismatch during renewal observation")
		}
	}
	return evidence, nil
}

// Both certificate stores return newest first. Prepend the issued certificate
// to build the same overlap snapshot that a successful commit will expose.
func (s *RegistrationService) signCertificateRenewal(
	ctx context.Context, reg *domain.AgentRegistration,
	evidence *renewalEvidence, identity *domain.StoredCertificate, server *domain.ByocServerCertificate,
	schemaVersion string, now time.Time,
) ([]byte, error) {
	if s.outbox == nil || s.signer == nil {
		return nil, domain.NewInternalError("RENEWAL_PUBLICATION_UNAVAILABLE",
			"certificate renewal requires a signer and durable event outbox",
			errors.New("renewal publication is not configured"))
	}
	certs := evidence.inputs.certs
	if identity != nil {
		certs.identity = append([]*domain.StoredCertificate{identity}, certs.identity...)
	}
	if server != nil {
		certs.server = append([]*domain.ByocServerCertificate{server}, certs.server...)
	}
	if isV1Lane(schemaVersion) {
		inner, err := s.buildAgentRegisteredV1Event(reg, certs, evidence.records, now)
		if err != nil {
			return nil, err
		}
		inner.EventType = eventv1.TypeAgentRenewed
		inner.RenewalStatus = "SUCCESS"
		return s.signAndMarshalPayloadV1(ctx, inner, now)
	}
	inner, err := s.buildAgentRegisteredEvent(reg, certs, evidence.records, evidence.results, now)
	if err != nil {
		return nil, err
	}
	inner.EventType = event.TypeAgentRenewed
	inner.RenewalStatus = "SUCCESS"
	return s.signAndMarshalPayload(ctx, inner, now)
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
		if now.Before(c.ExpirationTimestamp) {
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
		if now.Before(c.ValidToTimestamp) {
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

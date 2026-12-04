package service_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/agentnameservice/ans/internal/adapter/dns"
	"github.com/agentnameservice/ans/internal/adapter/store/sqlite"
	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
	"github.com/agentnameservice/ans/internal/ra/service"
	"github.com/agentnameservice/ans/internal/tl/event"
	eventv1 "github.com/agentnameservice/ans/internal/tl/event/v1"
	tlservice "github.com/agentnameservice/ans/internal/tl/service"
)

type beforeEventSign struct {
	port.KeyManager
	before func(context.Context) error
}

func (s beforeEventSign) Sign(ctx context.Context, keyID string, data []byte) ([]byte, error) {
	// Run an independent request while signing is paused. Its deadline
	// bounds the test if the signer holds the only SQLite connection.
	requestCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.before(requestCtx); err != nil {
		return nil, err
	}
	return s.KeyManager.Sign(ctx, keyID, data)
}

func serviceWithSignHook(fx *regFixture, before func(context.Context) error) *service.RegistrationService {
	signer := fx.signer
	signer.KeyManager = beforeEventSign{signer.KeyManager, before}
	return rebuildWithIssuer(fx, fx.serverCA, dns.NewNoopVerifier(), nil).WithSigner(signer)
}

func TestCertificateEventSigning_AllowsUnrelatedLookup(t *testing.T) {
	for _, operation := range []string{"revoke", "identity rotation", "server renewal"} {
		t.Run(operation, func(t *testing.T) {
			fx := newRegFixture(t)
			id := registerAndActivate(t, fx, fx.svc)
			other := seedAgent(t.Context(), t, sqlite.NewAgentStore(fx.db), "other", "other-owner")
			if err := fx.endpoints.Save(t.Context(), &domain.AgentEndpoints{AgentID: other.AgentID, Endpoints: other.Endpoints}); err != nil {
				t.Fatal(err)
			}
			lookedUp := false
			svc := serviceWithSignHook(fx, func(ctx context.Context) error {
				_, err := fx.svc.GetByAgentID(ctx, other.AgentID)
				lookedUp = err == nil
				return err
			})
			var err error
			switch operation {
			case "revoke":
				_, err = svc.Revoke(t.Context(), id, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
			case "identity rotation":
				_, err = svc.SubmitIdentityCSRV1(t.Context(), id, testCSR(t, fx.req.AnsName.String()))
			case "server renewal":
				if _, err := fx.svc.SubmitServerCertRenewal(t.Context(), id, renewalInput(t, fx, "CSR")); err != nil {
					t.Fatal(err)
				}
				_, err = svc.VerifyRenewalACME(t.Context(), id)
			}
			if err != nil || !lookedUp {
				t.Fatalf("lookup during %s signing completed = %t, operation error = %v", operation, lookedUp, err)
			}
		})
	}
}

func TestRevoke_DiscardsSignatureAfterServerRenewal(t *testing.T) {
	ctx := t.Context()
	fx := newRegFixture(t)
	id := registerAndActivate(t, fx, fx.svc)
	if _, err := fx.svc.SubmitServerCertRenewal(ctx, id, renewalInput(t, fx, "BYOC")); err != nil {
		t.Fatal(err)
	}
	svc := serviceWithSignHook(fx, func(ctx context.Context) error {
		_, err := fx.svc.VerifyRenewalACME(ctx, id)
		return err
	})
	_, err := svc.Revoke(ctx, id, service.RevokeInput{Reason: domain.RevocationCessationOfOperation, SchemaVersion: "V1"})
	mustErrCode(t, err, "CERTIFICATES_CHANGED")
	reg, err := fx.agents.FindByAgentID(ctx, id)
	if err != nil || reg.Status != domain.StatusActive {
		t.Fatalf("registration after conflict = %+v, %v", reg, err)
	}
	assertRenewalSnapshot(t, fx, "V2", 1, 2)
}

func TestServerRenewal_DiscardsSignatureAfterIdentityRotation(t *testing.T) {
	ctx := t.Context()
	fx := newRegFixture(t)
	id := registerAndActivate(t, fx, fx.svc)
	if _, err := fx.svc.SubmitServerCertRenewal(ctx, id, renewalInput(t, fx, "CSR")); err != nil {
		t.Fatal(err)
	}
	identityCSR := testCSR(t, fx.req.AnsName.String())
	svc := serviceWithSignHook(fx, func(ctx context.Context) error {
		_, err := fx.svc.SubmitIdentityCSR(ctx, id, identityCSR)
		return err
	})
	_, err := svc.VerifyRenewalACMEV1(ctx, id)
	mustErrCode(t, err, "CERTIFICATES_CHANGED")
	assertRenewalSnapshot(t, fx, "V2", 2, 1)
	if _, err := fx.svc.VerifyRenewalACMEV1(ctx, id); err != nil {
		t.Fatalf("retry renewal: %v", err)
	}
	assertRenewalSnapshot(t, fx, "V1", 2, 2)
}

func TestIdentityRotation_DiscardsSignatureAfterRegistrationChange(t *testing.T) {
	ctx := t.Context()
	fx := newRegFixture(t)
	id := registerAndActivate(t, fx, fx.svc)
	svc := serviceWithSignHook(fx, func(ctx context.Context) error {
		reg, err := fx.agents.FindByAgentID(ctx, id)
		if err != nil {
			return err
		}
		reg.Details.DisplayName = "Updated agent"
		return fx.agents.Save(ctx, reg)
	})
	_, err := svc.SubmitIdentityCSR(ctx, id, testCSR(t, fx.req.AnsName.String()))
	mustErrCode(t, err, "AGENT_STATE_CONFLICT")
	certs, err := fx.certs.FindIdentityCertificatesByAgent(ctx, id)
	if err != nil || len(certs) != 1 {
		t.Fatalf("identity certificates after conflict = %d, %v", len(certs), err)
	}
	assertNoRenewalOutbox(t, fx.outboxStore)
}

// Exercise real SQLite transactions, issuance, and detached signatures across
// successive rotations. A snapshot must retain every still-valid certificate.
func TestCertificateRenewals_PublishSignedOverlapSnapshots(t *testing.T) {
	for _, lane := range []string{"V1", "V2"} {
		for _, kind := range []string{"CSR", "BYOC"} {
			t.Run(lane+"/"+kind, func(t *testing.T) {
				ctx := context.Background()
				fx := newRegFixture(t)
				id := registerAndActivate(t, fx, fx.svc)
				for round := 1; round <= 2; round++ {
					input := renewalInput(t, fx, kind)
					if _, err := fx.svc.SubmitServerCertRenewal(ctx, id, input); err != nil {
						t.Fatal(err)
					}
					if lane == "V1" {
						if _, err := fx.svc.VerifyRenewalACMEV1(ctx, id); err != nil {
							t.Fatal(err)
						}
					} else if _, err := fx.svc.VerifyRenewalACME(ctx, id); err != nil {
						t.Fatal(err)
					}
					assertRenewalSnapshot(t, fx, lane, round, round+1)

					csr := testCSR(t, fx.req.AnsName.String())
					if lane == "V1" {
						if _, err := fx.svc.SubmitIdentityCSRV1(ctx, id, csr); err != nil {
							t.Fatal(err)
						}
					} else if _, err := fx.svc.SubmitIdentityCSR(ctx, id, csr); err != nil {
						t.Fatal(err)
					}
					assertRenewalSnapshot(t, fx, lane, round+1, round+1)
				}
			})
		}
	}
}

func renewalInput(t *testing.T, fx *regFixture, kind string) service.SubmitRenewalInput {
	t.Helper()
	csr := testServerCSR(t, fx.req.AnsName.FQDN())
	if kind == "CSR" {
		return service.SubmitRenewalInput{ServerCsrPEM: csr}
	}
	ctx := context.Background()
	order, err := fx.serverCA.CreateOrder(ctx, port.CreateOrderRequest{OwnerID: fx.req.OwnerID, FQDN: fx.req.AnsName.FQDN()})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := fx.serverCA.FinalizeOrder(ctx, port.FinalizeOrderRequest{
		OrderRef: order.OrderRef, CSRPEM: csr, FQDN: fx.req.AnsName.FQDN(),
		Verified: []domain.ChallengeType{domain.ChallengeTypeDNS01},
	})
	if err != nil {
		t.Fatal(err)
	}
	return service.SubmitRenewalInput{
		ServerCertificatePEM: cert.CertPEM, ServerCertificateChainPEM: cert.ChainPEM,
	}
}

func assertRenewalSnapshot(t *testing.T, fx *regFixture, lane string, identities, servers int) {
	t.Helper()
	rows, err := fx.outboxStore.Ready(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("ready events = %d, want one per agent", len(rows))
	}
	row := rows[len(rows)-1]
	if row.SchemaVersion != lane || row.EventType != string(event.TypeAgentRenewed) {
		t.Fatalf("wrong outbox lane/type: %+v", row)
	}
	var payload service.OutboxPayload
	if err := json.Unmarshal(row.PayloadJSON, &payload); err != nil {
		t.Fatal(err)
	}
	if _, err := anscrypto.VerifyDetachedJWS(context.Background(), fx.signer.KeyManager,
		payload.ProducerSignature, payload.InnerEventCanonical); err != nil {
		t.Fatalf("renewal signature: %v", err)
	}
	assertRenewalStatusSchema(t, lane, payload.InnerEventCanonical)
	if lane == "V1" {
		var inner eventv1.Event
		if err := json.Unmarshal(payload.InnerEventCanonical, &inner); err != nil {
			t.Fatal(err)
		}
		if inner.EventType != eventv1.TypeAgentRenewed || inner.RenewalStatus != "SUCCESS" ||
			len(inner.Attestations.ValidIdentityCerts) != identities ||
			len(inner.Attestations.ValidServerCerts) != servers {
			t.Fatalf("wrong V1 renewal snapshot: %s", payload.InnerEventCanonical)
		}
		latest, err := fx.byoc.FindLatestValidByAgentID(context.Background(), row.AgentID)
		if err != nil {
			t.Fatal(err)
		}
		if inner.Attestations.ServerCert == nil ||
			inner.Attestations.ServerCert.Fingerprint != "SHA256:"+latest.Fingerprint {
			t.Fatal("V1 primary server certificate is not the replacement")
		}
	} else {
		var inner event.Event
		if err := json.Unmarshal(payload.InnerEventCanonical, &inner); err != nil {
			t.Fatal(err)
		}
		if inner.EventType != event.TypeAgentRenewed || inner.RenewalStatus != "SUCCESS" ||
			len(inner.Attestations.IdentityCerts) != identities ||
			len(inner.Attestations.ServerCerts) != servers {
			t.Fatalf("wrong V2 renewal snapshot: %s", payload.InnerEventCanonical)
		}
	}
	// A worker retry must read identical bytes/signatures before acknowledging.
	retry, err := fx.outboxStore.Ready(context.Background(), 100)
	if err != nil || len(retry) != 1 || !bytes.Equal(row.PayloadJSON, retry[0].PayloadJSON) {
		t.Fatalf("retry changed the signed outbox payload: %v", err)
	}
	if err := fx.outboxStore.MarkSent(context.Background(), row.ID, "", "test-renewal-log"); err != nil {
		t.Fatal(err)
	}
}

func assertRenewalStatusSchema(t *testing.T, lane string, raw []byte) {
	t.Helper()
	schemas, err := tlservice.NewSchemaService()
	if err != nil {
		t.Fatal(err)
	}
	schemaJSON, err := schemas.Get(t.Context(), lane)
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Definitions map[string]struct {
			Properties map[string]struct {
				Enum []string `json:"enum"`
			} `json:"properties"`
		} `json:"definitions"`
	}
	if err := json.Unmarshal(schemaJSON, &schema); err != nil {
		t.Fatal(err)
	}
	var inner struct {
		RenewalStatus string `json:"renewalStatus"`
	}
	if err := json.Unmarshal(raw, &inner); err != nil {
		t.Fatal(err)
	}
	allowed := schema.Definitions["Event"].Properties["renewalStatus"].Enum
	if !slices.Contains(allowed, inner.RenewalStatus) {
		t.Fatalf("%s renewalStatus %q is outside the served TL schema enum %v", lane, inner.RenewalStatus, allowed)
	}
}

func TestBYOCRenewal_ChallengeAndCancellationDoNotChangeLiveCertificate(t *testing.T) {
	ctx := context.Background()
	fx := newRegFixture(t)
	id := registerAndActivate(t, fx, fx.svc)
	before, err := fx.byoc.FindLatestValidByAgentID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	svc := rebuildWithIssuer(fx, fx.serverCA, failingDNSVerifier{}, nil)
	if _, err := svc.SubmitServerCertRenewal(ctx, id, renewalInput(t, fx, "BYOC")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.VerifyRenewalACME(ctx, id); err == nil {
		t.Fatal("unpublished challenge accepted")
	}
	if err := svc.CancelServerCertRenewal(ctx, id); err != nil {
		t.Fatal(err)
	}
	live, err := fx.byoc.FindByAgentID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 1 || live[0].Fingerprint != before.Fingerprint {
		t.Fatal("unverified or canceled certificate entered the live certificate set")
	}
	rows, err := fx.outboxStore.Ready(ctx, 100)
	if err != nil || len(rows) != 0 {
		t.Fatalf("canceled renewal published: rows=%d error=%v", len(rows), err)
	}
}

func TestCertificateRenewal_OutboxFailureRollsBackCertificateAndRenewal(t *testing.T) {
	for _, kind := range []string{"IDENTITY", "CSR", "BYOC"} {
		t.Run(kind, func(t *testing.T) {
			ctx := context.Background()
			fx := newRegFixture(t)
			id := registerAndActivate(t, fx, fx.svc)
			svc := service.NewRegistrationService(
				fx.agents, fx.endpoints, fx.certs, fx.byoc, fx.renewals,
				fx.validator, fx.identityCA, fx.bus, failingOutbox{}, fx.uow, fx.discoveryReg,
			).WithSigner(fx.signer).WithServerCertificateIssuer(fx.serverCA).
				WithDNSVerifier(dns.NewNoopVerifier())
			if kind == "IDENTITY" {
				if _, err := svc.SubmitIdentityCSR(ctx, id, testCSR(t, fx.req.AnsName.String())); err == nil {
					t.Fatal("outbox failure was swallowed")
				}
			} else {
				if _, err := svc.SubmitServerCertRenewal(ctx, id, renewalInput(t, fx, kind)); err != nil {
					t.Fatal(err)
				}
				if _, err := svc.VerifyRenewalACME(ctx, id); err == nil {
					t.Fatal("outbox failure was swallowed")
				}
				r, err := fx.renewals.FindPendingByAgentID(ctx, id)
				if err != nil || !r.CompletedAt.IsZero() || r.Validation.Status == domain.ValidationVerified {
					t.Fatalf("renewal state escaped rollback: %+v, %v", r, err)
				}
			}
			identityCerts, err := fx.certs.FindIdentityCertificatesByAgent(ctx, id)
			if err != nil || len(identityCerts) != 1 {
				t.Fatalf("identity certificate escaped rollback: %d, %v", len(identityCerts), err)
			}
			serverCerts, err := fx.byoc.FindByAgentID(ctx, id)
			if err != nil || len(serverCerts) != 1 {
				t.Fatalf("server certificate escaped rollback: %d, %v", len(serverCerts), err)
			}
			assertNoRenewalOutbox(t, fx.outboxStore)
		})
	}
}

func assertNoRenewalOutbox(t *testing.T, store *sqlite.OutboxStore) {
	t.Helper()
	rows, err := store.Ready(context.Background(), 100)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatal("failed renewal published an event")
	}
}

func TestIdentityRotation_DNSFailureDoesNotInventAttestations(t *testing.T) {
	fx := newRegFixture(t)
	id := registerAndActivate(t, fx, fx.svc)
	svc := rebuildWithIssuer(fx, fx.serverCA, failingDNSVerifier{}, nil)
	if _, err := svc.SubmitIdentityCSR(t.Context(), id, testCSR(t, fx.req.AnsName.String())); err != nil {
		t.Fatalf("DNS observation must not become a fresh identity proof gate: %v", err)
	}
	rows, err := fx.outboxStore.Ready(t.Context(), 100)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rotation event missing: %v %v", rows, err)
	}
	var payload service.OutboxPayload
	if err := json.Unmarshal(rows[0].PayloadJSON, &payload); err != nil {
		t.Fatal(err)
	}
	var event struct {
		Attestations struct {
			DNS []json.RawMessage `json:"dnsRecordsProvisioned"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(payload.InnerEventCanonical, &event); err != nil {
		t.Fatal(err)
	}
	if len(event.Attestations.DNS) != 0 {
		t.Fatal("unverified records were attested")
	}
}

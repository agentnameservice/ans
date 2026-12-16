package service_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/agentnameservice/ans/internal/adapter/dns"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
	"github.com/agentnameservice/ans/internal/ra/service"
)

// byocCert issues a server certificate for fqdn from the fixture's server
// CA, for use as a bring-your-own certificate.
func byocCert(t *testing.T, fx *regFixture, fqdn string) (string, string) {
	t.Helper()
	ctx := context.Background()
	order, err := fx.serverCA.CreateOrder(ctx, port.CreateOrderRequest{OwnerID: fx.req.OwnerID, FQDN: fqdn})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := fx.serverCA.FinalizeOrder(ctx, port.FinalizeOrderRequest{
		OrderRef: order.OrderRef, CSRPEM: testServerCSR(t, fqdn), FQDN: fqdn,
		Verified: []domain.ChallengeType{domain.ChallengeTypeDNS01},
	})
	if err != nil {
		t.Fatal(err)
	}
	return cert.CertPEM, cert.ChainPEM
}

// activateVersion registers and activates one version of the fixture's
// agent with the given BYOC server certificate. A nil endpoints slice
// keeps the fixture's endpoints.
func activateVersion(t *testing.T, fx *regFixture, version, certPEM, chainPEM string, endpoints []domain.AgentEndpoint) string {
	t.Helper()
	semver, err := domain.ParseSemVer(version)
	if err != nil {
		t.Fatal(err)
	}
	name, err := domain.NewAnsName(semver, fx.req.AnsName.FQDN())
	if err != nil {
		t.Fatal(err)
	}
	req := fx.req
	req.AnsName = name
	req.IdentityCSRPEM = testCSR(t, name.String())
	req.ServerCsrPEM = ""
	req.ServerCertificatePEM, req.ServerCertificateChainPEM = certPEM, chainPEM
	if endpoints != nil {
		req.Endpoints = endpoints
	}
	ctx := context.Background()
	if _, err := fx.svc.RegisterAgent(ctx, req); err != nil {
		t.Fatalf("register %s: %v", version, err)
	}
	id := anyAgentID(t, fx, name)
	if _, err := fx.svc.VerifyACME(ctx, id, service.VerifyInput{}); err != nil {
		t.Fatalf("verify-acme %s: %v", version, err)
	}
	if _, err := fx.svc.VerifyDNS(ctx, id, service.VerifyInput{}); err != nil {
		t.Fatalf("verify-dns %s: %v", version, err)
	}
	return id
}

func recordsByType(recs []domain.ExpectedDNSRecord) map[domain.DNSRecordType][]domain.ExpectedDNSRecord {
	out := map[domain.DNSRecordType][]domain.ExpectedDNSRecord{}
	for _, r := range recs {
		out[r.Type] = append(out[r.Type], r)
	}
	return out
}

// ANS-3 §3: revoking one version must not tell the operator to delete
// records another active version on the same agentHost still needs.
func TestRevoke_DNSRecordsToRemoveKeepsRecordsSiblingVersionsNeed(t *testing.T) {
	ctx := context.Background()

	t.Run("same endpoints", func(t *testing.T) {
		fx := newRegFixture(t)
		certPEM, chainPEM := byocCert(t, fx, fx.req.AnsName.FQDN())
		activateVersion(t, fx, "1.0.0", certPEM, chainPEM, nil)
		v2 := activateVersion(t, fx, "1.1.0", certPEM, chainPEM, nil)

		res, err := fx.svc.Revoke(ctx, v2, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
		if err != nil {
			t.Fatal(err)
		}
		got := recordsByType(res.DNSRecordsToRemove)
		if n := len(got[domain.DNSRecordSVCB]); n != 0 {
			t.Errorf("SVCB at the host is still needed by v1.0.0 but %d row(s) listed for removal: %+v", n, got[domain.DNSRecordSVCB])
		}
		badges := 0
		for _, r := range res.DNSRecordsToRemove {
			if r.Purpose == domain.PurposeBadge {
				badges++
			}
		}
		if badges != 1 {
			t.Errorf("the revoked version's own badge record must still be listed: %+v", res.DNSRecordsToRemove)
		}
	})

	t.Run("different endpoints", func(t *testing.T) {
		fx := newRegFixture(t)
		certPEM, chainPEM := byocCert(t, fx, fx.req.AnsName.FQDN())
		activateVersion(t, fx, "1.0.0", certPEM, chainPEM, nil)
		v2 := activateVersion(t, fx, "1.1.0", certPEM, chainPEM, []domain.AgentEndpoint{{
			Protocol:   domain.Protocol("MCP"),
			AgentURL:   "https://" + fx.req.AnsName.FQDN() + ":8443/mcp",
			Transports: []domain.Transport{domain.Transport("SSE")},
		}})

		res, err := fx.svc.Revoke(ctx, v2, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
		if err != nil {
			t.Fatal(err)
		}
		// Value-aware: v1.1.0's SVCB row (port=8443) is no longer needed
		// and must be listed even though v1.0.0 keeps an SVCB row at the
		// same owner name; v1.0.0's row (port=443) must not be listed.
		svcb := recordsByType(res.DNSRecordsToRemove)[domain.DNSRecordSVCB]
		if len(svcb) != 1 || !strings.Contains(svcb[0].Value, "port=8443") {
			t.Errorf("want only the revoked version's own SVCB row (port=8443) listed, got %+v", svcb)
		}
	})

	t.Run("last active version", func(t *testing.T) {
		fx := newRegFixture(t)
		certPEM, chainPEM := byocCert(t, fx, fx.req.AnsName.FQDN())
		only := activateVersion(t, fx, "1.0.0", certPEM, chainPEM, nil)

		res, err := fx.svc.Revoke(ctx, only, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
		if err != nil {
			t.Fatal(err)
		}
		want := fx.svc.ComputeRequiredDNSRecords(mustAgent(t, fx, only))
		if len(res.DNSRecordsToRemove) != len(want) {
			t.Errorf("last version on the host: want all %d records listed, got %d", len(want), len(res.DNSRecordsToRemove))
		}
	})
}

func mustAgent(t *testing.T, fx *regFixture, agentID string) *domain.AgentRegistration {
	t.Helper()
	ctx := context.Background()
	reg, err := fx.agents.FindByAgentID(ctx, agentID)
	if err != nil {
		t.Fatal(err)
	}
	if eps, err := fx.endpoints.FindByAgentID(ctx, agentID); err == nil && eps != nil {
		reg.Endpoints = eps.Endpoints
	}
	if certs, err := fx.byoc.FindByAgentID(ctx, agentID); err == nil && len(certs) > 0 {
		reg.ServerCert = certs[0]
	}
	return reg
}

// A sibling version that verified against the same SVCB row must keep it
// off the removal list even when the revoked version's own expected row
// carries extra SvcParams: v1.1.0 adds metadataUrl (key65400), v1.0.0
// does not, and one published row with key65400 satisfies both, exactly
// as the verifier's RFC 9460 §8 subset match decided at activation.
func TestRevoke_DNSRecordsToRemoveKeepsSVCBRowASiblingStillMatches(t *testing.T) {
	ctx := context.Background()
	fx := newRegFixture(t)
	certPEM, chainPEM := byocCert(t, fx, fx.req.AnsName.FQDN())
	withCap := append([]domain.AgentEndpoint(nil), fx.req.Endpoints...)
	withCap[0].MetadataURL = "https://" + fx.req.AnsName.FQDN() + "/.well-known/mcp/cap.json"

	activateVersion(t, fx, "1.0.0", certPEM, chainPEM, nil)
	v2 := activateVersion(t, fx, "1.1.0", certPEM, chainPEM, withCap)

	own := recordsByType(fx.svc.ComputeRequiredDNSRecords(mustAgent(t, fx, v2)))[domain.DNSRecordSVCB]
	if len(own) != 1 || !strings.Contains(own[0].Value, "key65400=") {
		t.Fatalf("precondition: v1.1.0's SVCB row should carry key65400, got %+v", own)
	}

	res, err := fx.svc.Revoke(ctx, v2, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
	if err != nil {
		t.Fatal(err)
	}
	if svcb := recordsByType(res.DNSRecordsToRemove)[domain.DNSRecordSVCB]; len(svcb) != 0 {
		t.Errorf("v1.0.0 still verifies against v1.1.0's SVCB row (subset match) but it was listed for removal: %+v", svcb)
	}

	// The match is directional: the sibling's expected row is checked
	// against the removal candidate. Revoking the version without
	// metadataUrl lists its row, because that row lacks the key65400 the
	// remaining version requires and so would not satisfy it.
	t.Run("reverse", func(t *testing.T) {
		fx := newRegFixture(t)
		certPEM, chainPEM := byocCert(t, fx, fx.req.AnsName.FQDN())
		v1 := activateVersion(t, fx, "1.0.0", certPEM, chainPEM, nil)
		activateVersion(t, fx, "1.1.0", certPEM, chainPEM, withCap)

		res, err := fx.svc.Revoke(ctx, v1, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
		if err != nil {
			t.Fatal(err)
		}
		svcb := recordsByType(res.DNSRecordsToRemove)[domain.DNSRecordSVCB]
		if len(svcb) != 1 || strings.Contains(svcb[0].Value, "key65400=") {
			t.Errorf("want v1.0.0's own SVCB row (without key65400) listed, got %+v", svcb)
		}
	})
}

// siblingFailingStores fails the endpoint or certificate read for one
// agent, delegating everything else to the real stores.
type siblingFailingEndpoints struct {
	port.EndpointStore
	failFor string
}

func (s siblingFailingEndpoints) FindByAgentID(ctx context.Context, agentID string) (*domain.AgentEndpoints, error) {
	if agentID == s.failFor {
		return nil, errors.New("endpoints: database is locked")
	}
	return s.EndpointStore.FindByAgentID(ctx, agentID)
}

type siblingFailingByoc struct {
	port.ByocCertificateStore
	failFor string
}

func (s siblingFailingByoc) FindByAgentID(ctx context.Context, agentID string) ([]*domain.ByocServerCertificate, error) {
	if agentID == s.failFor {
		return nil, errors.New("byoc: database is locked")
	}
	return s.ByocCertificateStore.FindByAgentID(ctx, agentID)
}

// If a sibling's endpoints or certificate cannot be read, the RA cannot
// tell which records the sibling shares, so it must give no deletion
// advice rather than advice computed from a partial sibling: a failed
// endpoint read would otherwise list the shared SVCB and HTTPS rows, and
// a failed certificate read the shared TLSA row. The revocation itself
// stays committed, and re-POSTing revoke recomputes the list once the
// reads succeed.
func TestRevoke_DNSRecordsToRemoveWithheldWhenSiblingReadFails(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		wrap func(fx *regFixture, sibling string) (port.EndpointStore, port.ByocCertificateStore)
	}{
		{"endpoint read fails", func(fx *regFixture, sibling string) (port.EndpointStore, port.ByocCertificateStore) {
			return siblingFailingEndpoints{EndpointStore: fx.endpoints, failFor: sibling}, fx.byoc
		}},
		{"certificate read fails", func(fx *regFixture, sibling string) (port.EndpointStore, port.ByocCertificateStore) {
			return fx.endpoints, siblingFailingByoc{ByocCertificateStore: fx.byoc, failFor: sibling}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newRegFixture(t)
			certPEM, chainPEM := byocCert(t, fx, fx.req.AnsName.FQDN())
			v1 := activateVersion(t, fx, "1.0.0", certPEM, chainPEM, nil)
			v2 := activateVersion(t, fx, "1.1.0", certPEM, chainPEM, nil)

			endpoints, byoc := tc.wrap(fx, v1)
			svc := service.NewRegistrationService(
				fx.agents, endpoints, fx.certs, byoc, fx.renewals,
				fx.validator, fx.identityCA, fx.bus, fx.outboxStore, fx.uow,
				fx.discoveryReg,
			).WithSigner(fx.signer).WithServerCertificateIssuer(fx.serverCA).
				WithDNSVerifier(dns.NewNoopVerifier()).WithAgentSealer(fx.sealer)

			res, err := svc.Revoke(ctx, v2, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
			if err != nil {
				t.Fatalf("revocation must still succeed: %v", err)
			}
			if len(res.DNSRecordsToRemove) != 0 {
				t.Errorf("sibling read failed, so no removal advice may be given; got %+v", res.DNSRecordsToRemove)
			}
			if got := mustAgent(t, fx, v2).Status; got != domain.StatusRevoked {
				t.Fatalf("revocation must stay committed; status %s", got)
			}

			// Once the reads succeed, re-POSTing revoke recomputes the list:
			// the shared rows stay off it, the revoked version's badge is on it.
			res, err = fx.svc.Revoke(ctx, v2, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
			if err != nil {
				t.Fatal(err)
			}
			got := recordsByType(res.DNSRecordsToRemove)
			for _, typ := range []domain.DNSRecordType{domain.DNSRecordSVCB, domain.DNSRecordHTTPS, domain.DNSRecordTLSA} {
				if len(got[typ]) != 0 {
					t.Errorf("retry: shared %s rows must not be listed: %+v", typ, got[typ])
				}
			}
			if len(res.DNSRecordsToRemove) == 0 {
				t.Error("retry: the revoked version's own records must be listed")
			}
		})
	}
}

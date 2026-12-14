package service_test

import (
	"context"
	"strings"
	"testing"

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

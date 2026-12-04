package service_test

import (
	"context"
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
// agent with the given BYOC server certificate.
func activateVersion(t *testing.T, fx *regFixture, version, certPEM, chainPEM string) string {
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

	t.Run("shared server certificate", func(t *testing.T) {
		fx := newRegFixture(t)
		certPEM, chainPEM := byocCert(t, fx, fx.req.AnsName.FQDN())
		activateVersion(t, fx, "1.0.0", certPEM, chainPEM)
		v2 := activateVersion(t, fx, "1.1.0", certPEM, chainPEM)

		res, err := fx.svc.Revoke(ctx, v2, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
		if err != nil {
			t.Fatal(err)
		}
		got := recordsByType(res.DNSRecordsToRemove)
		if n := len(got[domain.DNSRecordSVCB]); n != 0 {
			t.Errorf("SVCB at the host is still needed by v1.0.0 but %d row(s) listed for removal: %+v", n, got[domain.DNSRecordSVCB])
		}
		if n := len(got[domain.DNSRecordTLSA]); n != 0 {
			t.Errorf("TLSA for the shared server certificate is still needed by v1.0.0 but listed for removal: %+v", got[domain.DNSRecordTLSA])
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

	t.Run("distinct server certificates", func(t *testing.T) {
		fx := newRegFixture(t)
		c1, ch1 := byocCert(t, fx, fx.req.AnsName.FQDN())
		c2, ch2 := byocCert(t, fx, fx.req.AnsName.FQDN())
		activateVersion(t, fx, "1.0.0", c1, ch1)
		v2 := activateVersion(t, fx, "1.1.0", c2, ch2)

		res, err := fx.svc.Revoke(ctx, v2, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
		if err != nil {
			t.Fatal(err)
		}
		// Value-aware: v1.1.0's TLSA (its own certificate) is no longer
		// needed and must be listed even though v1.0.0 has a TLSA at the
		// same owner name.
		if n := len(recordsByType(res.DNSRecordsToRemove)[domain.DNSRecordTLSA]); n != 1 {
			t.Errorf("want the revoked version's own TLSA listed exactly once, got %d: %+v", n, res.DNSRecordsToRemove)
		}
	})

	t.Run("last active version", func(t *testing.T) {
		fx := newRegFixture(t)
		certPEM, chainPEM := byocCert(t, fx, fx.req.AnsName.FQDN())
		only := activateVersion(t, fx, "1.0.0", certPEM, chainPEM)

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

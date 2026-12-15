package service_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/ra/service"
)

func invalidateProofs(t *testing.T, fx *regFixture) {
	t.Helper()
	_, err := fx.db.DBX().Exec("UPDATE domain_validations SET invalidated_at_ms=1")
	require.NoError(t, err)
}

func TestIndependentProofScopeAndDeadline(t *testing.T) {
	fx := newRegFixture(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Millisecond)
	svc := fx.svc.WithClock(func() time.Time { return now })
	reg, err := svc.RegisterAgent(ctx, fx.req)
	require.NoError(t, err)
	id, owner := reg.Registration.AgentID, fx.req.OwnerID
	for _, tc := range []struct {
		target string
		method domain.ChallengeType
	}{
		{"com", domain.ChallengeTypeDNS01}, {"example.com", domain.ChallengeTypeHTTP01},
		{"other.example.com", domain.ChallengeTypeDNS01}, {"ample.com", domain.ChallengeTypeDNS01},
		{"agent.example.com", "TLS_ALPN_01"},
	} {
		_, err = svc.StartDomainValidation(ctx, owner, id, tc.target, tc.method)
		require.ErrorIs(t, err, domain.ErrValidation)
	}
	v, err := svc.StartDomainValidation(ctx, owner, id, "EXAMPLE.com", domain.ChallengeTypeDNS01)
	require.NoError(t, err)
	_, err = svc.CompleteDomainValidation(ctx, "another", id, v.ID)
	require.ErrorIs(t, err, domain.ErrUnauthorized)
	proof, err := svc.CompleteDomainValidation(ctx, owner, id, v.ID)
	require.NoError(t, err)
	require.Equal(t, "example.com", proof.Domain)
	require.Equal(t, now.Add(30*24*time.Hour), proof.ReusableUntil)
	require.True(t, proof.Reusable)
	detail, err := svc.GetByAgentID(ctx, id)
	require.NoError(t, err)
	require.Equal(t, domain.StatusPendingValidation, detail.Registration.Status)
	require.Equal(t, proof, detail.DomainValidation)
	for _, test := range []struct {
		account, host string
		want          bool
	}{
		{owner, "example.com", true}, {owner, "api.child.example.com", true},
		{owner, "notexample.com", false}, {"another", "agent.example.com", false},
	} {
		got, err := fx.agents.FindDomainProof(ctx, test.account, test.host, now)
		require.NoError(t, err)
		require.Equal(t, test.want, got.Reusable(now))
	}
	now = proof.ReusableUntil
	retried, err := svc.CompleteDomainValidation(ctx, owner, id, v.ID)
	require.NoError(t, err)
	require.False(t, retried.Reusable)
	require.Equal(t, proof.ReusableUntil, retried.ReusableUntil)
}

func TestProofExpiryAndFreshValidationPreservePendingRegistration(t *testing.T) {
	fx := newRegFixture(t)
	ctx := t.Context()
	now := time.Now().UTC()
	svc := fx.svc.WithClock(func() time.Time { return now })
	res, err := svc.RegisterAgent(ctx, fx.req)
	require.NoError(t, err)
	id := res.Registration.AgentID
	_, err = svc.VerifyACME(ctx, id, service.VerifyInput{})
	require.NoError(t, err)
	now = now.Add(31 * 24 * time.Hour)
	_, err = svc.VerifyDNS(ctx, id, service.VerifyInput{})
	mustErrCode(t, err, "DOMAIN_VALIDATION_REQUIRED")
	ch, err := svc.StartDomainValidation(ctx, fx.req.OwnerID, id, "", "")
	require.NoError(t, err)
	now = ch.ExpiresAt
	_, err = svc.CompleteDomainValidation(ctx, fx.req.OwnerID, id, ch.ID)
	mustErrCode(t, err, "ACME_CHALLENGE_EXPIRED")
	ch, err = svc.StartDomainValidation(ctx, fx.req.OwnerID, id, "", "")
	require.NoError(t, err)
	_, err = svc.CompleteDomainValidation(ctx, fx.req.OwnerID, id, ch.ID)
	require.NoError(t, err)
	active, err := svc.VerifyDNS(ctx, id, service.VerifyInput{})
	require.NoError(t, err)
	require.Equal(t, id, active.Registration.AgentID)
	require.Equal(t, domain.StatusActive, active.Registration.Status)
}

func TestIndependentHTTPProofIsExactAndFailedCheckPreservesIt(t *testing.T) {
	fx := newRegFixture(t)
	ctx := t.Context()
	svc := fx.svc.WithHTTPChallengeVerifier(staticHTTPVerifier{ok: true})
	res, err := svc.RegisterAgent(ctx, fx.req)
	require.NoError(t, err)
	id, owner, host := res.Registration.AgentID, fx.req.OwnerID, fx.req.AnsName.FQDN()
	v, err := svc.StartDomainValidation(ctx, owner, id, "", domain.ChallengeTypeHTTP01)
	require.NoError(t, err)
	proof, err := svc.CompleteDomainValidation(ctx, owner, id, v.ID)
	require.NoError(t, err)
	require.True(t, proof.Reusable)
	got, err := fx.agents.FindDomainProof(ctx, owner, "child."+host, time.Now())
	require.NoError(t, err)
	require.Nil(t, got)
	v, err = svc.StartDomainValidation(ctx, owner, id, "", domain.ChallengeTypeHTTP01)
	require.NoError(t, err)
	svc.WithHTTPChallengeVerifier(staticHTTPVerifier{})
	_, err = svc.CompleteDomainValidation(ctx, owner, id, v.ID)
	require.ErrorIs(t, err, domain.ErrValidation)
	detail, err := svc.GetByAgentID(ctx, id)
	require.NoError(t, err)
	require.Equal(t, proof, detail.DomainValidation)
}

func TestBYOCReuseDoesNotExtendVerification(t *testing.T) {
	fx := newRegFixture(t)
	ctx := t.Context()
	now := time.Now().UTC()
	svc := fx.svc.WithClock(func() time.Time { return now })
	id := registerAndActivate(t, fx, svc)
	old, err := svc.GetByAgentID(ctx, id)
	require.NoError(t, err)
	now = now.Add(time.Hour)
	next := fx.req
	next.AnsName, err = domain.NewVersionlessAnsName(next.AnsName.FQDN())
	require.NoError(t, err)
	next.ServerCsrPEM, next.IdentityCSRPEM = "", ""
	next.ServerCertificatePEM, next.ServerCertificateChainPEM = buildSelfSignedServerCert(t, next.AnsName.FQDN())
	res, err := svc.RegisterAgent(ctx, next)
	require.NoError(t, err)
	require.Empty(t, res.Registration.CertOrder.Challenges)
	svc.WithDNSVerifier(failingDNSVerifier{})
	_, err = svc.VerifyACME(ctx, res.Registration.AgentID, service.VerifyInput{})
	require.NoError(t, err)
	got, err := svc.GetByAgentID(ctx, res.Registration.AgentID)
	require.NoError(t, err)
	require.Equal(t, old.DomainValidation, got.DomainValidation)
}

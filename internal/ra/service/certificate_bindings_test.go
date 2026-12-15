package service_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/ra/service"
	"github.com/agentnameservice/ans/internal/tl/event"
	"github.com/agentnameservice/ans/internal/tl/receipt"
	tlservice "github.com/agentnameservice/ans/internal/tl/service"
)

func latestBindingEvent(t *testing.T, fx *regFixture, id string) *event.Event {
	t.Helper()
	lane, raw, err := fx.outboxStore.LatestAgentSnapshot(t.Context(), id)
	require.NoError(t, err)
	var payload service.OutboxPayload
	require.NoError(t, json.Unmarshal(raw, &payload))
	inner, err := event.DecodeAgentEvent(lane, payload.InnerEventCanonical)
	require.NoError(t, err)
	return inner
}

func TestExternalIdentityActivationRetirementAndRecovery(t *testing.T) {
	fx := newRegFixture(t)
	ctx := t.Context()
	svc := fx.svc
	leaf, chain := buildSelfSignedServerCert(t, fx.req.AnsName.FQDN())
	fx.req.IdentityCertificatePEM, fx.req.IdentityCertificateChainPEM = leaf, chain
	_, err := svc.RegisterAgent(ctx, fx.req)
	require.ErrorIs(t, err, domain.ErrValidation)
	fx.req.IdentityCSRPEM, fx.req.IdentityCertificatePEM = "", ""
	_, err = svc.RegisterAgent(ctx, fx.req)
	require.ErrorIs(t, err, domain.ErrValidation)
	fx.req.IdentityCertificatePEM = leaf
	fx.req.ServerCsrPEM, fx.req.ServerCertificatePEM = "", leaf
	fx.req.ServerCertificateChainPEM = chain
	res, err := svc.RegisterAgent(ctx, fx.req)
	require.NoError(t, err)
	id := res.Registration.AgentID
	certs, err := svc.IdentityCertificates(ctx, id)
	require.NoError(t, err)
	require.Empty(t, certs)
	_, err = svc.VerifyACME(ctx, id)
	require.NoError(t, err)
	_, err = svc.VerifyDNS(ctx, id)
	require.NoError(t, err)

	parsed, err := anscrypto.ParseCertificatePEM(leaf)
	require.NoError(t, err)
	fp := anscrypto.CertificateFingerprint(parsed)
	a := latestBindingEvent(t, fx, id).Attestations
	require.Len(t, a.IdentityCerts, 1)
	require.Len(t, a.ServerCerts, 1)
	require.Equal(t, "SHA256:"+fp, a.ServerCerts[0].Fingerprint)
	info := a.IdentityCerts[0]
	require.Equal(t, "SHA256:"+fp, info.Fingerprint)
	require.Equal(t, "X509-EXTERNAL", info.CertType)
	require.Equal(t, "unknown", info.IssuerRevocationStatus)
	require.NotNil(t, info.SharedKey)
	require.False(t, *info.SharedKey)
	require.Equal(t, parsed.NotAfter.Format(time.RFC3339), info.NotAfter)

	log, tokens, pub := newRenewalTestLog(t, fx)
	initial := fx.sealer.sealed()[0]
	appendRenewalTestEvent(t, log, initial.SchemaVersion, initial.InnerCanonical, initial.ProducerSig)
	invalidateProofs(t, fx)
	replacement, _ := buildSelfSignedServerCert(t, fx.req.AnsName.FQDN())
	_, err = svc.ImportIdentityCertificate(ctx, id, replacement, "")
	require.ErrorIs(t, err, domain.ErrConflict)
	require.NoError(t, svc.RetireCertificate(ctx, id, domain.CertTypeServer, fp))
	require.NoError(t, svc.RetireCertificate(ctx, id, domain.CertTypeServer, fp))
	empty := latestBindingEvent(t, fx, id)
	require.Equal(t, empty.Timestamp, empty.ExpiresAt)
	require.NotNil(t, empty.Attestations.ServerCerts)
	require.Empty(t, empty.Attestations.ServerCerts)
	require.Equal(t, a.IdentityCerts, empty.Attestations.IdentityCerts)
	require.Equal(t, a.DomainValidation, empty.Attestations.DomainValidation)
	publishRenewalTestOutbox(t, fx, log)
	status, err := tlservice.NewBadgeService(log).StatusOf(ctx, id)
	require.NoError(t, err)
	require.Equal(t, tlservice.BadgeExpired, status)
	_, err = tokens.ForAgent(ctx, id)
	require.ErrorIs(t, err, tlservice.ErrStatusTokenNotIssued)

	require.NoError(t, svc.RetireCertificate(ctx, id, domain.CertTypeIdentity, fp))
	empty = latestBindingEvent(t, fx, id)
	require.Equal(t, empty.Timestamp, empty.ExpiresAt)
	require.Empty(t, empty.Attestations.IdentityCerts)
	publishRenewalTestOutbox(t, fx, log)
	renewTestCertificate(t, fx, id, "server", "CSR")
	publishRenewalTestOutbox(t, fx, log)
	token, err := tokens.ForAgent(ctx, id)
	require.NoError(t, err)
	claims, err := receipt.VerifyStatusToken(token.Bytes, pub)
	require.NoError(t, err)
	require.Empty(t, claims.ValidIdentityCerts)
	require.Len(t, claims.ValidServerCerts, 1)
	require.NotEqual(t, "SHA256:"+fp, claims.ValidServerCerts[0].Fingerprint)
	got, err := svc.ImportIdentityCertificate(ctx, id, replacement, "")
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(got, "SHA256:"))
	publishRenewalTestOutbox(t, fx, log)
	token, err = tokens.ForAgent(ctx, id)
	require.NoError(t, err)
	claims, err = receipt.VerifyStatusToken(token.Bytes, pub)
	require.NoError(t, err)
	require.Len(t, claims.ValidIdentityCerts, 1)
	require.Equal(t, got, claims.ValidIdentityCerts[0].Fingerprint)
	_, err = svc.Revoke(ctx, id, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
	require.NoError(t, err)
	replacementCert, err := anscrypto.ParseCertificatePEM(replacement)
	require.NoError(t, err)
	require.False(t, selfCAOf(t, fx).IsRevoked(replacementCert.SerialNumber.Text(16)))
}

func TestIdentityKeyOwnershipAcrossDistinctLeaves(t *testing.T) {
	fx := newRegFixture(t)
	ctx := t.Context()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	issue := func(host string, serial int64) string {
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{host},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		require.NoError(t, err)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}

	fx.req.IdentityCSRPEM = ""
	fx.req.IdentityCertificatePEM = issue(fx.req.AnsName.FQDN(), 1)
	first := registerAndActivate(t, fx, fx.svc)
	fx.req.AnsName, err = domain.NewVersionlessAnsName(fx.req.AnsName.FQDN())
	require.NoError(t, err)
	fx.req.IdentityCertificatePEM = issue(fx.req.AnsName.FQDN(), 2)
	second := registerAndActivate(t, fx, fx.svc)
	one := latestBindingEvent(t, fx, first).Attestations.IdentityCerts[0]
	two := latestBindingEvent(t, fx, second).Attestations.IdentityCerts[0]
	require.NotEqual(t, one.Fingerprint, two.Fingerprint)
	require.False(t, *one.SharedKey)
	require.True(t, *two.SharedKey)

	const otherHost = "other.example.com"
	fx.req.OwnerID = "different-owner"
	fx.req.AnsName, err = domain.NewVersionlessAnsName(otherHost)
	require.NoError(t, err)
	fx.req.Endpoints[0].AgentURL = "https://" + otherHost + "/mcp"
	fx.req.ServerCsrPEM = testServerCSR(t, otherHost)
	fx.req.IdentityCertificatePEM = ""
	third := registerAndActivate(t, fx, fx.svc)
	thirdLeaf := issue(otherHost, 3)
	for _, pair := range []struct{ id, fp string }{{first, one.Fingerprint}, {second, two.Fingerprint}} {
		_, err = fx.svc.ImportIdentityCertificate(ctx, third, thirdLeaf, "")
		require.ErrorIs(t, err, domain.ErrConflict)
		require.Empty(t, latestBindingEvent(t, fx, third).Attestations.IdentityCerts)
		require.NoError(t, fx.svc.RetireCertificate(ctx, pair.id, domain.CertTypeIdentity, strings.TrimPrefix(pair.fp, "SHA256:")))
	}
	_, err = fx.svc.ImportIdentityCertificate(ctx, third, thirdLeaf, "")
	require.NoError(t, err)
	require.False(t, *latestBindingEvent(t, fx, third).Attestations.IdentityCerts[0].SharedKey)
}

func TestPendingServerOrderCannotRestoreRetiredCertificate(t *testing.T) {
	fx := newRegFixture(t)
	ctx := t.Context()
	id := registerAndActivate(t, fx, fx.svc)
	servers, err := fx.byoc.FindByAgentID(ctx, id)
	require.NoError(t, err)
	leaf := servers[0]
	input := service.SubmitRenewalInput{ServerCertificatePEM: leaf.LeafCertificatePEM, ServerCertificateChainPEM: leaf.ChainCertificatesPEM}
	_, err = fx.svc.SubmitServerCertRenewal(ctx, id, input)
	require.NoError(t, err)
	_, err = fx.svc.VerifyRenewalACME(ctx, id)
	require.NoError(t, err)
	rows, err := fx.outboxStore.Ready(ctx, 10)
	require.NoError(t, err)
	require.Empty(t, rows)
	_, err = fx.svc.SubmitServerCertRenewal(ctx, id, input)
	require.NoError(t, err)
	require.NoError(t, fx.svc.RetireCertificate(ctx, id, domain.CertTypeServer, leaf.Fingerprint))
	_, err = fx.svc.VerifyRenewalACME(ctx, id)
	require.ErrorIs(t, err, domain.ErrConflict)
	require.NoError(t, fx.svc.CancelServerCertRenewal(ctx, id))
	assertRenewalSnapshot(t, fx, event.SchemaVersionV3, 1, 0)
	_, err = fx.byoc.FindLatestValidByAgentID(ctx, id)
	require.ErrorIs(t, err, domain.ErrNotFound)
}

func TestFirstV3RetirementWithLegacyEvidence(t *testing.T) {
	fx := newRegFixture(t)
	ctx := t.Context()
	id := registerAndActivate(t, fx, fx.svc)
	legacy := latestBindingEvent(t, fx, id)
	a := legacy.Attestations
	require.NotNil(t, a.IdentityCerts[0].SharedKey)
	require.False(t, *a.IdentityCerts[0].SharedKey)
	a.DomainValidation = ""
	a.IdentityCerts[0].SharedKey = nil
	a.IdentityCerts[0].CertType = "X509-DV-CLIENT"
	a.MetadataHashes = map[string]string{"MCP": "SHA256:" + strings.Repeat("ab", 32)}
	a.DNSRecordsProvisioned = append(a.DNSRecordsProvisioned, event.DNSRecord{
		Name: "_443._tcp.agent.example.com", Type: "TLSA", Data: "3 0 1 " + strings.Repeat("12", 32),
	})
	raw, err := event.CanonicalizeEvent(legacy)
	require.NoError(t, err)
	sig, err := anscrypto.SignDetachedJWS(ctx, fx.signer.KeyManager, fx.signer.KeyID,
		anscrypto.JWSProtectedHeader{RAID: fx.signer.RaID, Typ: "JWT", Timestamp: time.Now().Unix()}, raw)
	require.NoError(t, err)
	log, _, _ := newRenewalTestLog(t, fx)
	logID := appendRenewalTestEvent(t, log, "V2", raw, sig)
	payload, err := json.Marshal(service.OutboxPayload{InnerEventCanonical: raw, ProducerSignature: sig})
	require.NoError(t, err)
	_, err = fx.db.DBX().Exec(`UPDATE outbox_events SET schema_version='V2',payload_json=?,log_id=? WHERE agent_id=?`, payload, logID, id)
	require.NoError(t, err)
	invalidateProofs(t, fx)
	server := strings.TrimPrefix(a.ServerCerts[0].Fingerprint, "SHA256:")
	require.NoError(t, fx.svc.RetireCertificate(ctx, id, domain.CertTypeServer, server))
	renewal := latestBindingEvent(t, fx, id)
	require.Empty(t, renewal.Attestations.DomainValidation)
	require.Equal(t, a.IdentityCerts, renewal.Attestations.IdentityCerts)
	require.Equal(t, a.MetadataHashes, renewal.Attestations.MetadataHashes)
	require.Equal(t, a.ManagedDNS(), renewal.Attestations.DNSRecordsProvisioned)
	require.NotNil(t, renewal.Attestations.ServerCerts)
	require.Empty(t, renewal.Attestations.ServerCerts)
	require.Equal(t, renewal.Timestamp, renewal.ExpiresAt)
	publishRenewalTestOutbox(t, fx, log)
	require.Equal(t, logID, appendRenewalTestEvent(t, log, "V2", raw, sig))
}

func TestRetireWithoutSignedEvidencePreservesBinding(t *testing.T) {
	fx := newRegFixture(t)
	ctx := t.Context()
	id := registerAndActivate(t, fx, fx.svc)
	a := latestBindingEvent(t, fx, id).Attestations
	server := strings.TrimPrefix(a.ServerCerts[0].Fingerprint, "SHA256:")
	_, err := fx.db.DBX().Exec("DELETE FROM outbox_events; DELETE FROM activation_seals")
	require.NoError(t, err)
	err = fx.svc.RetireCertificate(ctx, id, domain.CertTypeServer, server)
	require.ErrorIs(t, err, domain.ErrConflict)
	status, err := fx.byoc.BindingStatus(ctx, id, server)
	require.NoError(t, err)
	require.Equal(t, domain.CertStatusValid, status)
}

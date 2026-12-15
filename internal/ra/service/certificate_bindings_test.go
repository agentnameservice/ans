package service_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/agentnameservice/ans/internal/adapter/tlclient"
	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/ra/outbox"
	"github.com/agentnameservice/ans/internal/ra/service"
	"github.com/agentnameservice/ans/internal/tl/event"
	tlhandler "github.com/agentnameservice/ans/internal/tl/handler"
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

func signLegacyEvent(t *testing.T, fx *regFixture, ev *event.Event) service.OutboxPayload {
	t.Helper()
	for i := range ev.Attestations.IdentityCerts {
		ev.Attestations.IdentityCerts[i].SharedKey = nil
	}
	raw, err := event.CanonicalizeEvent(ev)
	require.NoError(t, err)
	sig, err := fx.signer.Sign(t.Context(), raw, time.Now())
	require.NoError(t, err)
	return service.OutboxPayload{InnerEventCanonical: raw, ProducerSignature: sig}
}

func publishLegacyActivation(t *testing.T, fx *regFixture, log *tlservice.LogService, activation *event.Event) (service.OutboxPayload, string) {
	t.Helper()
	sealed := signLegacyEvent(t, fx, activation)
	logID := appendRenewalTestEvent(t, log, "V2", sealed.InnerEventCanonical, sealed.ProducerSignature)
	payload, err := json.Marshal(sealed)
	require.NoError(t, err)
	_, err = fx.db.DBX().Exec(`UPDATE outbox_events SET schema_version='V2',payload_json=?,log_id=? WHERE agent_id=?`, payload, logID, activation.AnsID)
	require.NoError(t, err)
	return sealed, logID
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
	a.IdentityCerts[0].CertType = "X509-DV-CLIENT"
	a.MetadataHashes = map[string]string{"MCP": "SHA256:" + strings.Repeat("ab", 32)}
	a.DNSRecordsProvisioned = append(a.DNSRecordsProvisioned, event.DNSRecord{
		Name: "_443._tcp.agent.example.com", Type: "TLSA", Data: "3 0 1 " + strings.Repeat("12", 32),
	})
	log, _, _ := newRenewalTestLog(t, fx)
	sealed, logID := publishLegacyActivation(t, fx, log, legacy)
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
	require.Equal(t, logID, appendRenewalTestEvent(t, log, "V2", sealed.InnerEventCanonical, sealed.ProducerSignature))
}

func TestWorkerCorrectsOnlyConfirmedUnsealedRenewal(t *testing.T) {
	ctx := t.Context()
	fx := newRegFixture(t)
	id := registerAndActivate(t, fx, fx.svc)
	log, tokens, pub := newRenewalTestLog(t, fx)
	_, activationID := publishLegacyActivation(t, fx, log, latestBindingEvent(t, fx, id))
	renewTestCertificate(t, fx, id, "identity", "CSR")
	renewal := latestBindingEvent(t, fx, id)
	renewal.ExpiresAt = "2037-02-01T00:00:00Z"
	original := signLegacyEvent(t, fx, renewal)
	payload, err := json.Marshal(original)
	require.NoError(t, err)
	var rowID int64
	require.NoError(t, fx.db.DBX().Get(&rowID, `UPDATE outbox_events SET schema_version='V2',payload_json=?
		WHERE agent_id=? AND sent_at_ms IS NULL RETURNING id`, payload, id))

	h := tlhandler.NewHandlers(log, nil, nil, nil, nil, nil, nil, nil)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/internal/agents/event", h.AppendEventV2)
	mux.HandleFunc("POST /v3/internal/agents/event", h.AppendEventV3)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	client := tlclient.New(srv.URL, "test", 5*time.Second)
	_, err = client.Append(ctx, "V2", original.InnerEventCanonical, original.ProducerSignature)
	require.True(t, tlclient.ConfirmedRejection(err, original.InnerEventCanonical), "%v", err)
	prior, err := log.LatestEventByAgent(ctx, id)
	require.NoError(t, err)
	require.Equal(t, activationID, prior.LogID)

	invalidateProofs(t, fx)
	ok, err := fx.outboxStore.Acquire(ctx, rowID, 0, "worker", time.Minute)
	require.NoError(t, err)
	require.True(t, ok)
	mustErrCode(t, fx.svc.CorrectRejectedRenewal(ctx, id, rowID, "worker"), "DOMAIN_VALIDATION_REQUIRED")
	lane, pending, err := fx.outboxStore.LatestAgentSnapshot(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "V2", lane)
	require.Equal(t, payload, pending)

	challenge, err := fx.svc.StartDomainValidation(ctx, fx.req.OwnerID, id, "", domain.ChallengeTypeDNS01)
	require.NoError(t, err)
	_, err = fx.svc.CompleteDomainValidation(ctx, fx.req.OwnerID, id, challenge.ID)
	require.NoError(t, err)
	_, err = fx.db.DBX().Exec("UPDATE outbox_events SET claimed_until_ms=0 WHERE id=?", rowID)
	require.NoError(t, err)
	worker := outbox.NewWorker(fx.outboxStore, client, zerolog.Nop(), outbox.Options{
		CorrectRejectedRenewal: fx.svc.CorrectRejectedRenewal, PollInterval: 10 * time.Millisecond,
	})
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- worker.Run(runCtx) }()
	t.Cleanup(func() { cancel(); require.NoError(t, <-done) })
	require.Eventually(t, func() bool {
		b, err := fx.outboxStore.Backlog(ctx)
		return err == nil && b.Pending == 0 && b.Dead == 0
	}, 5*time.Second, 10*time.Millisecond)
	var audit []byte
	require.NoError(t, fx.db.DBX().Get(&audit, `SELECT payload_json FROM outbox_events
		WHERE id=? AND schema_version='V2' AND cancelled_at_ms IS NOT NULL AND sent_at_ms IS NULL`, rowID))
	require.Equal(t, payload, audit)
	latest, err := log.LatestEventByAgent(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "V3", latest.SchemaVersion)
	require.Equal(t, prior.LeafIndex+1, latest.LeafIndex)
	token, err := tokens.ForAgent(ctx, id)
	require.NoError(t, err)
	claims, err := receipt.VerifyStatusToken(token.Bytes, pub)
	require.NoError(t, err)
	require.Len(t, claims.ValidIdentityCerts, 2)
	require.Len(t, claims.ValidServerCerts, 1)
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

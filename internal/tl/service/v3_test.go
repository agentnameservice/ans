package service_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	sqlitetl "github.com/agentnameservice/ans/internal/adapter/store/sqlitetl"
	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/tl/event"
	"github.com/agentnameservice/ans/internal/tl/producerkey"
	"github.com/agentnameservice/ans/internal/tl/receipt"
	"github.com/agentnameservice/ans/internal/tl/service"
)

func (tb *receiptTestbed) signedInput(t *testing.T) service.AppendInput {
	t.Helper()
	body, sig := tb.signedFixtureBody(t)
	return service.AppendInput{RawBody: body, ProducerSignature: sig}
}

func setV3Registration(tb *receiptTestbed) {
	tb.inner.Agent.Version = ""
	tb.inner.AnsName = "ans://" + tb.inner.Agent.Host
	tb.inner.ExpiresAt = "2031-01-01T00:00:00Z"
	tb.inner.Attestations = &event.Attestations{
		DomainValidation:      "ACME-DNS-01",
		DNSRecordsProvisioned: []event.DNSRecord{{Name: "_ans-badge." + tb.inner.Agent.Host, Type: "TXT", Data: "v=ans-badge1; url=https://tl.example.com/badge"}},
		IdentityCerts:         []event.CertificateInfo{},
		ServerCerts: []event.CertificateInfo{{
			Fingerprint: fmt.Sprintf("SHA256:%064x", 1), CertType: "X509-DV-SERVER", NotAfter: tb.inner.ExpiresAt,
		}},
	}
}

func TestV3ReassignmentRequiresSealedRevocationAndNewID(t *testing.T) {
	tb := newReceiptTestbed(t)
	setV3Registration(tb)
	original := tb.signedInput(t)
	first, err := tb.logSvc.AppendV3(t.Context(), original)
	require.NoError(t, err)
	registration := tb.inner
	tb.inner.AnsID = "10000000-0000-4000-8000-000000000020"
	successor := tb.signedInput(t)
	_, err = tb.logSvc.AppendV3(t.Context(), successor)
	require.ErrorIs(t, err, domain.ErrConflict)
	tb.inner = registration
	tb.inner.EventType = event.TypeAgentRevoked
	tb.inner.Attestations = nil
	tb.inner.ExpiresAt = ""
	tb.inner.RevokedAt = tb.inner.Timestamp
	tb.inner.RevocationReasonCode = "SUPERSEDED"
	_, err = tb.logSvc.AppendV3(t.Context(), tb.signedInput(t))
	require.NoError(t, err)
	_, err = tb.logSvc.AppendV3(t.Context(), successor)
	require.NoError(t, err)
	retry, err := tb.logSvc.AppendV3(t.Context(), original)
	require.NoError(t, err)
	require.True(t, retry.Duplicate)
	require.Equal(t, first.LogID, retry.LogID)
	badges := service.NewBadgeService(tb.logSvc)
	status, err := badges.StatusOf(t.Context(), registration.AnsID)
	require.NoError(t, err)
	require.Equal(t, service.BadgeRevoked, status)
	status, err = badges.StatusOf(t.Context(), "10000000-0000-4000-8000-000000000020")
	require.NoError(t, err)
	require.Equal(t, service.BadgeActive, status)
	assertTreeSize(t, tb, 3)
}

func TestV3UpgradePreservesLegacyRetryAndAllowsRecovery(t *testing.T) {
	tb := newReceiptTestbed(t)
	setV3Registration(tb)
	tb.inner.Agent.Version = "0.0.0"
	tb.inner.AnsName = "ans://v0.0.0." + tb.inner.Agent.Host
	a := tb.inner.Attestations
	a.IdentityCerts = nil
	a.DNSRecordsProvisioned = append(a.DNSRecordsProvisioned, event.DNSRecord{Type: "TLSA", Name: "_443._tcp.rcpt.example.com", Data: "3 0 1 ab"})
	legacy := tb.signedInput(t)
	first, err := tb.logSvc.AppendV2(t.Context(), legacy)
	require.NoError(t, err)
	original, err := sqlitetl.NewEventStore(tb.db).GetEventByLeafIndex(t.Context(), first.LeafIndex)
	require.NoError(t, err)

	tb.inner.EventType = event.TypeAgentRenewed
	tb.inner.RenewalStatus = "SUCCESS"
	a.IdentityCerts = []event.CertificateInfo{}
	a.DNSRecordsProvisioned = a.ManagedDNS()
	servers, expiry := a.ServerCerts, tb.inner.ExpiresAt
	a.ServerCerts = []event.CertificateInfo{}
	tb.inner.ExpiresAt = tb.inner.Timestamp
	_, err = tb.logSvc.AppendV3(t.Context(), tb.signedInput(t))
	require.NoError(t, err)
	badge := service.NewBadgeService(tb.logSvc)
	status, err := badge.StatusOf(t.Context(), tb.inner.AnsID)
	require.NoError(t, err)
	require.Equal(t, service.BadgeExpired, status)
	gen, err := receipt.NewKeyManagerStatusTokenGenerator(t.Context(), tb.tlKM, "tl-receipt", time.Hour)
	require.NoError(t, err)
	tokens := service.NewStatusTokenService(tb.logSvc, gen)
	_, err = tokens.ForAgent(t.Context(), tb.inner.AnsID)
	require.ErrorIs(t, err, service.ErrStatusTokenNotIssued)

	a.ServerCerts, tb.inner.ExpiresAt = servers, expiry
	tb.inner.Timestamp = "2026-04-18T00:00:00Z"
	_, err = tb.logSvc.AppendV2(t.Context(), tb.signedInput(t))
	require.ErrorIs(t, err, domain.ErrConflict)
	retry, err := tb.logSvc.AppendV2(t.Context(), legacy)
	require.NoError(t, err)
	require.True(t, retry.Duplicate)
	require.Equal(t, first.LogID, retry.LogID)
	shared := false
	a.IdentityCerts = []event.CertificateInfo{{Fingerprint: fmt.Sprintf("SHA256:%064x", 2), CertType: "X509-EXTERNAL",
		SharedKey: &shared, IssuerRevocationStatus: "unknown", NotAfter: expiry}}
	_, err = tb.logSvc.AppendV3(t.Context(), tb.signedInput(t))
	require.NoError(t, err)
	token, err := tokens.ForAgent(t.Context(), tb.inner.AnsID)
	require.NoError(t, err)
	payload, err := receipt.VerifyStatusToken(token.Bytes, tb.receiptPub)
	require.NoError(t, err)
	require.Equal(t, tb.inner.AnsName, payload.ANSName)
	require.Len(t, payload.ValidIdentityCerts, 1)
	require.Equal(t, "X509-EXTERNAL", payload.ValidIdentityCerts[0].CertType)
	require.Len(t, payload.ValidServerCerts, 1)

	_, err = tb.db.DBX().Exec("DELETE FROM tl_events")
	require.NoError(t, err)
	require.NoError(t, tb.logSvc.RecoverIndex(t.Context()))
	restored, err := sqlitetl.NewEventStore(tb.db).GetEventByLeafIndex(t.Context(), first.LeafIndex)
	require.NoError(t, err)
	require.Equal(t, original.RawEvent, restored.RawEvent)
	history, err := badge.Audit(t.Context(), tb.inner.AnsID, 10, 0)
	require.NoError(t, err)
	require.Len(t, history, 3)
	require.Equal(t, "V2", history[2].SchemaVersion)
	require.Equal(t, "V3", history[0].SchemaVersion)
}

func TestHistoricalRenewalReadAndRetryBeforeAdmission(t *testing.T) {
	tb := newReceiptTestbed(t)
	setV3Registration(tb)
	tb.inner.Agent.Version = "1.0.0"
	tb.inner.AnsName = "ans://v1.0.0." + tb.inner.Agent.Host
	tb.inner.Attestations.IdentityCerts = nil
	first := appendFixture(t, tb)
	tb.inner.EventType = event.TypeAgentRenewed
	tb.inner.Attestations.ServerCerts[0].Fingerprint = fmt.Sprintf("SHA256:%064x", 9)
	in := tb.signedInput(t)
	_, err := tb.logSvc.AppendV2(t.Context(), in)
	require.ErrorIs(t, err, domain.ErrValidation)
	// Model a producer event already sealed by the previous version.
	env := event.BuildEnvelope("02000000-0000-7000-8000-000000000002", &tb.inner, tb.producerID, in.ProducerSignature)
	signing, err := env.SigningInput()
	require.NoError(t, err)
	env.Signature, err = anscrypto.SignDetachedJWS(t.Context(), tb.tlKM, "tl-attest", anscrypto.JWSProtectedHeader{Typ: "JWT", Timestamp: time.Now().Unix(), RAID: "ans-test"}, signing)
	require.NoError(t, err)
	_, err = tb.log.Append(t.Context(), env)
	require.NoError(t, err)
	require.NoError(t, tb.logSvc.RecoverIndex(t.Context()))
	dup, err := tb.logSvc.AppendV2(t.Context(), in)
	require.NoError(t, err)
	require.True(t, dup.Duplicate)
	require.Equal(t, env.LogID(), dup.LogID)
	tb.waitCheckpointCovers(t, tb.inner.AnsID)
	badges := service.NewBadgeService(tb.logSvc)
	badge, err := badges.Get(t.Context(), tb.inner.AnsID)
	require.NoError(t, err)
	body, err := json.Marshal(badge.Payload)
	require.NoError(t, err)
	require.Contains(t, string(body), first.LogID)
	require.NotContains(t, string(body), env.LogID())
	history, err := badges.Audit(t.Context(), tb.inner.AnsID, 10, 0)
	require.NoError(t, err)
	require.Len(t, history, 2)
	generator, err := receipt.NewKeyManagerStatusTokenGenerator(t.Context(), tb.tlKM, "tl-receipt", time.Hour)
	require.NoError(t, err)
	token, err := service.NewStatusTokenService(tb.logSvc, generator).ForAgent(t.Context(), tb.inner.AnsID)
	require.NoError(t, err)
	payload, err := receipt.VerifyStatusToken(token.Bytes, tb.receiptPub)
	require.NoError(t, err)
	require.Equal(t, fmt.Sprintf("SHA256:%064x", 1), payload.ValidServerCerts[0].Fingerprint)
	assertTreeSize(t, tb, 2)
}

func TestV3RejectsIncompleteOrInconsistentEvidence(t *testing.T) {
	tb := newReceiptTestbed(t)
	for _, edit := range []func(){
		func() { tb.inner.Agent.Host = "other.example.com" },
		func() { tb.inner.Attestations.IdentityCerts = nil },
		func() { tb.inner.Attestations.ServerCerts = nil },
		func() { tb.inner.Attestations.DNSRecordsProvisioned[0].Type = "TLSA" },
		func() { tb.inner.ExpiresAt = tb.inner.IssuedAt },
		func() { tb.inner.Attestations.DomainValidation = "" },
		func() { tb.inner.Attestations.ServerCerts[0].Fingerprint = "SHA256:ab" },
		func() {
			tb.inner.Attestations.IdentityCerts = []event.CertificateInfo{{CertType: "X509-EXTERNAL", Fingerprint: fmt.Sprintf("SHA256:%064x", 2), NotAfter: tb.inner.ExpiresAt}}
		},
	} {
		setV3Registration(tb)
		edit()
		_, err := tb.logSvc.AppendV3(t.Context(), tb.signedInput(t))
		if !errors.Is(err, domain.ErrValidation) {
			t.Fatalf("accepted invalid V3 %+v: %v", tb.inner, err)
		}
	}
	assertTreeSize(t, tb, 0)
}

func TestLegacyRetirementWithoutRecordedProof(t *testing.T) {
	tb := newReceiptTestbed(t)
	setV3Registration(tb)
	tb.inner.Agent.Version = "1.0.0"
	tb.inner.AnsName = "ans://v1.0.0." + tb.inner.Agent.Host
	a := tb.inner.Attestations
	a.IdentityCerts = []event.CertificateInfo{{Fingerprint: fmt.Sprintf("SHA256:%064x", 2), CertType: "X509-DV-CLIENT", NotAfter: tb.inner.ExpiresAt}}
	a.DomainValidation = ""
	appendFixture(t, tb)
	tb.inner.EventType = event.TypeAgentRenewed
	tb.inner.RenewalStatus = "SUCCESS"
	_, err := tb.logSvc.AppendV3(t.Context(), tb.signedInput(t))
	require.ErrorIs(t, err, domain.ErrValidation)
	a.IdentityCerts = []event.CertificateInfo{}
	server := a.ServerCerts[0]
	a.ServerCerts[0].Fingerprint = fmt.Sprintf("SHA256:%064x", 3)
	_, err = tb.logSvc.AppendV3(t.Context(), tb.signedInput(t))
	require.ErrorIs(t, err, domain.ErrValidation)
	a.ServerCerts[0] = server
	a.MetadataHashes = map[string]string{"MCP": server.Fingerprint}
	_, err = tb.logSvc.AppendV3(t.Context(), tb.signedInput(t))
	require.ErrorIs(t, err, domain.ErrValidation)
	a.MetadataHashes = nil
	// The same leaf can be serialized with different RFC 3339 precision
	// by the next producer. A later deadline changes the certificate fact.
	a.ServerCerts[0].NotAfter = "2031-01-01T00:00:01Z"
	tb.inner.ExpiresAt = a.ServerCerts[0].NotAfter
	_, err = tb.logSvc.AppendV3(t.Context(), tb.signedInput(t))
	require.ErrorIs(t, err, domain.ErrValidation)
	a.ServerCerts[0].NotAfter = "2031-01-01T00:00:00.000000Z"
	tb.inner.ExpiresAt = server.NotAfter
	_, err = tb.logSvc.AppendV3(t.Context(), tb.signedInput(t))
	require.NoError(t, err)
	assertTreeSize(t, tb, 2)
}

func TestV3HandoffToAnotherEnrolledRuntime(t *testing.T) {
	for _, originalLane := range []string{"V2", "V3"} {
		for _, kind := range []event.Type{event.TypeAgentRenewed, event.TypeAgentRevoked} {
			t.Run(originalLane+"/"+string(kind), func(t *testing.T) {
				tb := newReceiptTestbed(t)
				ctx := t.Context()
				setV3Registration(tb)
				appendOriginal := tb.logSvc.AppendV3
				if originalLane == "V2" {
					tb.inner.Agent.Version = "1.0.0"
					tb.inner.AnsName = "ans://v1.0.0." + tb.inner.Agent.Host
					appendOriginal = tb.logSvc.AppendV2
				}
				original := tb.signedInput(t)
				first, err := appendOriginal(ctx, original)
				require.NoError(t, err)
				newKey, pub := newTestKM(t, "second-key")
				tb.raID, tb.producerID, tb.producerKM = "second-instance", "second-key", newKey
				tb.inner.EventType = kind
				if kind == event.TypeAgentRevoked {
					tb.inner.Attestations = nil
					tb.inner.ExpiresAt = ""
					tb.inner.RevokedAt = tb.inner.Timestamp
					tb.inner.RevocationReasonCode = "SUPERSEDED"
				} else {
					tb.inner.RenewalStatus = "SUCCESS"
					tb.inner.Attestations.ServerCerts[0].Fingerprint = fmt.Sprintf("SHA256:%064x", 2)
				}
				tb.inner.RaID = tb.raID
				next := tb.signedInput(t)
				_, err = tb.logSvc.AppendV3(ctx, next)
				require.ErrorContains(t, err, service.CodeNotFoundProducerKey)
				require.NoError(t, tb.producers.Add(producerkey.Entry{RaID: tb.raID, KeyID: tb.producerID, PublicKeyPEM: pub, Algorithm: "ES256"}))
				tb.inner.RaID = "wrong-instance"
				_, err = tb.logSvc.AppendV3(ctx, tb.signedInput(t))
				require.ErrorContains(t, err, "RAID_MISMATCH")
				tb.inner.RaID = tb.raID
				_, err = tb.logSvc.AppendV3(ctx, next)
				require.NoError(t, err)
				retry, err := appendOriginal(ctx, original)
				require.NoError(t, err)
				require.True(t, retry.Duplicate)
				require.Equal(t, first.LogID, retry.LogID)
				require.NoError(t, tb.producers.Revoke(tb.raID, tb.producerID))
				_, err = tb.logSvc.AppendV3(ctx, next)
				require.ErrorContains(t, err, service.CodeNotFoundProducerKey)
				assertTreeSize(t, tb, 2)
			})
		}
	}
}

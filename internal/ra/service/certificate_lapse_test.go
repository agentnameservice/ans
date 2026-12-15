package service_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentnameservice/ans/internal/adapter/keymanager"
	sqlitetl "github.com/agentnameservice/ans/internal/adapter/store/sqlitetl"
	"github.com/agentnameservice/ans/internal/port"
	"github.com/agentnameservice/ans/internal/ra/service"
	"github.com/agentnameservice/ans/internal/tl/logstore"
	"github.com/agentnameservice/ans/internal/tl/producerkey"
	"github.com/agentnameservice/ans/internal/tl/receipt"
	tlservice "github.com/agentnameservice/ans/internal/tl/service"
)

// Drive real RA issuance and SQLite outbox snapshots into the real TL.
// Renewing one family must succeed while the other remains lapsed. A later
// renewal of the lapsed family restores current status without trusting its
// expired predecessor.
func TestCertificateRenewal_PreservesLapsedOtherFamily(t *testing.T) {
	for _, kind := range []string{"CSR", "BYOC"} {
		for _, lapsedFamily := range []string{"identity", "server"} {
			t.Run(kind+"/lapsed-"+lapsedFamily, func(t *testing.T) {
				ctx := context.Background()
				fx := newRegFixture(t)
				// Age the stored leaves before signing the activation so their
				// notAfter values stay immutable across the entire history.
				start := time.Now().UTC().Truncate(time.Second).Add(-2 * time.Minute)
				fx.svc.WithClock(func() time.Time { return start })
				id := driveToPendingDNS(t, fx)
				expiredAt := start.Add(time.Minute)
				if _, err := fx.db.DBX().Exec("UPDATE issued_certificates SET issue_timestamp_ms=?; UPDATE byoc_certificates SET valid_from_ms=?", start.UnixMilli(), start.UnixMilli()); err != nil {
					t.Fatal(err)
				}
				expireCertificateFamily(t, fx, id, lapsedFamily, expiredAt)
				if _, err := fx.svc.VerifyDNS(ctx, id); err != nil {
					t.Fatal(err)
				}
				fx.svc.WithClock(time.Now)
				var activation renewalTestSnapshot
				if err := json.Unmarshal(fx.sealer.sealed()[0].InnerCanonical, &activation); err != nil {
					t.Fatal(err)
				}
				lapsedFingerprint := activation.certificates(lapsedFamily)[0].Fingerprint
				log, tokens, pub := newRenewalTestLog(t, fx)
				for _, initial := range fx.sealer.sealed() {
					appendRenewalTestEvent(t, log, initial.SchemaVersion,
						initial.InnerCanonical, initial.ProducerSig)
				}

				renewedFamily := "server"
				if lapsedFamily == "server" {
					renewedFamily = "identity"
				}
				renewTestCertificate(t, fx, id, renewedFamily, kind)
				snapshot := publishRenewalTestOutbox(t, fx, log)
				if snapshot.ExpiresAt != expiredAt.Format(time.RFC3339) {
					t.Fatalf("renewal extended a lapsed registration: expiresAt=%s, want %s",
						snapshot.ExpiresAt, expiredAt.Format(time.RFC3339))
				}
				certs := snapshot.certificates(lapsedFamily)
				if len(certs) != 1 || certs[0].Fingerprint != lapsedFingerprint ||
					certs[0].NotAfter != expiredAt.Format(time.RFC3339) {
					t.Fatalf("lapsed certificate evidence was lost or changed: %+v", certs)
				}
				status, err := tlservice.NewBadgeService(log).StatusOf(ctx, id)
				if err != nil || status != tlservice.BadgeExpired {
					t.Fatalf("badge after partial renewal = %s, err=%v", status, err)
				}
				if _, err := tokens.ForAgent(ctx, id); !errors.Is(err, tlservice.ErrStatusTokenNotIssued) {
					t.Fatalf("partial renewal authorized an expired registration: %v", err)
				}

				renewTestCertificate(t, fx, id, lapsedFamily, kind)
				publishRenewalTestOutbox(t, fx, log)
				status, err = tlservice.NewBadgeService(log).StatusOf(ctx, id)
				if err != nil || status != tlservice.BadgeActive {
					t.Fatalf("badge after both families renewed = %s, err=%v", status, err)
				}
				token, err := tokens.ForAgent(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				claims, err := receipt.VerifyStatusToken(token.Bytes, pub)
				if err != nil {
					t.Fatal(err)
				}
				if claims.Status != string(tlservice.BadgeActive) ||
					len(claims.ValidIdentityCerts) == 0 || len(claims.ValidServerCerts) == 0 {
					t.Fatalf("recovered token lacks required certificate families: %+v", claims)
				}
				for _, cert := range append(claims.ValidIdentityCerts, claims.ValidServerCerts...) {
					if cert.Fingerprint == lapsedFingerprint {
						t.Fatal("recovered token authorizes the expired predecessor")
					}
				}
			})
		}
	}
}

func expireCertificateFamily(t *testing.T, fx *regFixture, id, family string, expiry time.Time) {
	t.Helper()
	ctx := t.Context()
	if family == "identity" {
		if _, err := fx.db.DBX().ExecContext(ctx,
			"UPDATE issued_certificates SET expiration_timestamp_ms = ? WHERE agent_id = ?",
			expiry.UnixMilli(), id); err != nil {
			t.Fatal(err)
		}
		return
	}
	if _, err := fx.db.DBX().ExecContext(ctx,
		"UPDATE byoc_certificates SET valid_to_ms = ? WHERE agent_id = ?",
		expiry.UnixMilli(), id); err != nil {
		t.Fatal(err)
	}
}

func renewTestCertificate(t *testing.T, fx *regFixture, id, family, kind string) {
	t.Helper()
	ctx := context.Background()
	if family == "identity" {
		csr := testCSR(t, fx.req.AnsName.String())
		_, err := fx.svc.SubmitIdentityCSR(ctx, id, csr)
		if err != nil {
			t.Fatalf("identity renewal must complete despite server lapse: %v", err)
		}
		return
	}
	if _, err := fx.svc.SubmitServerCertRenewal(ctx, id, renewalInput(t, fx, kind)); err != nil {
		t.Fatal(err)
	}
	result, err := fx.svc.VerifyRenewalACME(ctx, id)
	if err != nil {
		t.Fatalf("server renewal must complete despite identity lapse: %v", err)
	}
	if result.Renewal.CompletedAt.IsZero() {
		t.Fatal("server renewal did not complete")
	}
}

type renewalTestCertificate struct {
	Fingerprint string `json:"fingerprint"`
	NotAfter    string `json:"notAfter"`
}

type renewalTestSnapshot struct {
	EventType     string `json:"eventType"`
	RenewalStatus string `json:"renewalStatus"`
	ExpiresAt     string `json:"expiresAt"`
	Attestations  struct {
		IdentityCerts []renewalTestCertificate `json:"identityCerts"`
		ServerCerts   []renewalTestCertificate `json:"serverCerts"`
	} `json:"attestations"`
}

func (s renewalTestSnapshot) certificates(family string) []renewalTestCertificate {
	if family == "identity" {
		return s.Attestations.IdentityCerts
	}
	return s.Attestations.ServerCerts
}

func publishRenewalTestOutbox(t *testing.T, fx *regFixture, log *tlservice.LogService) renewalTestSnapshot {
	t.Helper()
	ctx := context.Background()
	rows, err := fx.outboxStore.Ready(ctx, 100)
	if err != nil || len(rows) != 1 {
		t.Fatalf("renewal outbox rows=%d, err=%v", len(rows), err)
	}
	row := rows[0]
	var payload service.OutboxPayload
	if err := json.Unmarshal(row.PayloadJSON, &payload); err != nil {
		t.Fatal(err)
	}
	var snapshot renewalTestSnapshot
	if err := json.Unmarshal(payload.InnerEventCanonical, &snapshot); err != nil {
		t.Fatal(err)
	}
	if snapshot.EventType != "AGENT_RENEWED" || snapshot.RenewalStatus != "SUCCESS" {
		t.Fatalf("renewal completion event = %+v", snapshot)
	}
	logID := appendRenewalTestEvent(t, log, row.SchemaVersion, payload.InnerEventCanonical, payload.ProducerSignature)
	if err := fx.outboxStore.MarkSent(ctx, row.ID, "", logID); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func appendRenewalTestEvent(t *testing.T, log *tlservice.LogService, lane string, body []byte, signature string) string {
	t.Helper()
	appendEvent := log.AppendV3
	if lane == "V2" {
		appendEvent = log.AppendV2
	}
	if lane == "V1" {
		appendEvent = log.AppendV1
	}
	result, err := appendEvent(context.Background(), tlservice.AppendInput{
		RawBody: body, ProducerSignature: signature,
	})
	if err != nil {
		t.Fatal(err)
	}
	return result.LogID
}

func newRenewalTestLog(t *testing.T, fx *regFixture) (*tlservice.LogService, *tlservice.StatusTokenService, *ecdsa.PublicKey) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	km, err := keymanager.NewFileKeyManager(filepath.Join(dir, "keys"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := km.EnsureKey(ctx, "tl-sign", port.AlgorithmECDSAP256); err != nil {
		t.Fatal(err)
	}
	signer, err := logstore.NewC2SPECDSASigner(ctx, km, "tl-sign", "renewal-test")
	if err != nil {
		t.Fatal(err)
	}
	lg, err := logstore.Open(ctx, logstore.Config{
		DataDir: filepath.Join(dir, "tiles"), Origin: "renewal-test",
		BatchSize: 1, BatchMaxAge: time.Millisecond, CheckpointInterval: 100 * time.Millisecond,
	}, signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := lg.Close(closeCtx); err != nil {
			t.Error(err)
		}
	})
	db, err := sqlitetl.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	keys, err := producerkey.NewMemoryStoreFromEntries([]producerkey.Entry{{
		RaID: fx.signer.RaID, KeyID: fx.signer.KeyID, Algorithm: "ES256", PublicKeyPEM: fx.signerPubPEM,
	}})
	if err != nil {
		t.Fatal(err)
	}
	log := tlservice.NewLogService(lg, sqlitetl.NewEventStore(db), sqlitetl.NewCheckpointStore(db),
		tlservice.NewProducerSigVerifier(keys), km, "tl-sign", "renewal-test")
	t.Cleanup(log.Close)
	generator, err := receipt.NewKeyManagerStatusTokenGenerator(ctx, km, "tl-sign", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := km.GetPublicKey(ctx, "tl-sign")
	if err != nil {
		t.Fatal(err)
	}
	ecdsaPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("unexpected TL key type: %T", pub)
	}
	return log, tlservice.NewStatusTokenService(log, generator), ecdsaPub
}

package service_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/agentnameservice/ans/internal/adapter/dns"
	"github.com/agentnameservice/ans/internal/adapter/store/sqlite"
	"github.com/agentnameservice/ans/internal/adapter/tlclient"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/ra/service"
	"github.com/agentnameservice/ans/internal/tl/event"
	tlservice "github.com/agentnameservice/ans/internal/tl/service"
)

func pendingVersionless(t *testing.T, fx *regFixture) string {
	t.Helper()
	name, err := domain.NewVersionlessAnsName(fx.req.AnsName.FQDN())
	require.NoError(t, err)
	fx.req.AnsName = name
	fx.req.IdentityCSRPEM = ""
	return driveToPendingDNS(t, fx)
}

func TestCancelAfterLostAcknowledgementSurvivesRestart(t *testing.T) {
	ctx := t.Context()
	fx := newRegFixture(t)
	id := pendingVersionless(t, fx)
	lost := &lostActivationAcknowledgement{}
	_, err := fx.svc.WithAgentSealer(lost).VerifyDNS(ctx, id)
	require.Error(t, err)
	// The next rejection only accounts for that attempt.
	fx.sealer.failErr = domain.ErrActivationRejected
	_, err = fx.svc.WithAgentSealer(fx.sealer).VerifyDNS(ctx, id)
	require.ErrorIs(t, err, domain.ErrActivationRejected)
	_, err = fx.svc.Revoke(ctx, id, service.RevokeInput{Reason: domain.RevocationKeyCompromise})
	require.NoError(t, err)
	_, err = fx.svc.VerifyDNS(ctx, id)
	require.Error(t, err)
	require.Len(t, lost.bodies, 1)
	_, _, err = fx.outboxStore.PrepareActivationSeal(ctx, id, "V3", []byte("{}"))
	require.ErrorIs(t, err, domain.ErrConflict)
	assertNoRenewalOutbox(t, fx.outboxStore)
	log, _, _ := newRenewalTestLog(t, fx)
	appendRenewalTestEvent(t, log, "V3", lost.bodies[0], lost.signatures[0])

	path := filepath.Join(t.TempDir(), "restart.db")
	_, err = fx.db.DBX().Exec("VACUUM INTO ?", path)
	require.NoError(t, err)
	db, err := sqlite.Open(ctx, path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	fx.db, fx.uow = db, db
	fx.agents, fx.outboxStore = sqlite.NewAgentStore(db), sqlite.NewOutboxStore(db)
	fx.certs, fx.byoc = sqlite.NewCertificateStore(db), sqlite.NewByocCertificateStore(db)
	fx.endpoints, fx.renewals = sqlite.NewEndpointStore(db), sqlite.NewRenewalStore(db)
	now := time.Now()
	svc := rebuildWithIssuer(fx, fx.serverCA, dns.NewNoopVerifier(), nil).WithClock(func() time.Time { return now })
	checkAbsent := func(_ context.Context, got, signature string) (bool, error) {
		require.Equal(t, id, got)
		require.Equal(t, lost.signatures[0], signature)
		return false, nil
	}
	require.NoError(t, svc.ReconcileCancelledActivation(ctx, checkAbsent))
	assertNoRenewalOutbox(t, fx.outboxStore)
	_, err = svc.RegisterAgent(ctx, fx.req)
	require.ErrorIs(t, err, domain.ErrConflict)

	badge, err := tlservice.NewBadgeService(log).Get(ctx, id)
	require.NoError(t, err)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/agents/"+id {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(badge)
	}))
	defer server.Close()
	client := tlclient.New(server.URL, "test", time.Second)
	ok, err := client.ConfirmActivation(ctx, id, "different")
	require.Error(t, err)
	require.False(t, ok)
	now = now.Add(time.Minute)
	require.NoError(t, svc.ReconcileCancelledActivation(ctx, client.ConfirmActivation))
	require.NoError(t, svc.ReconcileCancelledActivation(ctx, func(context.Context, string, string) (bool, error) {
		t.Fatal("resolved cancellation was processed again")
		return false, nil
	}))
	_, err = svc.RegisterAgent(ctx, fx.req)
	require.ErrorIs(t, err, domain.ErrConflict)
	// The worker uses wall time. Make the test clock's future event due.
	_, err = db.DBX().Exec("UPDATE outbox_events SET next_attempt_at_ms=0 WHERE agent_id=?", id)
	require.NoError(t, err)
	rows, err := fx.outboxStore.Ready(ctx, 10)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "AGENT_REVOKED", rows[0].EventType)
	var payload service.OutboxPayload
	require.NoError(t, json.Unmarshal(rows[0].PayloadJSON, &payload))
	var revoked event.Event
	require.NoError(t, json.Unmarshal(payload.InnerEventCanonical, &revoked))
	require.Equal(t, string(domain.RevocationKeyCompromise), revoked.RevocationReasonCode)
	logID := appendRenewalTestEvent(t, log, rows[0].SchemaVersion, payload.InnerEventCanonical, payload.ProducerSignature)
	require.NoError(t, fx.outboxStore.MarkSent(ctx, rows[0].ID, "", logID))
	status, err := tlservice.NewBadgeService(log).StatusOf(ctx, id)
	require.NoError(t, err)
	require.Equal(t, tlservice.BadgeRevoked, status)
	replacement, err := svc.RegisterAgent(ctx, fx.req)
	require.NoError(t, err)
	require.NotEqual(t, id, replacement.Registration.AgentID)
	old, err := fx.agents.FindByAgentID(ctx, id)
	require.NoError(t, err)
	require.Equal(t, domain.StatusRevoked, old.Status)
}

func TestCancelDuringSealQueuesRevocationOnce(t *testing.T) {
	fx := newRegFixture(t)
	ctx := t.Context()
	id := pendingVersionless(t, fx)
	fx.sealer.hook = func() {
		_, err := fx.svc.Revoke(ctx, id, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
		require.NoError(t, err)
	}
	_, err := fx.svc.VerifyDNS(ctx, id)
	require.ErrorIs(t, err, domain.ErrConflict)
	_, err = fx.svc.Revoke(ctx, id, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
	require.NoError(t, err)
	rows, err := fx.outboxStore.Ready(ctx, 10)
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "AGENT_REVOKED", rows[0].EventType)
	require.NoError(t, fx.svc.ReconcileCancelledActivation(ctx, func(context.Context, string, string) (bool, error) {
		t.Fatal("in-flight confirmation already resolved the cancellation")
		return false, nil
	}))
	var count int
	require.NoError(t, fx.db.DBX().Get(&count, "SELECT count(*) FROM outbox_events WHERE agent_id=?", id))
	require.Equal(t, 1, count)
}

func TestCancelAfterDefinitiveRejectionReleasesVersionlessName(t *testing.T) {
	fx := newRegFixture(t)
	ctx := t.Context()
	id := pendingVersionless(t, fx)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = fmt.Fprintf(w, `{"code":"INVALID_EVENT","details":{"unsealedEventHash":"%x"}}`, sha256.Sum256(body))
	}))
	defer server.Close()
	fx.svc.WithAgentSealer(tlclient.New(server.URL, "test", time.Second))
	_, err := fx.svc.VerifyDNS(ctx, id)
	require.ErrorIs(t, err, domain.ErrActivationRejected)
	_, err = fx.svc.Revoke(ctx, id, service.RevokeInput{Reason: domain.RevocationCessationOfOperation})
	require.NoError(t, err)
	res, err := fx.svc.RegisterAgent(ctx, fx.req)
	require.NoError(t, err)
	require.NotEqual(t, id, res.Registration.AgentID)
	assertNoRenewalOutbox(t, fx.outboxStore)
}

func TestActivationRetainsOriginalOnEnrollmentFailure(t *testing.T) {
	fx := newRegFixture(t)
	id := pendingVersionless(t, fx)
	ctx := t.Context()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"code":"NOT_FOUND_PRODUCER_KEY"}`))
	}))
	defer server.Close()
	fx.svc.WithAgentSealer(tlclient.New(server.URL, "test", time.Second))
	_, err := fx.svc.VerifyDNS(ctx, id)
	require.Error(t, err)
	require.NotErrorIs(t, err, domain.ErrActivationRejected)
	lane, prepared, err := fx.outboxStore.LoadActivationSeal(ctx, id)
	require.NoError(t, err)
	require.Equal(t, "V3", lane)
	var original service.OutboxPayload
	require.NoError(t, json.Unmarshal(prepared, &original))
	_, err = fx.svc.WithAgentSealer(fx.sealer).VerifyDNS(ctx, id)
	require.NoError(t, err)
	got := fx.sealer.sealed()
	require.Len(t, got, 1)
	require.Equal(t, []byte(original.InnerEventCanonical), got[0].InnerCanonical)
	require.Equal(t, original.ProducerSignature, got[0].ProducerSig)
}

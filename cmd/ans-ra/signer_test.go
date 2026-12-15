package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/agentnameservice/ans/internal/adapter/keymanager"
	"github.com/agentnameservice/ans/internal/adapter/store/sqlitetl"
	"github.com/agentnameservice/ans/internal/adapter/tlclient"
	"github.com/agentnameservice/ans/internal/config"
	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	tlhandler "github.com/agentnameservice/ans/internal/tl/handler"
	tlservice "github.com/agentnameservice/ans/internal/tl/service"
)

func TestProducerEnrollmentAcrossStarts(t *testing.T) {
	ctx := t.Context()
	km, err := keymanager.NewFileKeyManager(t.TempDir())
	require.NoError(t, err)
	cfg := config.SignerCfg{RaID: "operator", KeyID: "managed-signer"}
	preEnrolled, err := buildEventSigner(ctx, cfg, km, nil, zerolog.Nop())
	require.NoError(t, err)
	body := []byte(`{"eventType":"AGENT_RENEWED"}`)
	legacy, err := preEnrolled.Sign(ctx, body, time.Now())
	require.NoError(t, err)
	header, err := anscrypto.VerifyDetachedJWS(ctx, km, legacy, body)
	require.NoError(t, err)
	require.Equal(t, cfg.RaID, header.RAID)
	require.Equal(t, cfg.KeyID, header.Kid)

	db, err := sqlitetl.Open(ctx, ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	keys := sqlitetl.NewProducerKeyStore(db)
	r := chi.NewRouter()
	tlhandler.NewAdminHandlers(keys).Mount(r)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer operator-key" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		r.ServeHTTP(w, req)
	}))
	defer srv.Close()
	cfg.EnrollOnStart = true
	_, err = buildEventSigner(ctx, cfg, km, tlclient.New(srv.URL, "ingest-only", time.Second), zerolog.Nop())
	require.ErrorContains(t, err, "403")

	client := tlclient.New(srv.URL, "operator-key", time.Second)
	first, err := buildEventSigner(ctx, cfg, km, client, zerolog.Nop())
	require.NoError(t, err)
	queued, err := first.Sign(ctx, body, time.Now())
	require.NoError(t, err)
	second, err := buildEventSigner(ctx, cfg, km, client, zerolog.Nop())
	require.NoError(t, err)
	require.NotEqual(t, first.RaID, second.RaID)
	require.NotEqual(t, first.ProducerKeyID, second.ProducerKeyID)
	require.Equal(t, cfg.KeyID, second.KeyID)
	managed, err := km.ListKeys(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{cfg.KeyID}, managed)
	current, err := second.Sign(ctx, body, time.Now())
	require.NoError(t, err)
	verifier := tlservice.NewProducerSigVerifier(keys)
	ra, kid, err := verifier.Verify(ctx, queued, body)
	require.NoError(t, err)
	require.Equal(t, first.RaID, ra)
	require.Equal(t, first.ProducerKeyID, kid)
	ra, kid, err = verifier.Verify(ctx, current, body)
	require.NoError(t, err)
	require.Equal(t, second.RaID, ra)
	require.Equal(t, second.ProducerKeyID, kid)
}

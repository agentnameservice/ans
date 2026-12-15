package handler_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	anscrypto "github.com/agentnameservice/ans/internal/crypto"
)

func TestIdentityImportAndScopedRetirement(t *testing.T) {
	fx := newHandlerFixture(t)
	owner := fx.asOwner("alice")
	const host = "bindings.example.com"
	id := fx.registerAgentNoIdentityCSR(t, "alice", host, "1.0.0")
	fx.activateAgent(t, "alice", id)
	base := "/v2/ans/agents/" + id + "/certificates/"
	server, err := fx.svc.ServerCertificates(t.Context(), id)
	require.NoError(t, err)
	require.Len(t, server, 1)
	leaf := server[0].CertificatePEM
	cert, err := anscrypto.ParseCertificatePEM(leaf)
	require.NoError(t, err)
	fp := anscrypto.CertificateFingerprint(cert)

	for _, bad := range []map[string]string{
		{}, {"identityCertificateChainPEM": "alone"},
		{"identityCertificatePEM": leaf, "csrPEM": "both"},
		{"csrPEM": "only", "identityCertificateChainPEM": "orphan"},
		{"identityCertificatePEM": "invalid"},
	} {
		body, err := json.Marshal(bad)
		require.NoError(t, err)
		rec := fx.request(t, http.MethodPost, base+"identity", bytes.NewReader(body), owner)
		require.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
	}
	rec := fx.request(t, http.MethodDelete, base+"identity/"+fp, nil, owner)
	require.Equal(t, http.StatusNotFound, rec.Code)
	body, err := json.Marshal(map[string]string{"identityCertificatePEM": leaf, "identityCertificateChainPEM": server[0].ChainPEM})
	require.NoError(t, err)
	rec = fx.request(t, http.MethodPost, base+"identity", bytes.NewReader(body), fx.asOwner("bob"))
	require.Equal(t, http.StatusForbidden, rec.Code)
	for range 2 {
		rec = fx.request(t, http.MethodPost, base+"identity", bytes.NewReader(body), owner)
		require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
		require.JSONEq(t, `{"fingerprint":"SHA256:`+fp+`"}`, rec.Body.String())
	}
	for _, raw := range []string{"SHA256:" + fp, strings.Repeat("A", 64), fp[:63], strings.Repeat("g", 64)} {
		rec = fx.request(t, http.MethodDelete, base+"identity/"+raw, nil, owner)
		require.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	}
	rec = fx.request(t, http.MethodDelete, base+"identity/"+fp, nil, fx.asOwner("bob"))
	require.Equal(t, http.StatusForbidden, rec.Code)
	for range 2 {
		rec = fx.request(t, http.MethodDelete, base+"identity/"+fp, nil, owner)
		require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	}
	rec = fx.request(t, http.MethodGet, base+"identity", nil, owner)
	require.JSONEq(t, "[]", rec.Body.String())
	rec = fx.request(t, http.MethodGet, base+"server", nil, owner)
	require.Contains(t, rec.Body.String(), "BEGIN CERTIFICATE")
	for range 2 {
		rec = fx.request(t, http.MethodDelete, base+"server/"+fp, nil, owner)
		require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	}
	rec = fx.request(t, http.MethodGet, base+"server", nil, owner)
	require.JSONEq(t, "[]", rec.Body.String())
	for range 3 {
		rows, err := fx.outbox.Ready(t.Context(), 10)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		require.Equal(t, "AGENT_RENEWED", rows[0].EventType)
		require.NoError(t, fx.outbox.MarkSent(t.Context(), rows[0].ID, "", "test-log"))
	}
	rows, err := fx.outbox.Ready(t.Context(), 10)
	require.NoError(t, err)
	require.Empty(t, rows)
}

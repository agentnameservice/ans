package tlclient_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/agentnameservice/ans/internal/adapter/tlclient"
)

func TestEnrollmentRejectsUnconfirmedKeys(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"duplicate", http.StatusConflict, ""},
		{"redirect", http.StatusTemporaryRedirect, ""},
		{"malformed", http.StatusOK, "bad"},
		{"wrong key", http.StatusOK, `{"key_id":"kid","ra_id":"ra","status":"active","fingerprint":"wrong"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/internal/v1/producer-keys" {
					t.Error("followed enrollment redirect")
				}
				w.Header().Set("Location", "/other")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			client := tlclient.New(srv.URL, "test", time.Second)
			require.Error(t, client.EnrollProducer(t.Context(), "ra", "kid", key.Public()))
		})
	}
}

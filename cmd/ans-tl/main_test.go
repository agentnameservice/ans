package main

import (
	"context"
	"crypto/ecdsa"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/agentnameservice/ans/internal/adapter/keymanager"
	"github.com/agentnameservice/ans/internal/adapter/store/sqlitetl"
	"github.com/agentnameservice/ans/internal/config"
	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/tl/service"
)

func TestRun_RootKeyPublication(t *testing.T) {
	// LoadTL applies environment overrides, including paths to live storage.
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "ANS_TL_") {
			t.Setenv(name, "")
			require.NoError(t, os.Unsetenv(name))
		}
	}

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "tl.db")
	keyDir := filepath.Join(dir, "keys")
	db, err := sqlitetl.Open(t.Context(), dbPath)
	require.NoError(t, err)
	defer db.Close()
	store := sqlitetl.NewRootKeyStore(db)
	records := func() []sqlitetl.RootKeyRecord {
		t.Helper()
		rows, err := store.List(t.Context())
		require.NoError(t, err)
		return rows
	}
	configPath := func(origin, key string) string {
		t.Helper()
		path := filepath.Join(dir, key+".yaml")
		cfg := fmt.Sprintf(`auth: {static: {api-key: test}}
keys: {file: {path: %q}}
store: {sqlite: {path: %q}}
merkle:
  origin: %q
  tile-storage: {filesystem: {path: %q}}
attestation: {keyId: %q}
`, keyDir, dbPath, origin, filepath.Join(dir, "tiles"), key)
		require.NoError(t, os.WriteFile(path, []byte(cfg), 0o600))
		return path
	}
	unexpectedStart := func(context.Context, *http.Server) error {
		t.Fatal("TL unexpectedly reached HTTP startup")
		return nil
	}
	for _, origin := range []string{"ans+test", "ans test"} {
		require.ErrorContains(t, run(configPath(origin, "a"), unexpectedStart), "merkle.origin")
		require.Empty(t, records())
	}

	const origin = "ans-test"
	km, err := keymanager.NewFileKeyManager(keyDir)
	require.NoError(t, err)
	line := func(key string) string {
		t.Helper()
		pub, err := km.GetPublicKey(t.Context(), key)
		require.NoError(t, err)
		signingKey, ok := pub.(*ecdsa.PublicKey)
		require.True(t, ok)
		value, err := anscrypto.PublicKeyToVerificationLine(origin, signingKey)
		require.NoError(t, err)
		return value + "\n"
	}
	get := func(srv *http.Server) string {
		t.Helper()
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/root-keys", nil))
		require.Equal(t, http.StatusOK, rec.Code)
		return rec.Body.String()
	}

	a, b := configPath(origin, "a"), configPath(origin, "b")
	err = run(a, func(_ context.Context, srv *http.Server) error {
		before := records()
		require.Len(t, before, 1)
		require.Equal(t, line("a"), get(srv))
		require.ErrorContains(t, run(b, unexpectedStart), "another writer owns")
		require.Equal(t, before, records())
		require.Equal(t, line("a"), get(srv))
		return nil
	})
	require.NoError(t, err)

	require.ErrorIs(t, run(configPath("other-log", "c"), unexpectedStart), service.ErrRootKeyRecord)
	err = run(b, func(_ context.Context, srv *http.Server) error {
		require.Equal(t, line("a")+line("b"), get(srv))
		return nil
	})
	require.NoError(t, err)
}

// TestBuildAuth_PublicReadAnonymousPaths pins the TL's anonymous-path
// wiring through the REAL provider construction (buildAuth), not a
// bare router. Regression guard for the verified-identity read
// surface: under the shipped public-read default, a third-party
// verifier must reach /v1/identities/* with no credential — the
// feature's offline-evidence hop — while producer ingest under
// /v1/internal/* still requires the bearer key. Handler tests mount a
// bare chi.Router with no auth, so only a test at this layer catches
// a missing WithAnonymousPath entry.
func TestBuildAuth_PublicReadAnonymousPaths(t *testing.T) {
	t.Parallel()
	cfg := &config.TLConfig{}
	cfg.Auth.Type = "static"
	cfg.Auth.PublicRead = true
	cfg.Auth.Static = &config.AuthStatic{APIKey: "test-key"}

	provider, err := buildAuth(context.Background(), cfg)
	if err != nil {
		t.Fatalf("buildAuth: %v", err)
	}
	// A handler that 200s — so an anonymous pass-through yields 200,
	// and only the middleware's own 401 distinguishes a gated path.
	h := provider.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cases := []struct {
		path    string
		anon    bool // true = reachable with no Authorization header
		comment string
	}{
		{"/v1/agents/01HX/badge", true, "agent badge — reference parity"},
		{"/v1/identities/01HX", true, "identity badge — the verifier's who-hop"},
		{"/v1/identities/01HX/audit", true, "identity audit"},
		{"/v1/identities/01HX/receipt", true, "identity receipt"},
		{"/v1/identities/01HX/agents", true, "reverse join"},
		{"/v1/log/checkpoint", true, "log read"},
		{"/checkpoint", true, "raw checkpoint"},
		{"/root-keys", true, "verification keys"},
		{"/tile/0/0", true, "tlog tiles"},
		{"/v1/internal/identities/event", false, "identity ingest — bearer required"},
		{"/v1/internal/agents/event", false, "agent ingest — bearer required"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil) // no Authorization header
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		anon := rec.Code != http.StatusUnauthorized
		if anon != tc.anon {
			t.Errorf("%s (%s): anonymous=%v (status %d), want anonymous=%v",
				tc.path, tc.comment, anon, rec.Code, tc.anon)
		}
	}
}

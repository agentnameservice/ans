package sqlite

import (
	"encoding/pem"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
)

func openV021(t *testing.T, path string) *sqlx.DB {
	t.Helper()
	ctx := t.Context()
	old, err := sqlx.ConnectContext(ctx, "sqlite", path+"?_pragma=foreign_keys(1)")
	require.NoError(t, err)
	_, err = old.Exec("CREATE TABLE schema_migrations (version TEXT PRIMARY KEY, applied_at_ms INTEGER NOT NULL)")
	require.NoError(t, err)
	files, err := migrationsFS.ReadDir("migrations")
	require.NoError(t, err)
	for _, f := range files {
		if f.Name() >= "016" {
			break
		}
		sql, err := migrationsFS.ReadFile("migrations/" + f.Name())
		require.NoError(t, err)
		_, err = old.Exec(string(sql))
		require.NoError(t, err, f.Name())
		_, err = old.Exec("INSERT INTO schema_migrations VALUES(?,1)", f.Name())
		require.NoError(t, err)
	}
	return old
}

func TestRegistrationUpgradeFromV021(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "ra.db")
	old := openV021(t, path)
	server := httptest.NewTLSServer(nil)
	leaf := server.Certificate()
	server.Close()
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
	keyHash, err := anscrypto.PublicKeyFingerprint(leaf.PublicKey)
	require.NoError(t, err)
	const payload = `{"innerEventCanonical":{"signed":"unchanged"},"producerSignature":"signature"}`
	_, err = old.Exec(`
		INSERT INTO agent_registrations (id,agent_id,owner_id,ans_name,agent_host,version,status,registration_timestamp_ms,
			created_at_ms,updated_at_ms,discovery_profiles)
			VALUES(42,'legacy','alice','ans://v0.0.0.agent.example.com','agent.example.com','0.0.0','ACTIVE',100,100,100,'["ANS_TXT"]');
		UPDATE sqlite_sequence SET seq=75 WHERE name='agent_registrations';
		INSERT INTO agent_csrs(csr_id,agent_id,csr_pem,status,submission_timestamp_ms) VALUES ('csr','legacy','pem','SIGNED',100);
		INSERT INTO issued_certificates(agent_id,csr_id,certificate_type,certificate_pem,status,issue_timestamp_ms,expiration_timestamp_ms)
			VALUES('legacy','csr','IDENTITY',?1,'VALID',100,200);
		INSERT INTO server_cert_renewals(agent_id,registration_id,renewal_type,dns01_token,http01_token,validation_status,validation_expires_ms,created_at_ms,updated_at_ms)
			VALUES('legacy',42,'CSR','dns','http','PENDING',500,100,100);
		INSERT INTO identities(identity_id, provider_id, kind, value, status,created_at_ms,updated_at_ms)
			VALUES('verified-id','alice','did:web','example.com','VERIFIED',100,100);
		INSERT INTO identity_links(identity_id,agent_id,status,created_at_ms,updated_at_ms)
			VALUES('verified-id','legacy','LINKED',100,100);
		INSERT INTO activation_seals VALUES ('legacy','V1',?2,100);
		INSERT INTO outbox_events(id,event_type,agent_id,payload_json,next_attempt_at_ms,created_at_ms,sent_at_ms,log_id)
			VALUES(87,'AGENT_REGISTERED','legacy',?2,100,100,101,'before'),
			      (88,'AGENT_REGISTERED','legacy',?2,100,100,102,'before'),
			      (89,'AGENT_RENEWED','legacy',?2,101,101,103,'after');
		INSERT INTO outbox_events(id,event_type,agent_id,payload_json,attempts,next_attempt_at_ms,created_at_ms,schema_version,claim_token,claimed_until_ms)
			VALUES(91,'AGENT_RENEWED','legacy',?2,7,200,100,'V2','claim',300);`, certPEM, payload)
	require.NoError(t, err)
	require.NoError(t, old.Close())
	for range 2 {
		db, err := Open(ctx, path)
		require.NoError(t, err)
		reg, err := NewAgentStore(db).FindByAgentID(ctx, "legacy")
		require.NoError(t, err)
		require.Equal(t, int64(42), reg.ID)
		require.Equal(t, "ans://v0.0.0.agent.example.com", reg.AnsName.String())
		require.Equal(t, []domain.DiscoveryProfile{domain.DiscoveryProfileANSTXT}, reg.DiscoveryProfiles)
		lane, body, err := NewOutboxStore(db).LoadActivationSeal(ctx, reg.AgentID)
		require.NoError(t, err)
		require.Equal(t, "V1", lane)
		require.Equal(t, payload, string(body))
		store := NewCertificateStore(db)
		certs, err := store.FindIdentityCertificatesByAgent(ctx, "legacy")
		require.NoError(t, err)
		require.Len(t, certs, 1)
		require.Equal(t, certPEM, certs[0].CertificatePEM)
		require.Nil(t, certs[0].SharedKey)
		require.Equal(t, keyHash, certs[0].PublicKeyHash)
		require.Equal(t, anscrypto.CertificateFingerprint(leaf), certs[0].Fingerprint)
		shared, err := store.IdentityKeyShared(ctx, "other", "alice", keyHash)
		require.NoError(t, err)
		require.True(t, shared)
		_, err = store.IdentityKeyShared(ctx, "other", "bob", keyHash)
		require.ErrorIs(t, err, domain.ErrConflict)
		page, err := NewFeedStore(db, 0).ReadFeed(ctx, port.FeedQuery{AfterLogID: "before"})
		require.NoError(t, err)
		require.Equal(t, []string{"after"}, logIDs(page))
		var count int
		for _, query := range []string{
			"PRAGMA foreign_keys",
			"SELECT count(*) FROM sqlite_sequence WHERE name='agent_registrations' AND seq=75",
			"SELECT count(*) FROM agent_csrs WHERE agent_id='legacy'",
			"SELECT count(*) FROM server_cert_renewals WHERE registration_id=42",
			"SELECT count(*) FROM identity_links WHERE agent_id='legacy' AND status='LINKED'",
			"SELECT count(*) FROM outbox_events WHERE id=91 AND schema_version='V2' AND attempts=7 AND claim_token='claim' AND claimed_until_ms=300",
		} {
			require.NoError(t, db.db.Get(&count, query))
			require.Equal(t, 1, count, query)
		}
		var queued string
		require.NoError(t, db.db.Get(&queued, "SELECT payload_json FROM outbox_events WHERE id=91"))
		require.Equal(t, payload, queued)
		require.NoError(t, db.db.Get(&count, "SELECT count(*) FROM pragma_foreign_key_check"))
		require.Zero(t, count)
		require.NoError(t, db.Close())
	}
}

func TestRegistrationUpgradeRollsBackOnForeignKeyViolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ra.db")
	old := openV021(t, path)
	_, err := old.Exec(`PRAGMA foreign_keys=OFF;
		INSERT INTO agent_csrs(csr_id,agent_id,csr_pem,status,submission_timestamp_ms) VALUES ('csr','missing','pem','SIGNED',100)`)
	require.NoError(t, err)
	require.NoError(t, old.Close())

	_, err = Open(t.Context(), path)
	require.ErrorContains(t, err, "foreign key check")
	raw, err := sqlx.Connect("sqlite", path)
	require.NoError(t, err)
	defer raw.Close()
	var n int
	for _, q := range []string{
		"SELECT count(*) FROM schema_migrations WHERE version LIKE '016%'",
		"SELECT count(*) FROM pragma_table_info('agent_registrations') WHERE name='name_released'",
	} {
		require.NoError(t, raw.Get(&n, q))
		require.Zero(t, n)
	}
	require.NoError(t, raw.Get(&n, "SELECT count(*) FROM agent_csrs WHERE csr_id='csr'"))
	require.Equal(t, 1, n)
}

func TestVersionlessReservationRelease(t *testing.T) {
	for _, outcome := range []string{"unsubmitted", "ambiguous", "active", "expired", "versioned"} {
		t.Run(outcome, func(t *testing.T) {
			ctx := t.Context()
			db := newTestDB(t)
			store, outbox := NewAgentStore(db), NewOutboxStore(db)
			reg := newAgentFixture(t, "first", "agent.example.com")
			if outcome != "versioned" {
				name, err := domain.NewVersionlessAnsName(reg.FQDN())
				require.NoError(t, err)
				reg.AnsName = name
			}
			reg.Status = domain.StatusPendingDNS
			require.NoError(t, store.Save(ctx, reg))
			if outcome == "ambiguous" {
				_, _, err := outbox.PrepareActivationSeal(ctx, reg.AgentID, "V3", []byte("{}"))
				require.NoError(t, err)
			}
			if outcome == "active" {
				reg.Status = domain.StatusActive
				require.NoError(t, store.Save(ctx, reg))
			}
			reg.Status = domain.StatusRevoked
			if outcome == "expired" {
				reg.Status = domain.StatusExpired
			}
			require.NoError(t, store.Save(ctx, reg))
			held, err := store.ExistsByAnsName(ctx, reg.AnsName)
			require.NoError(t, err)
			if outcome == "versioned" {
				require.True(t, held)
				return
			}
			if outcome == "active" || outcome == "ambiguous" {
				require.True(t, held)
				id, err := outbox.Enqueue(ctx, "AGENT_REVOKED", reg.AgentID, "V3", []byte("{}"), time.Now())
				require.NoError(t, err)
				held, err = store.ExistsByAnsName(ctx, reg.AnsName)
				require.NoError(t, err)
				require.True(t, held)
				require.NoError(t, outbox.MarkSent(ctx, id, "", "revocation-log-id"))
			} else {
				require.False(t, held)
				_, _, err = outbox.PrepareActivationSeal(ctx, reg.AgentID, "V3", []byte("{}"))
				require.ErrorIs(t, err, domain.ErrConflict)
			}
			next := newAgentFixture(t, "second", reg.FQDN())
			next.AnsName = reg.AnsName
			require.NoError(t, store.Save(ctx, next))
			owner, err := store.FindByAnsName(ctx, reg.AnsName)
			require.NoError(t, err)
			require.Equal(t, next.AgentID, owner.AgentID)
			old, err := store.FindByAgentID(ctx, reg.AgentID)
			require.NoError(t, err)
			require.Equal(t, reg.Status, old.Status)
			require.Equal(t, next.AnsName, old.AnsName)
		})
	}
}

func TestIdentityIndexUpgradeCanResumeAfterInvalidPEM(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ra.db")
	old := openV021(t, path)
	_, err := old.Exec(`
		INSERT INTO agent_registrations (agent_id,owner_id,ans_name,agent_host,version,status,registration_timestamp_ms,created_at_ms,updated_at_ms)
			VALUES('legacy','owner','ans://v1.0.0.agent.example.com','agent.example.com','1.0.0','ACTIVE',100,100,100);
		INSERT INTO issued_certificates(id,agent_id,csr_id,certificate_type,certificate_pem,status,issue_timestamp_ms,expiration_timestamp_ms)
			VALUES(73,'legacy','csr','IDENTITY','invalid PEM','VALID',100,200);`)
	require.NoError(t, err)
	require.NoError(t, old.Close())
	_, err = Open(t.Context(), path)
	require.ErrorContains(t, err, "identity certificate 73")
	raw, err := sqlx.Connect("sqlite", path)
	require.NoError(t, err)
	var n int
	require.NoError(t, raw.Get(&n, `SELECT count(*) FROM schema_migrations WHERE version LIKE '018%'`))
	require.Zero(t, n)
	require.NoError(t, raw.Get(&n, `SELECT count(*) FROM pragma_table_info('issued_certificates') WHERE name='public_key_hash'`))
	require.Zero(t, n)
	server := httptest.NewTLSServer(nil)
	leaf := server.Certificate()
	server.Close()
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	result, err := raw.Exec(`UPDATE issued_certificates SET certificate_pem=? WHERE id=73 AND certificate_pem='invalid PEM'`, string(certPEM))
	require.NoError(t, err)
	rows, err := result.RowsAffected()
	require.NoError(t, err)
	require.Equal(t, int64(1), rows)
	require.NoError(t, raw.Close())
	db, err := Open(t.Context(), path)
	require.NoError(t, err)
	var fingerprint string
	require.NoError(t, db.db.Get(&fingerprint, "SELECT fingerprint FROM issued_certificates WHERE id=73"))
	require.Equal(t, anscrypto.CertificateFingerprint(leaf), fingerprint)
	require.NoError(t, db.Close())
}

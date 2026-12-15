package sqlitetl

import (
	"path/filepath"
	"testing"

	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	identityevent "github.com/agentnameservice/ans/internal/tl/event/identity"
)

func TestIndexUpgrade(t *testing.T) {
	t.Run("before duplicate leaf recovery", func(t *testing.T) { testIndexUpgrade(t, "004") })
	t.Run("v0.2.1", func(t *testing.T) { testIndexUpgrade(t, "006") })
}

func testIndexUpgrade(t *testing.T, through string) {
	t.Helper()
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "index.db")
	conn, err := sqlx.ConnectContext(ctx, "sqlite", path)
	require.NoError(t, err)
	legacy := &DB{db: conn}
	_, err = conn.ExecContext(ctx, `CREATE TABLE schema_migrations (
		version TEXT PRIMARY KEY, applied_at_ms INTEGER NOT NULL)`)
	require.NoError(t, err)
	files, err := migrationsFS.ReadDir("migrations")
	require.NoError(t, err)
	for _, f := range files {
		if f.Name()[:3] > through {
			break
		}
		body, err := migrationsFS.ReadFile("migrations/" + f.Name())
		require.NoError(t, err)
		_, err = conn.ExecContext(ctx, string(body))
		require.NoError(t, err)
		_, err = conn.ExecContext(ctx, "INSERT INTO schema_migrations VALUES (?, 1)", f.Name())
		require.NoError(t, err)
	}
	insertRawEvent(t, legacy, 0, "agent-before-upgrade")
	storeIdentityEvent(t, NewEventStore(legacy), 1, buildIdentityEnvelope(t,
		identityevent.TypeIdentityLinked, "identity-before-upgrade", []string{"agent-before-upgrade"}))
	insertRawEvent(t, legacy, 2, "legacy-v1")
	if through == "006" {
		insertRawEvent(t, legacy, 3, "agent-before-upgrade")
		_, err = conn.ExecContext(ctx, `UPDATE sqlite_sequence SET seq=75 WHERE name='tl_events';
			UPDATE tl_events SET event_hash =
			(SELECT event_hash FROM tl_events WHERE leaf_index = 0) WHERE leaf_index = 3`)
		require.NoError(t, err)
	}
	_, err = conn.ExecContext(ctx, `
		UPDATE tl_events SET schema_version='V1',raw_event='{"schemaVersion":"V1", "signature":"retained"}' WHERE leaf_index=2;
		INSERT INTO tl_receipts (leaf_index, agent_id, tree_size, receipt_blob, created_at_ms)
			VALUES (0, 'agent-before-upgrade', 3, x'D200A1', 100);
		INSERT INTO tl_checkpoints (tree_size, tree_hash_hex, checkpoint_raw, origin, created_at_ms)
			VALUES (3, 'abc', 'signed checkpoint', 'log', 100);
		INSERT INTO tl_producer_keys (key_id,ra_id,algorithm,public_key_pem,fingerprint,status,valid_from_ms,expires_at_ms,created_at_ms,updated_at_ms)
			VALUES ('kid','producer','ES256','public key','fp','active',1,1000,1,1);`)
	require.NoError(t, err)
	const query = `SELECT ` + eventCols + ` FROM tl_events ORDER BY leaf_index`
	var before []EventRecord
	require.NoError(t, conn.SelectContext(ctx, &before, query))
	const sequence = "SELECT seq FROM sqlite_sequence WHERE name='tl_events'"
	var cursor int64
	require.NoError(t, conn.GetContext(ctx, &cursor, sequence))
	require.NoError(t, legacy.Close())
	for range 2 {
		db, err := Open(ctx, path)
		require.NoError(t, err)
		var after []EventRecord
		require.NoError(t, db.db.SelectContext(ctx, &after, query))
		require.Equal(t, before, after)
		var current int64
		require.NoError(t, db.db.GetContext(ctx, &current, sequence))
		require.Equal(t, cursor, current)
		for _, check := range []string{
			`SELECT count(*) FROM tl_identity_event_agents a JOIN tl_events e USING (leaf_index)
			    WHERE a.identity_id='identity-before-upgrade' AND a.ans_id='agent-before-upgrade'`,
			`SELECT count(*) FROM tl_receipts WHERE leaf_index=0 AND tree_size=3 AND receipt_blob=x'D200A1'`,
			`SELECT count(*) FROM tl_checkpoints WHERE tree_size=3 AND checkpoint_raw='signed checkpoint'`,
			`SELECT count(*) FROM tl_producer_keys WHERE key_id='kid' AND ra_id='producer' AND status='active' AND public_key_pem='public key'`,
		} {
			var count int
			require.NoError(t, db.db.GetContext(ctx, &count, check))
			require.Equal(t, 1, count, check)
		}
		var integrity string
		require.NoError(t, db.db.GetContext(ctx, &integrity, "PRAGMA integrity_check"))
		require.Equal(t, "ok", integrity)
		require.NoError(t, db.Close())
	}
}

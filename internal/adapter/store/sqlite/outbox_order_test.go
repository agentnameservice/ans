package sqlite_test

import (
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/agentnameservice/ans/internal/adapter/store/sqlite"
)

func TestOutbox_RetryBackoffPreservesPerAgentOrder(t *testing.T) {
	db, err := sqlite.Open(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := sqlite.NewOutboxStore(db)
	enqueue := func(agent string, when time.Time) int64 {
		t.Helper()
		id, err := store.Enqueue(t.Context(), "AGENT_RENEWED", agent, "V2", []byte(`{"snapshot":true}`), when)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := enqueue("agent-a", time.Now().Add(-time.Minute))
	if err := store.MarkFailed(t.Context(), first, "", 8, "temporary TL outage", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	second := enqueue("agent-a", time.Now().Add(-time.Minute))
	other := enqueue("agent-b", time.Now().Add(-time.Minute))
	assertClaimedOutboxIDs(t, store, other)
	if err := store.MarkSent(t.Context(), first, "", "first-log-id"); err != nil {
		t.Fatal(err)
	}
	assertClaimedOutboxIDs(t, store, second, other)
}

func assertClaimedOutboxIDs(t *testing.T, store *sqlite.OutboxStore, want ...int64) {
	t.Helper()
	rows, err := store.Ready(t.Context(), 100)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]int64, len(rows))
	for i, row := range rows {
		got[i] = row.ID
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ready outbox IDs = %v, want %v", got, want)
	}
}

func TestOutbox_ParkedLegacyChangeHoldsNewSnapshotsUntilReplayed(t *testing.T) {
	ctx := t.Context()
	db, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := sqlite.NewOutboxStore(db)
	enqueue := func(id, lane, eventType string) int64 {
		t.Helper()
		row, err := store.Enqueue(ctx, eventType, id, lane, []byte(`{"innerEventCanonical":{"renewalStatus":"SUCCESS"}}`), time.Now().Add(-time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return row
	}
	first := enqueue("agent-a", "V2", "AGENT_RENEWED")
	if err := store.MarkDead(ctx, first, "", "producer enrollment unavailable"); err != nil {
		t.Fatal(err)
	}
	if lane, _, err := store.LatestAgentSnapshot(ctx, "agent-a"); err != nil || lane != "V2" {
		t.Errorf("lost committed snapshot: lane=%s, err=%v", lane, err)
	}
	second := enqueue("agent-a", "V3", "AGENT_RENEWED")
	other := enqueue("agent-b", "V3", "AGENT_RENEWED")
	assertClaimedOutboxIDs(t, store, other)
	if ok, err := store.Acquire(ctx, second, 0, "worker", time.Minute); err != nil || ok {
		t.Fatalf("acquired a later snapshot: %v, %v", ok, err)
	}
	if _, err := db.DBX().Exec(`UPDATE outbox_events SET dead_at_ms=NULL WHERE id=?`, first); err != nil {
		t.Fatal(err)
	}
	assertClaimedOutboxIDs(t, store, first, other)
	if err := store.MarkSent(ctx, first, "", "legacy-log-id"); err != nil {
		t.Fatal(err)
	}
	assertClaimedOutboxIDs(t, store, second, other)
	if err := store.MarkDead(ctx, second, "", "delivery stopped"); err != nil {
		t.Fatal(err)
	}
	revoke := enqueue("agent-a", "V3", "AGENT_REVOKED")
	assertClaimedOutboxIDs(t, store, revoke, other)
	if ok, err := store.Acquire(ctx, revoke, 0, "worker", time.Minute); err != nil || !ok {
		t.Fatalf("revocation blocked: %v, %v", ok, err)
	}
}

func TestRejectedRenewalMustStillBeLatestAndClaimed(t *testing.T) {
	ctx := t.Context()
	db, err := sqlite.Open(ctx, ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	store := sqlite.NewOutboxStore(db)
	payload := []byte(`{"innerEventCanonical":{"ansId":"agent","eventType":"AGENT_RENEWED","renewalStatus":"SUCCESS"}}`)
	row, err := store.Enqueue(ctx, "AGENT_RENEWED", "agent", "V1", payload, time.Now())
	require.NoError(t, err)
	acquired, err := store.Acquire(ctx, row, 0, "current", time.Minute)
	require.NoError(t, err)
	require.True(t, acquired)
	require.Error(t, store.CancelRejectedRenewal(ctx, "agent", row, "stale"))
	require.Error(t, store.CancelRejectedRenewal(ctx, "other", row, "current"))
	_, err = store.Enqueue(ctx, "AGENT_RENEWED", "agent", "V3", payload, time.Now())
	require.NoError(t, err)
	require.Error(t, store.CancelRejectedRenewal(ctx, "agent", row, "current"))
	b, err := store.Backlog(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, b.Pending)
	require.NoError(t, store.CancelPending(ctx, "agent"))
	require.Error(t, store.CancelRejectedRenewal(ctx, "agent", row, "current"))
}

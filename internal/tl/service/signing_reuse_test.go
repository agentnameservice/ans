package service_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentnameservice/ans/internal/tl/event"
	receiptpkg "github.com/agentnameservice/ans/internal/tl/receipt"
	"github.com/agentnameservice/ans/internal/tl/service"
)

// countingStatusGen wraps a real status-token generator and counts
// signatures, so tests can assert how many signing calls (kms:Sign under
// the AWS KMS key manager) a request pattern produces.
type countingStatusGen struct {
	inner receiptpkg.StatusTokenGenerator
	n     atomic.Int32
}

func (g *countingStatusGen) GenerateStatusToken(ctx context.Context, c *receiptpkg.StatusTokenClaims) ([]byte, error) {
	g.n.Add(1)
	return g.inner.GenerateStatusToken(ctx, c)
}
func (g *countingStatusGen) PublicKey() *ecdsa.PublicKey { return g.inner.PublicKey() }

type countingReceiptGen struct {
	inner receiptpkg.Generator
	n     atomic.Int32
}

func (g *countingReceiptGen) GenerateReceipt(ctx context.Context, p *receiptpkg.InclusionProof, ev []byte) ([]byte, error) {
	g.n.Add(1)
	return g.inner.GenerateReceipt(ctx, p, ev)
}
func (g *countingReceiptGen) PublicKey() *ecdsa.PublicKey { return g.inner.PublicKey() }

// appendSecondAgent appends an event for a different agent so the tree
// grows past the first agent's leaf.
func appendSecondAgent(t *testing.T, tb *receiptTestbed) string {
	t.Helper()
	tb.inner.AnsID = "10000000-0000-4000-8000-000000000020"
	tb.inner.AnsName = "ans://v1.0.0.rcpt2.example.com"
	tb.inner.Agent = &event.Agent{Host: "rcpt2.example.com", Name: "rcpt-test-2", Version: "1.0.0"}
	id := tb.appendEvent(t)
	tb.waitCheckpointCovers(t, id)
	return id
}

func newCountingStatusSvc(t *testing.T, tb *receiptTestbed, opts ...service.StatusTokenServiceOption) (*service.StatusTokenService, *countingStatusGen) {
	t.Helper()
	base, err := receiptpkg.NewKeyManagerStatusTokenGenerator(context.Background(), tb.testKMHandle(), "tl-receipt", 0)
	if err != nil {
		t.Fatal(err)
	}
	gen := &countingStatusGen{inner: base}
	return service.NewStatusTokenService(tb.logSvc, gen, opts...), gen
}

func TestStatusTokenService_CacheBoundsSigning(t *testing.T) {
	tb := newReceiptTestbed(t)
	idA := tb.appendEvent(t)
	tb.waitCheckpointCovers(t, idA)

	now := time.Now().UTC()
	tb.logSvc.WithClock(func() time.Time { return now })
	svc, gen := newCountingStatusSvc(t, tb, service.WithStatusTokenReuse(service.NewMemoryStatusTokenCache(0), 0))
	ctx := context.Background()

	first, err := svc.ForAgent(ctx, idA)
	if err != nil {
		t.Fatalf("ForAgent: %v", err)
	}
	for range 20 {
		tok, err := svc.ForAgent(ctx, idA)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(tok.Bytes, first.Bytes) {
			t.Fatal("cached token bytes changed")
		}
	}
	if n := gen.n.Load(); n != 1 {
		t.Fatalf("21 requests produced %d signatures, want 1", n)
	}
	if _, err := receiptpkg.VerifyStatusToken(first.Bytes, tb.receiptPub); err != nil {
		t.Fatalf("cached token does not verify: %v", err)
	}

	// 29 minutes later (inside the default 30m reuse window): still reused.
	now = now.Add(29 * time.Minute)
	if _, err := svc.ForAgent(ctx, idA); err != nil || gen.n.Load() != 1 {
		t.Fatalf("at +29m: err %v, signatures %d (want 1)", err, gen.n.Load())
	}
	// 31 minutes in (past the reuse window): re-signed once, then reused again.
	now = now.Add(2 * time.Minute)
	for range 5 {
		if _, err := svc.ForAgent(ctx, idA); err != nil {
			t.Fatal(err)
		}
	}
	if n := gen.n.Load(); n != 2 {
		t.Fatalf("at +31m: %d signatures, want 2", n)
	}
}

func TestStatusTokenService_CacheConcurrentMissesSignOnce(t *testing.T) {
	tb := newReceiptTestbed(t)
	idA := tb.appendEvent(t)
	tb.waitCheckpointCovers(t, idA)
	svc, gen := newCountingStatusSvc(t, tb, service.WithStatusTokenReuse(service.NewMemoryStatusTokenCache(0), 0))

	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.ForAgent(context.Background(), idA); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := gen.n.Load(); n != 1 {
		t.Fatalf("50 concurrent requests produced %d signatures, want 1", n)
	}
}

func TestStatusTokenService_NewEventInvalidatesCache(t *testing.T) {
	tb := newReceiptTestbed(t)
	idA := tb.appendEvent(t)
	tb.waitCheckpointCovers(t, idA)
	svc, gen := newCountingStatusSvc(t, tb, service.WithStatusTokenReuse(service.NewMemoryStatusTokenCache(0), 0))
	ctx := context.Background()

	if _, err := svc.ForAgent(ctx, idA); err != nil {
		t.Fatal(err)
	}
	// A new event for the same agent changes its latest logId.
	tb.inner.EventType = event.TypeAgentRenewed
	tb.inner.Timestamp = "2026-04-18T00:00:00Z"
	tb.appendEvent(t)
	tb.waitCheckpointCovers(t, idA)
	if _, err := svc.ForAgent(ctx, idA); err != nil {
		t.Fatal(err)
	}
	if n := gen.n.Load(); n != 2 {
		t.Fatalf("after a new event: %d signatures, want 2 (cache must not mask state changes)", n)
	}
}

// A sealed AGENT_REVOKED must end token issuance at once, even with a
// warm cache: the status is computed per request and REVOKED returns 410
// before the cache is consulted (ANS-4 §5.2).
func TestStatusTokenService_RevocationEndsReuse(t *testing.T) {
	tb := newReceiptTestbed(t)
	idA := tb.appendEvent(t)
	tb.waitCheckpointCovers(t, idA)
	svc, gen := newCountingStatusSvc(t, tb, service.WithStatusTokenReuse(service.NewMemoryStatusTokenCache(0), 0))
	ctx := context.Background()

	if _, err := svc.ForAgent(ctx, idA); err != nil {
		t.Fatal(err)
	}
	tb.inner.EventType = event.TypeAgentRevoked
	tb.inner.Timestamp = "2026-04-19T00:00:00Z"
	tb.appendEvent(t)
	tb.waitCheckpointCovers(t, idA)
	if _, err := svc.ForAgent(ctx, idA); !errors.Is(err, service.ErrStatusTokenNotIssued) {
		t.Fatalf("after revocation: err = %v, want ErrStatusTokenNotIssued (410)", err)
	}
	if n := gen.n.Load(); n != 1 {
		t.Fatalf("after revocation: %d signatures, want 1", n)
	}
}

func TestStatusTokenService_NoCacheSignsEveryRequest(t *testing.T) {
	tb := newReceiptTestbed(t)
	idA := tb.appendEvent(t)
	tb.waitCheckpointCovers(t, idA)
	svc, gen := newCountingStatusSvc(t, tb) // no cache: sign per request
	for range 3 {
		if _, err := svc.ForAgent(context.Background(), idA); err != nil {
			t.Fatal(err)
		}
	}
	if n := gen.n.Load(); n != 3 {
		t.Fatalf("no cache: %d signatures, want 3", n)
	}
}

// waitReceipt polls svc until the agent's leaf is covered by a signed
// checkpoint and returns its receipt. Uncovered polls sign nothing.
func waitReceipt(t *testing.T, svc *service.ReceiptService, agentID string) *service.Receipt {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		r, err := svc.ForAgent(context.Background(), agentID)
		if err == nil {
			return r
		}
		if !errors.Is(err, service.ErrLeafNotYetCovered) {
			t.Fatalf("ForAgent: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("checkpoint never covered the leaf")
	return nil
}

// Each event's receipt is signed once, then the stored bytes are served on
// every request, including after the tree grows past the leaf.
func TestReceiptService_SignsOncePerEvent(t *testing.T) {
	tb := newReceiptTestbed(t)
	gen := &countingReceiptGen{inner: tb.receiptGen}
	svc := service.NewReceiptService(tb.logSvc, tb.receiptStore, gen)
	ctx := context.Background()

	idA := tb.appendEvent(t)
	r1 := waitReceipt(t, svc, idA)
	appendSecondAgent(t, tb) // the tree grows past A's leaf
	for range 10 {
		r, err := svc.ForAgent(ctx, idA)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(r.Bytes, r1.Bytes) {
			t.Fatal("receipt bytes changed: the stored receipt must be returned on every request")
		}
	}
	if n := gen.n.Load(); n != 1 {
		t.Fatalf("one event, 11 requests across two tree sizes: %d signatures, want 1", n)
	}
	if err := receiptpkg.Verify(r1.Bytes, tb.receiptPub); err != nil {
		t.Fatalf("stored receipt does not verify: %v", err)
	}
	// A fresh service (e.g. after a restart) serves the same stored bytes.
	again, err := service.NewReceiptService(tb.logSvc, tb.receiptStore, gen).ForAgent(ctx, idA)
	if err != nil || !bytes.Equal(again.Bytes, r1.Bytes) || gen.n.Load() != 1 {
		t.Fatalf("after restart: err %v, same bytes %v, signatures %d", err, err == nil && bytes.Equal(again.Bytes, r1.Bytes), gen.n.Load())
	}
}

func TestReceiptService_ConcurrentFirstRequestsSignOnce(t *testing.T) {
	tb := newReceiptTestbed(t)
	idA := tb.appendEvent(t)
	appendSecondAgent(t, tb) // a checkpoint covering B covers A; A has no receipt yet
	gen := &countingReceiptGen{inner: tb.receiptGen}
	svc := service.NewReceiptService(tb.logSvc, tb.receiptStore, gen)

	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.ForAgent(context.Background(), idA); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := gen.n.Load(); n != 1 {
		t.Fatalf("50 concurrent first requests produced %d signatures, want 1", n)
	}
}

// A cached token is never served at or past its own signed exp, however
// long the reuse window.
func TestStatusTokenService_ReuseNeverAtOrPastExp(t *testing.T) {
	tb := newReceiptTestbed(t)
	idA := tb.appendEvent(t)
	tb.waitCheckpointCovers(t, idA)

	now := time.Now().UTC().Truncate(time.Second).Add(600 * time.Millisecond)
	tb.logSvc.WithClock(func() time.Time { return now })
	gen, err := receiptpkg.NewKeyManagerStatusTokenGenerator(context.Background(), tb.testKMHandle(), "tl-receipt", 0)
	if err != nil {
		t.Fatal(err)
	}
	gen.WithClock(func() time.Time { return now.Add(10 * time.Millisecond) })
	// A window longer than the token TTL: only exp can stop reuse.
	svc := service.NewStatusTokenService(tb.logSvc, gen,
		service.WithStatusTokenReuse(service.NewMemoryStatusTokenCache(0), 3*time.Hour))
	ctx := context.Background()

	first, err := svc.ForAgent(ctx, idA)
	if err != nil {
		t.Fatal(err)
	}
	p, err := receiptpkg.VerifyStatusToken(first.Bytes, gen.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Unix(p.EXP, 0)
	for _, at := range []time.Duration{-time.Minute, -time.Second, -1, 0, 300 * time.Millisecond, time.Second, time.Minute} {
		now = exp.Add(at)
		tok, err := svc.ForAgent(ctx, idA)
		if err != nil {
			t.Fatal(err)
		}
		got, err := receiptpkg.VerifyStatusToken(tok.Bytes, gen.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		if got.EXP <= now.Unix() {
			t.Fatalf("at exp%+v: served a token with exp %s at %s", at,
				time.Unix(got.EXP, 0).UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339Nano))
		}
		if at < 0 && !bytes.Equal(tok.Bytes, first.Bytes) {
			t.Fatalf("at exp%+v: token re-signed although still valid and inside the window", at)
		}
	}
}

// A cache that fails is treated as a miss: requests still get a valid,
// freshly signed token.
type failingStatusTokenCache struct{}

func (failingStatusTokenCache) Get(context.Context, string) (service.CachedStatusToken, bool, error) {
	return service.CachedStatusToken{}, false, errors.New("cache down")
}
func (failingStatusTokenCache) Put(context.Context, string, service.CachedStatusToken) error {
	return errors.New("cache down")
}

func TestStatusTokenService_CacheErrorsFallBackToSigning(t *testing.T) {
	tb := newReceiptTestbed(t)
	idA := tb.appendEvent(t)
	tb.waitCheckpointCovers(t, idA)
	svc, gen := newCountingStatusSvc(t, tb, service.WithStatusTokenReuse(failingStatusTokenCache{}, 0))
	for range 3 {
		tok, err := svc.ForAgent(context.Background(), idA)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := receiptpkg.VerifyStatusToken(tok.Bytes, tb.receiptPub); err != nil {
			t.Fatal(err)
		}
	}
	if n := gen.n.Load(); n != 3 {
		t.Fatalf("failing cache: %d signatures, want 3 (one per request)", n)
	}
}

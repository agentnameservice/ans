package service_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"errors"
	"strings"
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

// testClock is a controllable clock shared by the log service and the
// status-token generator; atomic so concurrent requests can read it.
type testClock struct{ ns atomic.Int64 }

func newTestClock(t time.Time) *testClock {
	c := &testClock{}
	c.set(t)
	return c
}
func (c *testClock) now() time.Time  { return time.Unix(0, c.ns.Load()).UTC() }
func (c *testClock) set(t time.Time) { c.ns.Store(t.UnixNano()) }

// hookedStatusTokenCache wraps a cache and runs hooks after Get and before
// Put, so a test can move the clock at exactly those points.
type hookedStatusTokenCache struct {
	inner     service.StatusTokenCache
	afterGet  func()
	beforePut func(service.CachedStatusToken)
}

func (c *hookedStatusTokenCache) Get(ctx context.Context, key string) (service.CachedStatusToken, bool, error) {
	e, ok, err := c.inner.Get(ctx, key)
	if c.afterGet != nil {
		c.afterGet()
	}
	return e, ok, err
}

func (c *hookedStatusTokenCache) Put(ctx context.Context, key string, e service.CachedStatusToken) error {
	if c.beforePut != nil {
		c.beforePut(e)
	}
	return c.inner.Put(ctx, key, e)
}

// newClockedStatusSvc builds a reuse-enabled service whose log and generator
// both read clock (the generator 10ms ahead, as signing takes time).
func newClockedStatusSvc(t *testing.T, tb *receiptTestbed, clock *testClock, cache service.StatusTokenCache) (*service.StatusTokenService, *countingStatusGen) {
	t.Helper()
	tb.logSvc.WithClock(clock.now)
	base, err := receiptpkg.NewKeyManagerStatusTokenGenerator(context.Background(), tb.testKMHandle(), "tl-receipt", 0)
	if err != nil {
		t.Fatal(err)
	}
	base.WithClock(func() time.Time { return clock.now().Add(10 * time.Millisecond) })
	gen := &countingStatusGen{inner: base}
	return service.NewStatusTokenService(tb.logSvc, gen, service.WithStatusTokenReuse(cache, 3*time.Hour)), gen
}

// assertServableAt fails unless tok verifies and its signed exp is after at.
func assertServableAt(t *testing.T, tok *service.StatusToken, pub *ecdsa.PublicKey, at time.Time) {
	t.Helper()
	p, err := receiptpkg.VerifyStatusToken(tok.Bytes, pub)
	if err != nil {
		t.Fatalf("served token does not verify: %v", err)
	}
	if p.EXP <= at.Unix() {
		t.Fatalf("served a token with exp %s at %s", time.Unix(p.EXP, 0).UTC().Format(time.RFC3339),
			at.Format(time.RFC3339Nano))
	}
}

// A cache read that returns at the token's exp must not serve it: the
// expiry check uses the clock after Get, not the one read before it.
func TestStatusTokenService_CacheReadEndingAtExpIsNotServed(t *testing.T) {
	tb := newReceiptTestbed(t)
	idA := tb.appendEvent(t)
	tb.waitCheckpointCovers(t, idA)
	clock := newTestClock(time.Now().UTC().Truncate(time.Second).Add(600 * time.Millisecond))
	cache := &hookedStatusTokenCache{inner: service.NewMemoryStatusTokenCache(0)}
	svc, gen := newClockedStatusSvc(t, tb, clock, cache)
	ctx := context.Background()

	first, err := svc.ForAgent(ctx, idA)
	if err != nil {
		t.Fatal(err)
	}
	p, err := receiptpkg.VerifyStatusToken(first.Bytes, gen.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Unix(p.EXP, 0).UTC()

	// The request starts a second before exp; the cache read finishes at exp.
	clock.set(exp.Add(-time.Second))
	var once sync.Once
	cache.afterGet = func() { once.Do(func() { clock.set(exp) }) }
	tok, err := svc.ForAgent(ctx, idA)
	if err != nil {
		t.Fatal(err)
	}
	assertServableAt(t, tok, gen.PublicKey(), clock.now())
	if n := gen.n.Load(); n != 2 {
		t.Fatalf("%d signatures, want 2 (the warm-up and one re-sign)", n)
	}
}

// A request that starts at exp while the first signature is still being
// cached joins that signature; neither caller may be handed it.
func TestStatusTokenService_SharedSignatureReachingExpIsNotServed(t *testing.T) {
	tb := newReceiptTestbed(t)
	idA := tb.appendEvent(t)
	tb.waitCheckpointCovers(t, idA)
	clock := newTestClock(time.Now().UTC())
	inPut, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	cache := &hookedStatusTokenCache{inner: service.NewMemoryStatusTokenCache(0)}
	cache.beforePut = func(e service.CachedStatusToken) {
		once.Do(func() { // only the first fill stalls, with the clock at its exp
			clock.set(e.ExpiresAt)
			close(inPut)
			<-release
		})
	}
	svc, gen := newClockedStatusSvc(t, tb, clock, cache)

	type result struct {
		tok *service.StatusToken
		err error
		at  time.Time
	}
	results := make(chan result, 2)
	request := func() {
		tok, err := svc.ForAgent(context.Background(), idA)
		results <- result{tok, err, clock.now()}
	}
	go request() // signs, then stalls in Put with the clock at exp
	<-inPut
	go request()                       // starts at exp and joins the in-flight signature
	time.Sleep(100 * time.Millisecond) // let the second request reach the singleflight
	close(release)

	for range 2 {
		r := <-results
		if r.err != nil {
			t.Fatalf("ForAgent: %v", r.err)
		}
		assertServableAt(t, r.tok, gen.PublicKey(), r.at)
	}
	if n := gen.n.Load(); n < 2 {
		t.Fatalf("%d signatures; the stale shared token must have been re-signed", n)
	}
}

// When even the retry cannot produce a token that is valid at serve time,
// the request fails instead of serving an expired token.
func TestStatusTokenService_StaleAfterRetryIsAnError(t *testing.T) {
	tb := newReceiptTestbed(t)
	idA := tb.appendEvent(t)
	tb.waitCheckpointCovers(t, idA)
	now := time.Now().UTC()
	tb.logSvc.WithClock(func() time.Time { return now })
	base, err := receiptpkg.NewKeyManagerStatusTokenGenerator(context.Background(), tb.testKMHandle(), "tl-receipt", 0)
	if err != nil {
		t.Fatal(err)
	}
	// A generator clock two hours behind signs tokens that expired an hour ago.
	base.WithClock(func() time.Time { return now.Add(-2 * time.Hour) })
	gen := &countingStatusGen{inner: base}
	svc := service.NewStatusTokenService(tb.logSvc, gen,
		service.WithStatusTokenReuse(service.NewMemoryStatusTokenCache(0), 0))

	tok, err := svc.ForAgent(context.Background(), idA)
	if err == nil {
		t.Fatalf("served a token that expired before it was returned (%d bytes)", len(tok.Bytes))
	}
	if !strings.Contains(err.Error(), "no token valid at serve time") {
		t.Fatalf("unexpected error: %v", err)
	}
	if n := gen.n.Load(); n != 2 {
		t.Fatalf("%d signatures, want 2 (the first attempt and one retry)", n)
	}
}

// blockingStatusGen stalls the first signature until released, then honours
// the context it was given, as a remote signer such as KMS would.
type blockingStatusGen struct {
	inner            receiptpkg.StatusTokenGenerator
	started, release chan struct{}
	once             sync.Once
	n                atomic.Int32
}

func (g *blockingStatusGen) GenerateStatusToken(ctx context.Context, c *receiptpkg.StatusTokenClaims) ([]byte, error) {
	g.n.Add(1)
	g.once.Do(func() { close(g.started); <-g.release })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return g.inner.GenerateStatusToken(ctx, c)
}
func (g *blockingStatusGen) PublicKey() *ecdsa.PublicKey { return g.inner.PublicKey() }

type blockingReceiptGen struct {
	inner            receiptpkg.Generator
	started, release chan struct{}
	once             sync.Once
	n                atomic.Int32
}

func (g *blockingReceiptGen) GenerateReceipt(ctx context.Context, p *receiptpkg.InclusionProof, ev []byte) ([]byte, error) {
	g.n.Add(1)
	g.once.Do(func() { close(g.started); <-g.release })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return g.inner.GenerateReceipt(ctx, p, ev)
}
func (g *blockingReceiptGen) PublicKey() *ecdsa.PublicKey { return g.inner.PublicKey() }

// Cancelling the request that is signing must not fail another request
// waiting on the same signature.
func TestStatusTokenService_LeaderCancellationDoesNotFailWaiters(t *testing.T) {
	tb := newReceiptTestbed(t)
	idA := tb.appendEvent(t)
	tb.waitCheckpointCovers(t, idA)
	base, err := receiptpkg.NewKeyManagerStatusTokenGenerator(context.Background(), tb.testKMHandle(), "tl-receipt", 0)
	if err != nil {
		t.Fatal(err)
	}
	gen := &blockingStatusGen{inner: base, started: make(chan struct{}), release: make(chan struct{})}
	svc := service.NewStatusTokenService(tb.logSvc, gen,
		service.WithStatusTokenReuse(service.NewMemoryStatusTokenCache(0), 0))

	leaderCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, _ = svc.ForAgent(leaderCtx, idA) }()
	<-gen.started
	waiter := make(chan error, 1)
	go func() {
		tok, err := svc.ForAgent(context.Background(), idA)
		if err == nil {
			_, err = receiptpkg.VerifyStatusToken(tok.Bytes, base.PublicKey())
		}
		waiter <- err
	}()
	time.Sleep(100 * time.Millisecond) // let the waiter join the in-flight signature
	cancel()
	close(gen.release)
	if err := <-waiter; err != nil {
		t.Fatalf("waiter failed after the signing request was cancelled: %v", err)
	}
	if n := gen.n.Load(); n != 1 {
		t.Fatalf("%d signatures, want 1", n)
	}
}

func TestReceiptService_LeaderCancellationDoesNotFailWaiters(t *testing.T) {
	tb := newReceiptTestbed(t)
	idA := tb.appendEvent(t)
	appendSecondAgent(t, tb) // a checkpoint covering B covers A; A has no receipt yet
	gen := &blockingReceiptGen{inner: tb.receiptGen, started: make(chan struct{}), release: make(chan struct{})}
	svc := service.NewReceiptService(tb.logSvc, tb.receiptStore, gen)

	leaderCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _, _ = svc.ForAgent(leaderCtx, idA) }()
	<-gen.started
	waiter := make(chan error, 1)
	go func() {
		r, err := svc.ForAgent(context.Background(), idA)
		if err == nil {
			err = receiptpkg.Verify(r.Bytes, tb.receiptPub)
		}
		waiter <- err
	}()
	time.Sleep(100 * time.Millisecond) // let the waiter join the in-flight signature
	cancel()
	close(gen.release)
	if err := <-waiter; err != nil {
		t.Fatalf("waiter failed after the signing request was cancelled: %v", err)
	}
	if n := gen.n.Load(); n != 1 {
		t.Fatalf("%d signatures, want 1", n)
	}
}

package service

import (
	"container/list"
	"context"
	"sync"
	"time"
)

// Status-token reuse defaults. A status token is a fresh signature over
// the agent's current state; under a remote signer (KMS) every signature
// is a billable, rate-limited API call, so the unauthenticated
// GET /v1/agents/{id}/status-token route must not translate request
// volume into signing volume.
const (
	// DefaultStatusTokenReuseWindow is how long a signed token is reused
	// for an unchanged (agent, latest event, status). With the 1h token
	// TTL a served token normally has at least 30 minutes of validity left.
	DefaultStatusTokenReuseWindow = 30 * time.Minute
	// DefaultStatusTokenCacheEntries caps the in-memory cache.
	DefaultStatusTokenCacheEntries = 10000
)

// CachedStatusToken is one signed status token held for reuse.
// ExpiresAt is the token's own signed EXP claim.
type CachedStatusToken struct {
	Bytes     []byte
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// StatusTokenCache stores signed status tokens by key. It is storage only:
// StatusTokenService decides whether a cached token may be served (latest
// event and status unchanged, inside the reuse window, before its exp).
// The default is NewMemoryStatusTokenCache; a shared cache (e.g. for
// several TL replicas) can implement this interface. Implementations must
// be safe for concurrent use.
type StatusTokenCache interface {
	// Get returns the token stored under key, if any.
	Get(ctx context.Context, key string) (CachedStatusToken, bool, error)
	// Put stores tok under key, replacing any previous token.
	Put(ctx context.Context, key string, tok CachedStatusToken) error
}

// MemoryStatusTokenCache is a size-bounded, in-process LRU
// StatusTokenCache.
type MemoryStatusTokenCache struct {
	mu      sync.Mutex
	max     int
	ll      *list.List
	entries map[string]*list.Element
}

type memoryStatusTokenEntry struct {
	key string
	tok CachedStatusToken
}

// NewMemoryStatusTokenCache returns an LRU cache holding at most
// maxEntries tokens (DefaultStatusTokenCacheEntries when maxEntries <= 0).
func NewMemoryStatusTokenCache(maxEntries int) *MemoryStatusTokenCache {
	if maxEntries <= 0 {
		maxEntries = DefaultStatusTokenCacheEntries
	}
	return &MemoryStatusTokenCache{max: maxEntries, ll: list.New(), entries: make(map[string]*list.Element)}
}

// Get implements StatusTokenCache.
func (c *MemoryStatusTokenCache) Get(_ context.Context, key string) (CachedStatusToken, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[key]
	if !ok {
		return CachedStatusToken{}, false, nil
	}
	e, ok := el.Value.(*memoryStatusTokenEntry)
	if !ok { // NOTE: unreachable; only *memoryStatusTokenEntry is stored
		return CachedStatusToken{}, false, nil
	}
	c.ll.MoveToFront(el)
	return e.tok, true, nil
}

// Put implements StatusTokenCache.
func (c *MemoryStatusTokenCache) Put(_ context.Context, key string, tok CachedStatusToken) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[key]; ok {
		if e, ok := el.Value.(*memoryStatusTokenEntry); ok {
			e.tok = tok
			c.ll.MoveToFront(el)
			return nil
		}
	}
	c.entries[key] = c.ll.PushFront(&memoryStatusTokenEntry{key: key, tok: tok})
	for c.ll.Len() > c.max {
		oldest := c.ll.Back()
		c.ll.Remove(oldest)
		if e, ok := oldest.Value.(*memoryStatusTokenEntry); ok {
			delete(c.entries, e.key)
		}
	}
	return nil
}

// Len returns the number of cached tokens.
func (c *MemoryStatusTokenCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ll.Len()
}

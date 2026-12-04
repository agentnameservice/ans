package service_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/agentnameservice/ans/internal/tl/service"
)

func TestMemoryStatusTokenCache_GetPutReplace(t *testing.T) {
	ctx := context.Background()
	c := service.NewMemoryStatusTokenCache(0)
	if _, ok, err := c.Get(ctx, "k"); ok || err != nil {
		t.Fatalf("empty cache: ok=%v err=%v", ok, err)
	}
	now := time.Now()
	first := service.CachedStatusToken{Bytes: []byte("a"), IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := c.Put(ctx, "k", first); err != nil {
		t.Fatal(err)
	}
	got, ok, err := c.Get(ctx, "k")
	if !ok || err != nil || !bytes.Equal(got.Bytes, first.Bytes) || !got.ExpiresAt.Equal(first.ExpiresAt) {
		t.Fatalf("get after put: %+v ok=%v err=%v", got, ok, err)
	}
	second := service.CachedStatusToken{Bytes: []byte("b"), IssuedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := c.Put(ctx, "k", second); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := c.Get(ctx, "k"); !bytes.Equal(got.Bytes, second.Bytes) || c.Len() != 1 {
		t.Fatalf("put must replace in place: %q len %d", got.Bytes, c.Len())
	}
}

func TestMemoryStatusTokenCache_LRUBound(t *testing.T) {
	ctx := context.Background()
	c := service.NewMemoryStatusTokenCache(2)
	for _, k := range []string{"a", "b"} {
		if err := c.Put(ctx, k, service.CachedStatusToken{Bytes: []byte(k)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, _ := c.Get(ctx, "a"); !ok { // a becomes most recently used
		t.Fatal("a missing")
	}
	if err := c.Put(ctx, "c", service.CachedStatusToken{Bytes: []byte("c")}); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := c.Get(ctx, "b"); ok {
		t.Error("least recently used entry b must be evicted")
	}
	for _, k := range []string{"a", "c"} {
		if _, ok, _ := c.Get(ctx, k); !ok {
			t.Errorf("%s must be retained", k)
		}
	}
	if c.Len() != 2 {
		t.Errorf("len %d, want 2", c.Len())
	}
}

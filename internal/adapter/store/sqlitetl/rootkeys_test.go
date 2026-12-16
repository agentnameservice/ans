package sqlitetl

import (
	"context"
	"errors"
	"testing"
)

func TestRootKeyStore_EmptyList(t *testing.T) {
	s := NewRootKeyStore(newDB(t))
	got, err := s.List(context.Background())
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("List on an empty table = %d rows, want 0", len(got))
	}
}

func TestRootKeyStore_AppendKeepsPublicationOrder(t *testing.T) {
	ctx := context.Background()
	s := NewRootKeyStore(newDB(t))
	for _, r := range []struct{ hash, line string }{
		{"0000000b", "log+0000000b+BBBB"},
		{"0000000a", "log+0000000a+AAAA"},
	} {
		added, err := s.AppendIfAbsent(ctx, "log", r.hash, r.line)
		if err != nil {
			t.Fatalf("AppendIfAbsent(%s): %v", r.hash, err)
		}
		if !added {
			t.Fatalf("AppendIfAbsent(%s) reported no insert for a new keyhash", r.hash)
		}
	}
	got, err := s.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 2 || got[0].KeyHash != "0000000b" || got[1].KeyHash != "0000000a" {
		t.Fatalf("List = %+v, want 0000000b then 0000000a", got)
	}
	if got[0].Origin != "log" || got[0].Line != "log+0000000b+BBBB" || got[0].FirstPublishedAtMs == 0 {
		t.Fatalf("first row = %+v", got[0])
	}
}

func TestRootKeyStore_SameLineIsNoOp(t *testing.T) {
	ctx := context.Background()
	s := NewRootKeyStore(newDB(t))
	if _, err := s.AppendIfAbsent(ctx, "log", "0000000a", "log+0000000a+AAAA"); err != nil {
		t.Fatalf("first append: %v", err)
	}
	added, err := s.AppendIfAbsent(ctx, "log", "0000000a", "log+0000000a+AAAA")
	if err != nil {
		t.Fatalf("second append: %v", err)
	}
	if added {
		t.Fatal("appending a published line again reported an insert")
	}
	got, err := s.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("List = %d rows, want 1", len(got))
	}
}

func TestRootKeyStore_DifferentLineUnderPublishedKeyHash(t *testing.T) {
	ctx := context.Background()
	s := NewRootKeyStore(newDB(t))
	if _, err := s.AppendIfAbsent(ctx, "log", "0000000a", "log+0000000a+AAAA"); err != nil {
		t.Fatalf("first append: %v", err)
	}
	_, err := s.AppendIfAbsent(ctx, "log", "0000000a", "log+0000000a+CCCC")
	if !errors.Is(err, ErrRootKeyConflict) {
		t.Fatalf("err = %v, want ErrRootKeyConflict", err)
	}
	got, err := s.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 1 || got[0].Line != "log+0000000a+AAAA" {
		t.Fatalf("List = %+v, want the first line kept", got)
	}
}

func TestRootKeyStore_ClosedDB(t *testing.T) {
	db := newDB(t)
	s := NewRootKeyStore(db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(context.Background()); err == nil {
		t.Fatal("List on a closed DB succeeded")
	}
	if _, err := s.AppendIfAbsent(context.Background(), "log", "0000000a", "x"); err == nil {
		t.Fatal("AppendIfAbsent on a closed DB succeeded")
	}
}

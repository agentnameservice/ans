package service

import (
	"context"
	"crypto/ecdsa"
	"testing"
)

// Checkpoints signed before a key change verify once the earlier key is
// registered; without it they do not.
func TestCheckpointService_VerifiesEveryPublishedKey(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	a, b := newRootKeyKey(t), newRootKeyKey(t)
	f.storeCheckpoint(t, 1, signedCheckpoint(t, rootKeysOrigin, 1, a))
	f.storeCheckpoint(t, 2, signedCheckpoint(t, rootKeysOrigin, 2, b))
	ctx := context.Background()

	valid := func(svc *CheckpointService, size uint64) bool {
		t.Helper()
		rec, err := f.cps.ByTreeSizeAtLeast(ctx, size)
		if err != nil {
			t.Fatal(err)
		}
		cv := svc.viewFromRecord(rec)
		if len(cv.Signatures) != 1 {
			t.Fatalf("tree size %d: %d signatures, want 1", size, len(cv.Signatures))
		}
		return cv.Signatures[0].Valid
	}

	currentOnly := NewCheckpointService(f.cps).WithVerifiers(&b.PublicKey, "")
	if valid(currentOnly, 1) {
		t.Fatal("checkpoint signed by the previous key verified without that key")
	}
	if !valid(currentOnly, 2) {
		t.Fatal("checkpoint signed by the current key did not verify")
	}

	all := NewCheckpointService(f.cps).WithVerifiers(&b.PublicKey, "").
		WithVerificationKeys(map[string]*ecdsa.PublicKey{
			keyHashHex(t, &a.PublicKey): &a.PublicKey,
			keyHashHex(t, &b.PublicKey): &b.PublicKey,
		})
	if !valid(all, 1) || !valid(all, 2) {
		t.Fatal("checkpoints did not verify against every published key")
	}

	none := NewCheckpointService(f.cps).WithVerifiers(nil, "")
	if valid(none, 2) {
		t.Fatal("checkpoint verified without any key")
	}
}

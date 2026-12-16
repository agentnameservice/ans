package service

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	sqlitetl "github.com/agentnameservice/ans/internal/adapter/store/sqlitetl"
	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/lognote"
)

const rootKeysOrigin = "ans-test"

func newRootKeyKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func keyHashHex(t *testing.T, pub *ecdsa.PublicKey) string {
	t.Helper()
	h, err := anscrypto.SPKIKeyIDHex4(pub)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func verificationLine(t *testing.T, origin string, pub *ecdsa.PublicKey) string {
	t.Helper()
	line, err := anscrypto.PublicKeyToVerificationLine(origin, pub)
	if err != nil {
		t.Fatal(err)
	}
	return line
}

// signedCheckpoint returns a C2SP-shaped checkpoint note for treeSize,
// signed by key under name, as the TL's primary signer writes it.
func signedCheckpoint(t *testing.T, name string, treeSize uint64, key *ecdsa.PrivateKey) string {
	t.Helper()
	root := sha256.Sum256([]byte(fmt.Sprintf("root-%d", treeSize)))
	body := fmt.Sprintf("%s\n%d\n%s\n", rootKeysOrigin, treeSize, base64.StdEncoding.EncodeToString(root[:]))
	digest := sha256.Sum256([]byte(body))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	kh, err := anscrypto.SPKIKeyHash4(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	blob := append(append([]byte{}, kh...), sig...)
	return body + "\n— " + name + " " + base64.StdEncoding.EncodeToString(blob) + "\n"
}

type rootKeysFixture struct {
	db     *sqlitetl.DB
	store  *sqlitetl.RootKeyStore
	cps    *sqlitetl.CheckpointStore
	logger zerolog.Logger
}

func newRootKeysFixture(t *testing.T) *rootKeysFixture {
	t.Helper()
	db, err := sqlitetl.Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return &rootKeysFixture{
		db:     db,
		store:  sqlitetl.NewRootKeyStore(db),
		cps:    sqlitetl.NewCheckpointStore(db),
		logger: zerolog.Nop(),
	}
}

func (f *rootKeysFixture) storeCheckpoint(t *testing.T, treeSize uint64, note string) {
	t.Helper()
	root := sha256.Sum256([]byte(note))
	if err := f.cps.Store(context.Background(), treeSize, root[:], []byte(note), rootKeysOrigin); err != nil {
		t.Fatal(err)
	}
}

// body returns the /root-keys body as the handler serves it.
func (f *rootKeysFixture) body(t *testing.T) []byte {
	t.Helper()
	body, err := NewRootKeyService(f.store).Body(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func (f *rootKeysFixture) ensure(t *testing.T, pub *ecdsa.PublicKey) (*RootKeySet, error) {
	t.Helper()
	return EnsureRootKeys(context.Background(), f.store, f.cps, rootKeysOrigin, pub, f.logger)
}

func TestEnsureRootKeys_NewLogPublishesCurrentKey(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	a := newRootKeyKey(t)

	set, err := f.ensure(t, &a.PublicKey)
	if err != nil {
		t.Fatalf("EnsureRootKeys: %v", err)
	}
	if got, want := f.body(t), verificationLine(t, rootKeysOrigin, &a.PublicKey)+"\n"; string(got) != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
	if len(set.Keys) != 1 || !set.Keys[keyHashHex(t, &a.PublicKey)].Equal(&a.PublicKey) {
		t.Fatalf("keys = %v, want only the current key", set.Keys)
	}
}

func TestEnsureRootKeys_RestartWithSameKeyKeepsBody(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	a := newRootKeyKey(t)

	if _, err := f.ensure(t, &a.PublicKey); err != nil {
		t.Fatal(err)
	}
	first := f.body(t)
	f.storeCheckpoint(t, 1, signedCheckpoint(t, rootKeysOrigin, 1, a))
	if _, err := f.ensure(t, &a.PublicKey); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if second := f.body(t); string(second) != string(first) {
		t.Fatalf("restart body = %q, want %q", second, first)
	}
}

// A key change keeps the previous line byte for byte, first, and both
// keys verify what they signed.
func TestEnsureRootKeys_KeyChangeRetainsPreviousLine(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	a, b := newRootKeyKey(t), newRootKeyKey(t)

	if _, err := f.ensure(t, &a.PublicKey); err != nil {
		t.Fatal(err)
	}
	before := f.body(t)
	f.storeCheckpoint(t, 1, signedCheckpoint(t, rootKeysOrigin, 1, a))

	after, err := f.ensure(t, &b.PublicKey)
	if err != nil {
		t.Fatalf("EnsureRootKeys after key change: %v", err)
	}
	want := string(before) + verificationLine(t, rootKeysOrigin, &b.PublicKey) + "\n"
	if got := f.body(t); string(got) != want {
		t.Fatalf("body = %q, want %q", got, want)
	}
	if len(after.Keys) != 2 ||
		!after.Keys[keyHashHex(t, &a.PublicKey)].Equal(&a.PublicKey) ||
		!after.Keys[keyHashHex(t, &b.PublicKey)].Equal(&b.PublicKey) {
		t.Fatalf("keys = %v, want both keys", after.Keys)
	}

	// The served body is everything a verifier needs: a checkpoint
	// signed by the old key verifies against it.
	parsed := keysFromBody(t, f.body(t))
	if _, err := lognote.VerifyCheckpointNote([]byte(signedCheckpoint(t, rootKeysOrigin, 1, a)), parsed); err != nil {
		t.Fatalf("checkpoint signed by the previous key: %v", err)
	}
	if _, err := lognote.VerifyCheckpointNote([]byte(signedCheckpoint(t, rootKeysOrigin, 2, b)), parsed); err != nil {
		t.Fatalf("checkpoint signed by the current key: %v", err)
	}

	// Moving back to the first key adds nothing.
	if _, err := f.ensure(t, &a.PublicKey); err != nil {
		t.Fatal(err)
	}
	if got := f.body(t); string(got) != want {
		t.Fatalf("body after returning to the first key = %q, want %q", got, want)
	}
}

// A key changed before the line set was recorded cannot be published,
// so startup stops and records nothing.
func TestEnsureRootKeys_UnrecordedKeyChange(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	a, b := newRootKeyKey(t), newRootKeyKey(t)
	f.storeCheckpoint(t, 1, signedCheckpoint(t, rootKeysOrigin, 1, a))

	_, err := f.ensure(t, &b.PublicKey)
	if !errors.Is(err, ErrUnrecordedKeyChange) {
		t.Fatalf("err = %v, want ErrUnrecordedKeyChange", err)
	}
	if !strings.Contains(err.Error(), keyHashHex(t, &a.PublicKey)) {
		t.Fatalf("error %q does not name the checkpoint keyhash", err)
	}
	recs, err := f.store.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 0 {
		t.Fatalf("recorded %d lines after refusing to start, want 0", len(recs))
	}
}

// An upgrade of a log that never changed its key seeds the current line.
func TestEnsureRootKeys_UpgradeSeedsCurrentKey(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	a := newRootKeyKey(t)
	f.storeCheckpoint(t, 3, signedCheckpoint(t, rootKeysOrigin, 3, a))

	if _, err := f.ensure(t, &a.PublicKey); err != nil {
		t.Fatalf("EnsureRootKeys: %v", err)
	}
	if got := f.body(t); strings.Count(string(got), "\n") != 1 {
		t.Fatalf("body = %q, want one line", got)
	}
}

// Signatures from other signers on the checkpoint, such as a witness
// cosignature, are not this log's keys and are not checked.
func TestEnsureRootKeys_IgnoresOtherSigners(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	a, witness := newRootKeyKey(t), newRootKeyKey(t)
	note := signedCheckpoint(t, rootKeysOrigin, 1, a)
	other := signedCheckpoint(t, "witness.example", 1, witness)
	_, witnessLine, _ := strings.Cut(other, "\n\n")
	note += witnessLine
	f.storeCheckpoint(t, 1, note)

	if _, err := f.ensure(t, &a.PublicKey); err != nil {
		t.Fatalf("EnsureRootKeys: %v", err)
	}
}

// A checkpoint whose origin differs from the configured origin belongs
// to another log, for example after merkle.origin was changed. Startup
// stops and records nothing, so restoring the origin lets the TL start
// against the same database.
func TestEnsureRootKeys_RejectsCheckpointFromAnotherOrigin(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	a := newRootKeyKey(t)
	f.storeCheckpoint(t, 1, signedCheckpoint(t, rootKeysOrigin, 1, a))

	_, err := EnsureRootKeys(context.Background(), f.store, f.cps, "ans-renamed", &a.PublicKey, f.logger)
	if !errors.Is(err, ErrCheckpointOrigin) {
		t.Fatalf("err = %v, want ErrCheckpointOrigin", err)
	}
	records, err := f.store.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatalf("recorded %d lines under the changed origin, want none", len(records))
	}

	if _, err := f.ensure(t, &a.PublicKey); err != nil {
		t.Fatalf("EnsureRootKeys with the original origin: %v", err)
	}
}

// A checkpoint signed only by a witness carries no signature from the
// log, so the log's signing key cannot be checked against it.
func TestEnsureRootKeys_RequiresLogSignature(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	a, witness := newRootKeyKey(t), newRootKeyKey(t)
	f.storeCheckpoint(t, 1, signedCheckpoint(t, "witness.example", 1, witness))

	if _, err := f.ensure(t, &a.PublicKey); !errors.Is(err, ErrCheckpointOrigin) {
		t.Fatalf("err = %v, want ErrCheckpointOrigin", err)
	}
	records, err := f.store.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatalf("recorded %d lines, want none", len(records))
	}
}

// writeCheckpointFile writes note as the checkpoint file the log serves
// at /checkpoint and returns the tile storage directory.
func writeCheckpointFile(t *testing.T, note string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "checkpoint"), []byte(note), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A log started on an empty tree serves a signed size-zero checkpoint
// before any checkpoint row is stored. A key change on the first
// upgraded start is checked against the checkpoint file, and refusing
// the change leaves tl_root_keys empty so the log can restart on the
// original key.
func TestEnsureRootKeys_ChecksPublishedCheckpointFile(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	a, b := newRootKeyKey(t), newRootKeyKey(t)
	cps := NewPublishedCheckpointReader(f.cps, writeCheckpointFile(t, signedCheckpoint(t, rootKeysOrigin, 0, a)))
	ensure := func(pub *ecdsa.PublicKey) error {
		_, err := EnsureRootKeys(context.Background(), f.store, cps, rootKeysOrigin, pub, f.logger)
		return err
	}

	if err := ensure(&b.PublicKey); !errors.Is(err, ErrUnrecordedKeyChange) {
		t.Fatalf("err = %v, want ErrUnrecordedKeyChange", err)
	}
	records, err := f.store.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatalf("recorded %d lines for the refused key, want none", len(records))
	}

	if err := ensure(&a.PublicKey); err != nil {
		t.Fatalf("EnsureRootKeys with the original key: %v", err)
	}
}

func TestPublishedCheckpointReader(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	a := newRootKeyKey(t)
	fileNote := signedCheckpoint(t, rootKeysOrigin, 0, a)

	t.Run("no stored row and no file", func(t *testing.T) {
		f := newRootKeysFixture(t)
		if _, err := NewPublishedCheckpointReader(f.cps, t.TempDir()).Latest(ctx); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("err = %v, want domain.ErrNotFound", err)
		}
	})
	t.Run("stored row wins over the file", func(t *testing.T) {
		f := newRootKeysFixture(t)
		stored := signedCheckpoint(t, rootKeysOrigin, 2, a)
		f.storeCheckpoint(t, 2, stored)
		rec, err := NewPublishedCheckpointReader(f.cps, writeCheckpointFile(t, fileNote)).Latest(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if rec.TreeSize != 2 || rec.CheckpointRaw != stored {
			t.Fatalf("got tree size %d, want the stored checkpoint at 2", rec.TreeSize)
		}
	})
	t.Run("file when no stored row", func(t *testing.T) {
		f := newRootKeysFixture(t)
		rec, err := NewPublishedCheckpointReader(f.cps, writeCheckpointFile(t, fileNote)).Latest(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if rec.TreeSize != 0 || rec.CheckpointRaw != fileNote {
			t.Fatalf("got tree size %d, want the checkpoint file at 0", rec.TreeSize)
		}
	})
	t.Run("unreadable file", func(t *testing.T) {
		f := newRootKeysFixture(t)
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "checkpoint"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := NewPublishedCheckpointReader(f.cps, dir).Latest(ctx); err == nil || errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("err = %v, want a read error", err)
		}
	})
	t.Run("unparsable file", func(t *testing.T) {
		f := newRootKeysFixture(t)
		if _, err := NewPublishedCheckpointReader(f.cps, writeCheckpointFile(t, "not a checkpoint")).Latest(ctx); err == nil {
			t.Fatal("Latest accepted an unparsable checkpoint file")
		}
	})
	t.Run("store error", func(t *testing.T) {
		boom := errors.New("boom")
		if _, err := NewPublishedCheckpointReader(failingCheckpointReader{err: boom}, t.TempDir()).Latest(ctx); !errors.Is(err, boom) {
			t.Fatalf("err = %v, want boom", err)
		}
	})
}

func TestEnsureRootKeys_RejectsStoredLineForAnotherOrigin(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	a, b := newRootKeyKey(t), newRootKeyKey(t)
	if _, err := f.store.AppendIfAbsent(context.Background(), "other-log",
		keyHashHex(t, &a.PublicKey), verificationLine(t, "other-log", &a.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.ensure(t, &b.PublicKey); !errors.Is(err, ErrRootKeyRecord) {
		t.Fatalf("err = %v, want ErrRootKeyRecord", err)
	}
}

func TestEnsureRootKeys_RejectsStoredLineWithWrongKeyHash(t *testing.T) {
	t.Parallel()
	a, b := newRootKeyKey(t), newRootKeyKey(t)
	for name, rec := range map[string]struct{ hash, line string }{
		"hash column": {keyHashHex(t, &b.PublicKey), verificationLine(t, rootKeysOrigin, &a.PublicKey)},
		"line keyhash": {keyHashHex(t, &a.PublicKey), strings.Replace(
			verificationLine(t, rootKeysOrigin, &a.PublicKey),
			keyHashHex(t, &a.PublicKey), keyHashHex(t, &b.PublicKey), 1)},
		"unparsable": {"00000000", rootKeysOrigin + "+00000000+!!!"},
		"not ecdsa":  {"00000000", rootKeysOrigin + "+00000000+" + base64.StdEncoding.EncodeToString(append([]byte{0x01}, make([]byte, 32)...))},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRootKeysFixture(t)
			if _, err := f.store.AppendIfAbsent(context.Background(), rootKeysOrigin, rec.hash, rec.line); err != nil {
				t.Fatal(err)
			}
			if _, err := f.ensure(t, &a.PublicKey); !errors.Is(err, ErrRootKeyRecord) {
				t.Fatalf("err = %v, want ErrRootKeyRecord", err)
			}
		})
	}
}

func TestEnsureRootKeys_LatestCheckpointNotANote(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	a := newRootKeyKey(t)
	f.storeCheckpoint(t, 1, "not a signed note")
	if _, err := f.ensure(t, &a.PublicKey); err == nil {
		t.Fatal("EnsureRootKeys accepted a checkpoint without signatures")
	}
}

type failingRootKeyStore struct {
	listErr, appendErr error
}

func (s failingRootKeyStore) List(context.Context) ([]sqlitetl.RootKeyRecord, error) {
	return nil, s.listErr
}

func (s failingRootKeyStore) AppendIfAbsent(context.Context, string, string, string) (bool, error) {
	return false, s.appendErr
}

// staleListStore returns an empty first List, as when another instance
// records the line after this one read the table, and fails later Lists
// with laterErr when it is set.
type staleListStore struct {
	*sqlitetl.RootKeyStore
	calls    int
	laterErr error
}

func (s *staleListStore) List(ctx context.Context) ([]sqlitetl.RootKeyRecord, error) {
	s.calls++
	if s.calls == 1 {
		return nil, nil
	}
	if s.laterErr != nil {
		return nil, s.laterErr
	}
	return s.RootKeyStore.List(ctx)
}

// When another instance records the line between the read and the
// append, the logged line count comes from the store, not the stale read.
func TestEnsureRootKeys_LogsStoredLineCount(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	a := newRootKeyKey(t)
	if _, err := f.ensure(t, &a.PublicKey); err != nil {
		t.Fatal(err)
	}

	var logs bytes.Buffer
	store := &staleListStore{RootKeyStore: f.store}
	if _, err := EnsureRootKeys(context.Background(), store, f.cps, rootKeysOrigin, &a.PublicKey,
		zerolog.New(&logs)); err != nil {
		t.Fatalf("EnsureRootKeys: %v", err)
	}
	if !strings.Contains(logs.String(), `"publishedLines":1,"message":"root keys ready"`) {
		t.Fatalf("logs = %s, want publishedLines 1 on root keys ready", logs.String())
	}
}

type failingCheckpointReader struct{ err error }

func (r failingCheckpointReader) Latest(context.Context) (*sqlitetl.CheckpointRecord, error) {
	return nil, r.err
}

func TestEnsureRootKeys_StoreErrors(t *testing.T) {
	t.Parallel()
	a := newRootKeyKey(t)
	boom := errors.New("boom")
	f := newRootKeysFixture(t)
	cases := map[string]struct {
		store rootKeyStore
		cps   latestCheckpointReader
	}{
		"list":              {failingRootKeyStore{listErr: boom}, f.cps},
		"append":            {failingRootKeyStore{appendErr: boom}, f.cps},
		"checkpoint":        {f.store, failingCheckpointReader{err: boom}},
		"list after append": {&staleListStore{RootKeyStore: f.store, laterErr: boom}, f.cps},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := EnsureRootKeys(context.Background(), tc.store, tc.cps, rootKeysOrigin, &a.PublicKey, zerolog.Nop())
			if !errors.Is(err, boom) {
				t.Fatalf("err = %v, want boom", err)
			}
		})
	}
}

// Every TL signature is ES256, so a key on another curve cannot sign
// for the log. Startup stops before its line reaches the append-only
// table, leaving nothing to clean up after the key is corrected.
func TestEnsureRootKeys_RejectsNonP256Key(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.ensure(t, &p384.PublicKey); !errors.Is(err, ErrUnsupportedSigningKey) {
		t.Fatalf("err = %v, want ErrUnsupportedSigningKey", err)
	}
	records, err := f.store.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 0 {
		t.Fatalf("recorded %d lines for a P-384 key, want none", len(records))
	}
}

func TestEnsureRootKeys_InvalidCurrentKey(t *testing.T) {
	t.Parallel()
	f := newRootKeysFixture(t)
	// A P-256 key whose point is off the curve passes the curve check
	// and fails to encode.
	offCurve := &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}
	if _, err := f.ensure(t, offCurve); err == nil {
		t.Fatal("EnsureRootKeys accepted a key that cannot be encoded")
	} else if errors.Is(err, ErrUnsupportedSigningKey) {
		t.Fatalf("err = %v, want an encoding error", err)
	}
}

type failingRootKeyLister struct{}

func (failingRootKeyLister) List(context.Context) ([]sqlitetl.RootKeyRecord, error) {
	return nil, errors.New("store unavailable")
}

func TestRootKeyService_BodyStoreError(t *testing.T) {
	t.Parallel()
	if _, err := NewRootKeyService(failingRootKeyLister{}).Body(context.Background()); err == nil {
		t.Fatal("Body returned no error when the store failed")
	}
}

// keysFromBody parses a /root-keys body the way a verifier does.
func keysFromBody(t *testing.T, body []byte) map[string]*ecdsa.PublicKey {
	t.Helper()
	keys := map[string]*ecdsa.PublicKey{}
	for _, line := range strings.Split(strings.TrimSpace(string(body)), "\n") {
		parsed, err := anscrypto.ParseVerificationLine(line)
		if err != nil {
			t.Fatal(err)
		}
		pub := parsed.(*ecdsa.PublicKey)
		keys[strings.SplitN(line, "+", 3)[1]] = pub
	}
	return keys
}

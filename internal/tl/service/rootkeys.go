package service

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/rs/zerolog"

	sqlitetl "github.com/agentnameservice/ans/internal/adapter/store/sqlitetl"
	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/lognote"
)

// ErrUnrecordedKeyChange is returned by EnsureRootKeys when the latest
// checkpoint was signed by a key with no line in tl_root_keys.
// /root-keys cannot serve a line for the unrecorded key, so receipts and
// checkpoints signed with the unrecorded key would stop verifying, and
// the TL does not start.
var ErrUnrecordedKeyChange = errors.New("tl: latest checkpoint was signed by an unrecorded key")

// ErrUnsupportedSigningKey is returned by EnsureRootKeys when the
// signing key is not on P-256. Every TL signature is ES256, and
// tl_root_keys is append-only, so the check runs before anything is
// written and the TL does not start.
var ErrUnsupportedSigningKey = errors.New("tl: signing key must be ECDSA P-256")

// ErrCheckpointOrigin is returned by EnsureRootKeys when the latest
// checkpoint names an origin other than the configured origin, or
// carries no signature under the configured origin. Nothing is written
// to tl_root_keys, and the TL does not start.
var ErrCheckpointOrigin = errors.New("tl: latest checkpoint does not belong to this log")

// ErrRootKeyRecord is returned by EnsureRootKeys when a line in
// tl_root_keys does not match the log: the line names a different
// origin, or the line's keyhash does not match the key in the line.
// The TL does not start.
var ErrRootKeyRecord = errors.New("tl: stored root key does not match this log")

// RootKeySet is the verification key set recorded at startup.
type RootKeySet struct {
	// Keys maps the 8-char hex keyhash of every published line to its
	// key, for verifying anything the TL has signed with any of them.
	Keys map[string]*ecdsa.PublicKey
}

type rootKeyLister interface {
	List(ctx context.Context) ([]sqlitetl.RootKeyRecord, error)
}

type rootKeyStore interface {
	rootKeyLister
	AppendIfAbsent(ctx context.Context, origin, keyHash, line string) (bool, error)
}

type latestCheckpointReader interface {
	Latest(ctx context.Context) (*sqlitetl.CheckpointRecord, error)
}

// PublishedCheckpointReader reads the latest stored checkpoint, falling
// back to the checkpoint file the log serves at /checkpoint. A log
// started on an empty tree serves a signed size-zero checkpoint before
// any checkpoint row is stored, so EnsureRootKeys checks the signing key
// against the file in that case.
type PublishedCheckpointReader struct {
	store   latestCheckpointReader
	dataDir string
}

// NewPublishedCheckpointReader returns a PublishedCheckpointReader over
// store and the log's tile storage directory.
func NewPublishedCheckpointReader(store latestCheckpointReader, dataDir string) *PublishedCheckpointReader {
	return &PublishedCheckpointReader{store: store, dataDir: dataDir}
}

// Latest returns the latest stored checkpoint. When the store has none,
// Latest returns the checkpoint file instead, or domain.ErrNotFound when
// the file does not exist either.
func (r *PublishedCheckpointReader) Latest(ctx context.Context) (*sqlitetl.CheckpointRecord, error) {
	rec, err := r.store.Latest(ctx)
	if !errors.Is(err, domain.ErrNotFound) {
		return rec, err
	}
	raw, fileErr := readCheckpointFile(r.dataDir)
	if errors.Is(fileErr, fs.ErrNotExist) {
		return nil, err
	}
	if fileErr != nil {
		return nil, fmt.Errorf("tl: read checkpoint file: %w", fileErr)
	}
	size, _, parseErr := parseCheckpointHeader(raw)
	if parseErr != nil {
		return nil, fmt.Errorf("tl: parse checkpoint file: %w", parseErr)
	}
	return &sqlitetl.CheckpointRecord{TreeSize: size, CheckpointRaw: string(raw)}, nil
}

// RootKeyService serves the /root-keys body from the stored lines.
type RootKeyService struct {
	store rootKeyLister
}

// NewRootKeyService returns a RootKeyService that reads store.
func NewRootKeyService(store rootKeyLister) *RootKeyService {
	return &RootKeyService{store: store}
}

// Body returns every published verification line in publication order,
// oldest first, each terminated by "\n". It reads the store on every
// call, so a line another instance records shows up without a restart.
func (s *RootKeyService) Body(ctx context.Context) ([]byte, error) {
	records, err := s.store.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("tl: list root keys: %w", err)
	}
	var body strings.Builder
	for _, r := range records {
		body.WriteString(r.Line)
		body.WriteByte('\n')
	}
	return []byte(body.String()), nil
}

// EnsureRootKeys records the current signing key's verification line and
// returns the keys of every line the TL has published (ANS-4 section
// 5.1: a TL MAY add a key and MUST retain every previously published
// line). Registration is idempotent: the same line again is a no-op, and
// a different line under a published keyhash returns
// sqlitetl.ErrRootKeyConflict.
//
// EnsureRootKeys records nothing and returns an error when the signing
// key is not on P-256 (ErrUnsupportedSigningKey), when a stored line does
// not belong to origin or does not match its keyhash (ErrRootKeyRecord),
// or when the latest checkpoint from checkpoints fails the checks in
// checkLatestCheckpointKey (ErrCheckpointOrigin, ErrUnrecordedKeyChange).
// A log without a checkpoint passes the checkpoint checks.
func EnsureRootKeys(
	ctx context.Context,
	store rootKeyStore,
	checkpoints latestCheckpointReader,
	origin string,
	current *ecdsa.PublicKey,
	logger zerolog.Logger,
) (*RootKeySet, error) {
	logger = logger.With().Str("component", "tl-root-keys").Logger()

	if current == nil || current.Curve != elliptic.P256() {
		logger.Error().Err(ErrUnsupportedSigningKey).Msg("refusing to record the signing key's line")
		return nil, ErrUnsupportedSigningKey
	}

	currentLine, err := anscrypto.PublicKeyToVerificationLine(origin, current)
	if err != nil {
		return nil, fmt.Errorf("tl: encode signing key line: %w", err)
	}
	currentHash, err := anscrypto.SPKIKeyIDHex4(current)
	if err != nil {
		return nil, fmt.Errorf("tl: signing key hash: %w", err)
	}

	records, err := store.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("tl: list root keys: %w", err)
	}
	keys, err := keysFromRecords(records, origin)
	if err != nil {
		logger.Error().Err(err).Msg("stored root keys do not match this log")
		return nil, err
	}

	if err := checkLatestCheckpointKey(ctx, checkpoints, origin, keys, currentHash); err != nil {
		logger.Error().Err(err).Str("keyHash", currentHash).Int("publishedLines", len(records)).
			Msg("refusing to start: latest checkpoint check failed")
		return nil, err
	}

	added, err := store.AppendIfAbsent(ctx, origin, currentHash, currentLine)
	if err != nil {
		logger.Error().Err(err).Str("keyHash", currentHash).Msg("record signing key line")
		return nil, fmt.Errorf("tl: record signing key line: %w", err)
	}
	if added {
		keys[currentHash] = current
	}

	// Count from the store after the append: another instance may have
	// recorded lines since the list above was read.
	published, err := store.List(ctx)
	if err != nil {
		logger.Error().Err(err).Str("keyHash", currentHash).Msg("list root keys after recording")
		return nil, fmt.Errorf("tl: list root keys: %w", err)
	}
	if added {
		logger.Info().Str("keyHash", currentHash).Int("publishedLines", len(published)).
			Msg("published TL verification line")
	}
	logger.Info().Str("keyHash", currentHash).Int("publishedLines", len(published)).
		Msg("root keys ready")
	return &RootKeySet{Keys: keys}, nil
}

// keysFromRecords parses every stored line and checks that it names
// origin and that its keyhash matches the key it carries.
func keysFromRecords(records []sqlitetl.RootKeyRecord, origin string) (map[string]*ecdsa.PublicKey, error) {
	keys := make(map[string]*ecdsa.PublicKey, len(records)+1)
	for _, r := range records {
		if r.Origin != origin {
			return nil, fmt.Errorf("%w: line %s names origin %q, log origin is %q",
				ErrRootKeyRecord, r.KeyHash, r.Origin, origin)
		}
		parsed, err := anscrypto.ParseVerificationLine(r.Line)
		if err != nil {
			return nil, fmt.Errorf("%w: line %s: %w", ErrRootKeyRecord, r.KeyHash, err)
		}
		pub, ok := parsed.(*ecdsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("%w: line %s does not carry an ECDSA key", ErrRootKeyRecord, r.KeyHash)
		}
		hash, err := anscrypto.SPKIKeyIDHex4(pub)
		if err != nil {
			return nil, fmt.Errorf("%w: line %s: %w", ErrRootKeyRecord, r.KeyHash, err)
		}
		if hash != r.KeyHash || !strings.HasPrefix(r.Line, origin+"+"+hash+"+") {
			return nil, fmt.Errorf("%w: line %s carries key %s", ErrRootKeyRecord, r.KeyHash, hash)
		}
		keys[hash] = pub
	}
	return keys, nil
}

// checkLatestCheckpointKey checks the latest checkpoint from checkpoints
// against the configured origin and the known keys. It returns
// ErrCheckpointOrigin when the checkpoint names another origin or has
// no signature under the configured origin, and ErrUnrecordedKeyChange
// when a signature under the configured origin has a keyhash that is
// neither a stored line nor the current key. Signatures under other
// names, such as witness cosignatures, are not checked.
func checkLatestCheckpointKey(
	ctx context.Context,
	checkpoints latestCheckpointReader,
	origin string,
	keys map[string]*ecdsa.PublicKey,
	currentHash string,
) error {
	cp, err := checkpoints.Latest(ctx)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("tl: read latest checkpoint: %w", err)
	}
	body, sigs, ok := lognote.SplitNote([]byte(cp.CheckpointRaw))
	if !ok {
		return fmt.Errorf("tl: latest checkpoint at tree size %d is not a signed note", cp.TreeSize)
	}
	if noteOrigin, _, _ := strings.Cut(string(body), "\n"); noteOrigin != origin {
		return fmt.Errorf("%w: checkpoint at tree size %d names origin %q, configured origin is %q",
			ErrCheckpointOrigin, cp.TreeSize, noteOrigin, origin)
	}
	logSignatures := 0
	for _, sig := range sigs {
		if sig.Name != "" && sig.Name != origin {
			continue
		}
		logSignatures++
		hash := sig.KeyHashHex()
		if hash == currentHash {
			continue
		}
		if _, ok := keys[hash]; ok {
			continue
		}
		return fmt.Errorf("%w: checkpoint at tree size %d has keyhash %s, current key is %s",
			ErrUnrecordedKeyChange, cp.TreeSize, hash, currentHash)
	}
	if logSignatures == 0 {
		return fmt.Errorf("%w: checkpoint at tree size %d has no signature under origin %q",
			ErrCheckpointOrigin, cp.TreeSize, origin)
	}
	return nil
}

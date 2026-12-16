package service

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	"golang.org/x/sync/singleflight"

	sqlitetl "github.com/agentnameservice/ans/internal/adapter/store/sqlitetl"
	"github.com/agentnameservice/ans/internal/tl/receipt"
)

// decodeStdBase64 is a tiny convenience around StdEncoding.DecodeString
// that returns a useful error message.
func decodeStdBase64(s string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("base64 decode %q: %w", s, err)
	}
	return raw, nil
}

// ErrLeafNotYetCovered is returned when a receipt is requested for
// a leaf that has been appended but is not yet covered by a signed
// checkpoint. Callers should retry after the configured checkpoint
// interval; the TL handler maps this to 503 with Retry-After.
var ErrLeafNotYetCovered = errors.New("tl: leaf not yet covered by a signed checkpoint")

// signingTimeout bounds the lookups, signing and writes that singleflight
// shares between concurrent callers (receipt minting and status-token
// signing). The shared work runs on the log's shutdown context rather than
// on any one caller's, as awaitAndStoreCheckpoint does, so a caller that
// cancels cannot fail the others waiting on the same signature, while
// shutdown still stops it.
const signingTimeout = 30 * time.Second

// Receipt is the wire representation handed to the handler: raw
// COSE_Sign1 bytes + the content-type the handler should stamp on
// the response. Keeping the content-type in the return value means
// the service is authoritative for the wire format — if a future
// change swaps to JSON-WebSignature or a v2 COSE variant, only this
// file changes.
type Receipt struct {
	Bytes       []byte
	ContentType string
}

// ReceiptService issues and caches SCITT COSE_Sign1 receipts.
//
// Each receipt contains an RFC 9162 inclusion proof (built via the
// shared BuildMerkleProof helper) and the JCS-canonical envelope
// bytes of the target event as the attached COSE payload. Signed by
// the TL's receipt-signing key (ECDSA P-256 / ES256).
//
// Each leaf is signed once: the first request after a signed checkpoint
// covers the leaf mints a receipt against that checkpoint and stores it in
// `tl_receipts`; every later request returns the stored bytes. A receipt
// for (leaf, T) remains a valid inclusion proof against checkpoint T as
// the tree grows (ANS-4 §5.2), so anonymous receipt traffic never drives
// signing beyond one signature per event.
type ReceiptService struct {
	log       *LogService
	receipts  *sqlitetl.ReceiptStore
	generator receipt.Generator
	inflight  singleflight.Group
}

// NewReceiptService constructs a ReceiptService.
//
// The generator is created via internal/tl/receipt.NewKeyManagerGenerator
// at wire-up time (`cmd/ans-tl/main.go`) so this service doesn't
// need to know about KeyManager details.
func NewReceiptService(log *LogService, receipts *sqlitetl.ReceiptStore, generator receipt.Generator) *ReceiptService {
	return &ReceiptService{log: log, receipts: receipts, generator: generator}
}

// ForAgent returns a receipt for the most recent event of an agent.
// Returns the leaf's stored receipt, minting and storing it on first use.
func (s *ReceiptService) ForAgent(ctx context.Context, agentID string) (*Receipt, error) {
	rec, err := s.log.LatestEventByAgent(ctx, agentID)
	if err != nil {
		return nil, err
	}
	return s.buildOrFetch(ctx, rec)
}

// ForIdentity returns a receipt for the most recent event on an
// identity's stream — the same COSE_Sign1 machinery as agent
// receipts; receipts are leaf-scoped and don't care which read index
// found the leaf.
func (s *ReceiptService) ForIdentity(ctx context.Context, identityID string) (*Receipt, error) {
	rec, err := s.log.LatestEventByIdentity(ctx, identityID)
	if err != nil {
		return nil, err
	}
	return s.buildOrFetch(ctx, rec)
}

// ForLeafIndex returns a receipt for a specific leaf.
func (s *ReceiptService) ForLeafIndex(ctx context.Context, idx uint64) (*Receipt, error) {
	rec, err := s.log.EventByLeafIndex(ctx, idx)
	if err != nil {
		return nil, err
	}
	return s.buildOrFetch(ctx, rec)
}

func (s *ReceiptService) buildOrFetch(ctx context.Context, rec *sqlitetl.EventRecord) (*Receipt, error) {
	if stored, err := s.stored(ctx, rec.LeafIndex); err != nil || stored != nil {
		return stored, err
	}
	// Concurrent first requests for a leaf share one signature.
	v, err, _ := s.inflight.Do(strconv.FormatUint(rec.LeafIndex, 10), func() (any, error) {
		// This work is shared by every caller waiting on the leaf, so it runs
		// on its own context: one caller cancelling must not fail the others.
		workCtx, cancel := context.WithTimeout(s.log.shutdownCtx, signingTimeout)
		defer cancel()
		if stored, err := s.stored(workCtx, rec.LeafIndex); err != nil || stored != nil {
			return stored, err
		}
		return s.mint(workCtx, rec)
	})
	if err != nil {
		return nil, err
	}
	r, ok := v.(*Receipt)
	if !ok { // NOTE: unreachable; the singleflight func only returns *Receipt
		return nil, errors.New("receipt: unexpected value")
	}
	return r, nil
}

// stored returns the leaf's stored receipt, or (nil, nil) if none exists.
func (s *ReceiptService) stored(ctx context.Context, leafIndex uint64) (*Receipt, error) {
	latest, err := s.receipts.FindLatestByLeafIndex(ctx, leafIndex)
	if err != nil {
		return nil, fmt.Errorf("receipt: load stored receipt for leaf %d: %w", leafIndex, err)
	}
	if latest == nil {
		return nil, nil //nolint:nilnil // (nil, nil) means "not minted yet"
	}
	return &Receipt{Bytes: latest.ReceiptBlob, ContentType: receipt.MediaType}, nil
}

// mint signs a receipt for rec against the current covering checkpoint and
// stores it.
func (s *ReceiptService) mint(ctx context.Context, rec *sqlitetl.EventRecord) (*Receipt, error) {
	// Build the Merkle proof — shared with the badge handler via
	// the BuildMerkleProof helper, so the receipt's proof is always
	// consistent with the badge's merkleProof field.
	proof, err := BuildMerkleProof(ctx, s.log.log, rec)
	if err != nil {
		if errors.Is(err, ErrProofLeafNotCovered) {
			return nil, ErrLeafNotYetCovered
		}
		return nil, err
	}

	treeSize := uint64(proof.TreeSize) //nolint:gosec  // int64→uint64 always safe for tree sizes

	// Convert the JSON-friendly MerkleProof into the receipt
	// package's byte-oriented InclusionProof. proof.RootHash is
	// standard-base64 in MerkleProof for JSON consumers; we stored
	// the raw bytes in the store, but the helper only returns the
	// encoded form. Re-decode.
	rootBytes, err := decodeStdBase64(proof.RootHash)
	if err != nil {
		return nil, fmt.Errorf("receipt: decode root hash: %w", err)
	}
	path := make([][]byte, len(proof.Path))
	for i, p := range proof.Path {
		raw, err := decodeStdBase64(p)
		if err != nil {
			return nil, fmt.Errorf("receipt: decode path[%d]: %w", i, err)
		}
		path[i] = raw
	}
	var leafIndex uint64
	if proof.LeafIndex != nil {
		// Tree leaf indexes are non-negative by construction; the
		// int64→uint64 cast is safe in this domain.
		leafIndex = uint64(*proof.LeafIndex) //nolint:gosec // G115: leaf index always ≥ 0
	}
	ip := &receipt.InclusionProof{
		TreeSize:  treeSize,
		LeafIndex: leafIndex,
		Path:      path,
		RootHash:  rootBytes,
	}

	coseBytes, err := s.generator.GenerateReceipt(ctx, ip, []byte(rec.RawEvent))
	if err != nil {
		return nil, fmt.Errorf("receipt: generate: %w", err)
	}

	// Store best-effort: failure here doesn't prevent returning the
	// receipt we just computed; the next request mints again. The
	// subject column is informational: the agent id for agent leaves,
	// the identity id for identity leaves.
	subjectID := rec.AgentID
	if subjectID == "" {
		subjectID = rec.IdentityID
	}
	_ = s.receipts.Store(ctx, rec.LeafIndex, subjectID, treeSize, coseBytes)

	return &Receipt{
		Bytes:       coseBytes,
		ContentType: receipt.MediaType,
	}, nil
}

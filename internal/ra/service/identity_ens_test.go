package service_test

// ens lane tests for IdentityService: register → challenge →
// verify-control → sealed IDENTITY_VERIFIED, rotation, replay, the
// wrong proof family, a retryable chain outage, and the kind disabled.
// The real noop adapter verifies real secp256k1 signatures (it waives
// only the on-chain owner binding), so the sealed account is exactly
// the test signer's.

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"sync"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"

	"github.com/agentnameservice/ans/internal/adapter/ensverifier"
	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
	"github.com/agentnameservice/ans/internal/ra/service"
	identityevent "github.com/agentnameservice/ans/internal/tl/event/identity"
)

const ensTestChainID = 11155111

// ethSigner is a test wallet: it signs a served signingInput the way a
// wallet's personal_sign does.
type ethSigner struct {
	priv    *secp256k1.PrivateKey
	address string // EIP-55
}

func newEthSigner(t *testing.T) *ethSigner {
	t.Helper()
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	h := sha3.NewLegacyKeccak256()
	h.Write(priv.PubKey().SerializeUncompressed()[1:])
	addr, err := anscrypto.ChecksumAddress(h.Sum(nil)[12:])
	if err != nil {
		t.Fatal(err)
	}
	return &ethSigner{priv: priv, address: addr}
}

// signEIP191 returns the 0x-hex [R || S || v] personal_sign signature
// (v ∈ {27, 28}; decred emits canonical low-S).
func (s *ethSigner) signEIP191(signingInput string) string {
	compact := ecdsa.SignCompact(s.priv, anscrypto.EIP191Digest([]byte(signingInput)), false)
	sig := append(append([]byte{}, compact[1:65]...), compact[0])
	return "0x" + hex.EncodeToString(sig)
}

func (s *ethSigner) account() string { return "eip155:11155111:" + s.address }

func ethProof(sig string) service.ProofSubmission {
	return service.ProofSubmission{EthSignature: &port.EthSignature{Encoding: port.EthEncodingEIP191, Signature: sig}}
}

func registerENS(t *testing.T, fx *identityFixture, name string) *service.IdentityChallengeResponse {
	t.Helper()
	res, err := fx.svc.Register(context.Background(), fx.providerID, name)
	if err != nil {
		t.Fatalf("register %s: %v", name, err)
	}
	return res
}

func TestIdentityLifecycle_ENSHappy(t *testing.T) {
	t.Parallel()
	fx := newIdentityFixtureWithENS(t, ensverifier.NewNoop(ensTestChainID))
	ctx := context.Background()
	wallet := newEthSigner(t)

	// Register: the value is ENSIP-15-canonicalized, the kind inferred,
	// and the noop adapter (no chain) offers one unkeyed challenge.
	res := registerENS(t, fx, "Acme-Corp.ETH")
	if res.Identity.Kind != domain.KindENS || res.Identity.Value != "acme-corp.eth" {
		t.Fatalf("registered %s %q", res.Identity.Kind, res.Identity.Value)
	}
	if len(res.Challenges) != 1 || res.Challenges[0].Kid != "" || res.Challenges[0].SigningInput == "" {
		t.Fatalf("challenge shape: %+v", res.Challenges)
	}

	// verify-control with an uppercase-hex signature: VERIFIED, and the
	// seal carries the canonical lowercase form.
	sig := wallet.signEIP191(res.Challenges[0].SigningInput)
	upper := "0x" + hexUpper(sig[2:])
	identity, err := fx.svc.VerifyControl(ctx, fx.providerID, res.Identity.IdentityID, ethProof(upper))
	if err != nil {
		t.Fatalf("verify-control: %v", err)
	}
	if identity.Status != domain.IdentityVerified || identity.ProofMethod != "ens-account-sig" {
		t.Fatalf("verified state: %+v", identity)
	}

	rows := fx.drainSealed(t)
	if len(rows) != 1 {
		t.Fatalf("outbox rows: %d", len(rows))
	}
	inner := fx.decodeSealed(t, rows[0])
	if inner.EventType != identityevent.TypeIdentityVerified || inner.Kind != "ens" ||
		inner.ProofMethod != "ens-account-sig" || len(inner.Keys) != 1 {
		t.Fatalf("sealed event: %+v", inner)
	}
	key := inner.Keys[0]
	if key.SignedProof != sig || key.ProofEncoding != port.EthEncodingEIP191 {
		t.Fatalf("sealed proof = (%q, %q), want canonical (%q, eip191)", key.SignedProof, key.ProofEncoding, sig)
	}
	if key.SigningInput == "" || key.SigningInput != res.Challenges[0].SigningInput {
		t.Fatalf("sealed signingInput = %q, want the served one (%q)", key.SigningInput, res.Challenges[0].SigningInput)
	}
	var vm map[string]string
	if err := json.Unmarshal(key.VerificationMethod, &vm); err != nil {
		t.Fatalf("verification method: %v", err)
	}
	if vm["id"] != "ens:acme-corp.eth#owner" || vm["controller"] != "ens:acme-corp.eth" ||
		vm["type"] != "EcdsaSecp256k1RecoveryMethod2020" || vm["blockchainAccountId"] != wallet.account() {
		t.Fatalf("sealed verification method: %+v", vm)
	}

	// Replay: the nonce was consumed with the seal.
	_, err = fx.svc.VerifyControl(ctx, fx.providerID, res.Identity.IdentityID, ethProof(sig))
	leiCode(t, err, "PRICC_TOKEN_ALREADY_USED")
	if rows := fx.drainSealed(t); len(rows) != 0 {
		t.Fatalf("a replay must not seal, got %d rows", len(rows))
	}
}

func hexUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'f' {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}

func TestIdentityRotate_ENS(t *testing.T) {
	t.Parallel()
	fx := newIdentityFixtureWithENS(t, ensverifier.NewNoop(ensTestChainID))
	ctx := context.Background()
	wallet := newEthSigner(t)

	res := registerENS(t, fx, "acme-corp.eth")
	if _, err := fx.svc.VerifyControl(ctx, fx.providerID, res.Identity.IdentityID,
		ethProof(wallet.signEIP191(res.Challenges[0].SigningInput))); err != nil {
		t.Fatalf("verify-control: %v", err)
	}
	fx.drainSealed(t)

	// Rotate to a new name, proven by a new owner account.
	rot, err := fx.svc.Rotate(ctx, fx.providerID, res.Identity.IdentityID, "agents.acme-corp.eth")
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if rows := fx.drainSealed(t); len(rows) != 0 {
		t.Fatalf("PUT must not seal, got %d rows", len(rows))
	}
	next := newEthSigner(t)
	if _, err := fx.svc.VerifyControl(ctx, fx.providerID, res.Identity.IdentityID,
		ethProof(next.signEIP191(rot.Challenges[0].SigningInput))); err != nil {
		t.Fatalf("rotation verify-control: %v", err)
	}
	rows := fx.drainSealed(t)
	if len(rows) != 1 {
		t.Fatalf("rotation rows: %d", len(rows))
	}
	inner := fx.decodeSealed(t, rows[0])
	if inner.EventType != identityevent.TypeIdentityUpdated || inner.Value != "agents.acme-corp.eth" ||
		inner.PreviousValue != "acme-corp.eth" || len(inner.Keys) != 1 {
		t.Fatalf("IDENTITY_UPDATED: %+v", inner)
	}
	var vm map[string]string
	if err := json.Unmarshal(inner.Keys[0].VerificationMethod, &vm); err != nil {
		t.Fatal(err)
	}
	if vm["blockchainAccountId"] != next.account() || vm["id"] != "ens:agents.acme-corp.eth#owner" {
		t.Fatalf("rotated verification method: %+v", vm)
	}
}

// scriptedENS wraps a real verifier, overriding owner resolution and
// failing the first N VerifyControl calls with a fixed error.
type scriptedENS struct {
	port.ENSControlVerifier
	owner     string
	mu        sync.Mutex
	failFirst int
	failWith  error
}

func (s *scriptedENS) ResolveOwner(context.Context, string) (string, error) { return s.owner, nil }

func (s *scriptedENS) VerifyControl(ctx context.Context, name, in string, sig port.EthSignature) (string, error) {
	s.mu.Lock()
	if s.failFirst > 0 {
		s.failFirst--
		s.mu.Unlock()
		return "", s.failWith
	}
	s.mu.Unlock()
	return s.ENSControlVerifier.VerifyControl(ctx, name, in, sig)
}

func TestIdentityVerifyControl_ENSFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("resolved owner is the challenge kid", func(t *testing.T) {
		owner := "eip155:11155111:0x2Ad4B525272048E95453a9740abD477e1dF9e32D"
		fx := newIdentityFixtureWithENS(t, &scriptedENS{ENSControlVerifier: ensverifier.NewNoop(ensTestChainID), owner: owner})
		res := registerENS(t, fx, "acme-corp.eth")
		if len(res.Challenges) != 1 || res.Challenges[0].Kid != owner {
			t.Fatalf("challenge kid = %+v", res.Challenges)
		}
	})

	t.Run("wrong proof family", func(t *testing.T) {
		fx := newIdentityFixtureWithENS(t, ensverifier.NewNoop(ensTestChainID))
		res := registerENS(t, fx, "acme-corp.eth")
		_, err := fx.svc.VerifyControl(ctx, fx.providerID, res.Identity.IdentityID,
			service.ProofSubmission{SignedProofs: []string{"a.b.c"}})
		leiCode(t, err, "IDENTIFIER_PROOF_INVALID")
	})

	t.Run("malformed envelope", func(t *testing.T) {
		fx := newIdentityFixtureWithENS(t, ensverifier.NewNoop(ensTestChainID))
		res := registerENS(t, fx, "acme-corp.eth")
		_, err := fx.svc.VerifyControl(ctx, fx.providerID, res.Identity.IdentityID,
			service.ProofSubmission{EthSignature: &port.EthSignature{Encoding: "EIP191", Signature: "0xab"}})
		leiCode(t, err, "IDENTIFIER_PROOF_INVALID")
	})

	t.Run("signature over a different input", func(t *testing.T) {
		fx := newIdentityFixtureWithENS(t, &scriptedENS{
			ENSControlVerifier: rejectingENS{},
		})
		res := registerENS(t, fx, "acme-corp.eth")
		_, err := fx.svc.VerifyControl(ctx, fx.providerID, res.Identity.IdentityID,
			ethProof(newEthSigner(t).signEIP191("not the served input")))
		leiCode(t, err, "ENS_SIGNATURE_INVALID")
	})

	t.Run("a chain outage is retryable with the same proof", func(t *testing.T) {
		v := &scriptedENS{
			ENSControlVerifier: ensverifier.NewNoop(ensTestChainID),
			failFirst:          1,
			failWith:           domain.NewUnavailableError("ENS_CHAIN_UNAVAILABLE", "chain read failed"),
		}
		fx := newIdentityFixtureWithENS(t, v)
		res := registerENS(t, fx, "acme-corp.eth")
		proof := ethProof(newEthSigner(t).signEIP191(res.Challenges[0].SigningInput))
		_, err := fx.svc.VerifyControl(ctx, fx.providerID, res.Identity.IdentityID, proof)
		leiCode(t, err, "ENS_CHAIN_UNAVAILABLE")
		identity, err := fx.svc.VerifyControl(ctx, fx.providerID, res.Identity.IdentityID, proof)
		if err != nil || identity.Status != domain.IdentityVerified {
			t.Fatalf("retry after outage = (%+v, %v); the nonce must survive a retryable failure", identity, err)
		}
	})
}

// rejectingENS rejects every proof as the rpc adapter does when the
// signer is not the resolved owner.
type rejectingENS struct{}

func (rejectingENS) ResolveOwner(context.Context, string) (string, error) { return "", nil }

func (rejectingENS) VerifyControl(context.Context, string, string, port.EthSignature) (string, error) {
	return "", domain.NewValidationError("ENS_SIGNATURE_INVALID", "the signature was not produced by the name's current owner")
}

func TestIdentityRegister_ENSDisabled(t *testing.T) {
	t.Parallel()
	fx := newIdentityFixtureWithENS(t, nil)
	_, err := fx.svc.Register(context.Background(), fx.providerID, "acme-corp.eth")
	leiCode(t, err, "IDENTIFIER_KIND_UNSUPPORTED")
}

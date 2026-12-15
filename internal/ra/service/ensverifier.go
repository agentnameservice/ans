package service

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
	identityevent "github.com/agentnameservice/ans/internal/tl/event/identity"
)

// ensVerifier is the ens controlVerifier — the per-kind gate behind the
// ens identifier kind. It owns no chain state itself: owner resolution
// and signature verification route to the injected
// port.ENSControlVerifier (the noop quickstart adapter, or the real rpc
// adapter that reads the ENSv2 UniversalHelper).
//
// ens differs from the JWS kinds in two structural ways, both absorbed
// behind the seam:
//
//   - The authoritative "key" is not presented; it is the account that
//     currently owns the name, resolved on-chain at verify time. The
//     challenge names the resolved owner advisorily (or an unkeyed entry
//     when the adapter cannot resolve ahead of a proof).
//   - The proof is a single Ethereum account signature (not a JWS
//     array), and the seal commits a blockchainAccountId verification
//     method built from the resolved owner plus the signature and its
//     framing — there is no published document to quote.
type ensVerifier struct {
	v port.ENSControlVerifier
}

// Challenges resolves the name's current owner (advisory) and returns
// one challenge entry. When the owner resolves, its CAIP-10 account is
// the kid so the client knows which account must sign; when it cannot
// be resolved ahead of a proof (the noop adapter), a single unkeyed
// entry tells the client to sign with the owner account (the did:web
// noop precedent).
func (ev *ensVerifier) Challenges(
	ctx context.Context,
	identity *domain.VerifiedIdentity,
	signingInput string,
) ([]ProofChallenge, error) {
	owner, err := ev.v.ResolveOwner(ctx, identity.EffectiveValue())
	if err != nil {
		return nil, err
	}
	if owner == "" {
		return []ProofChallenge{{SigningInput: signingInput}}, nil
	}
	return []ProofChallenge{{Kid: owner, SigningInput: signingInput}}, nil
}

// VerifyProofs runs the ens control proof: it resolves the name's owner
// on-chain and checks that the submitted Ethereum signature over the
// served signingInput was produced by that owner. Seals one ProvenKey =
// a blockchainAccountId verification method (built from the resolved
// owner) + the signature + its framing + the served signingInput.
//
// The envelope is validated and canonicalized here, before any chain
// read, so a malformed request is IDENTIFIER_PROOF_INVALID (profile §2
// check 1) and the sealed proof has exactly one encoding: the framing
// token verbatim from the closed set and the signature as lowercase
// 0x-hex of the submitted bytes.
func (ev *ensVerifier) VerifyProofs(
	ctx context.Context,
	identity *domain.VerifiedIdentity,
	sub ProofSubmission,
	signingInput string,
) ([]identityevent.ProvenKey, error) {
	sig, err := canonicalEthSignature(sub.EthSignature)
	if err != nil {
		return nil, err
	}
	name := identity.EffectiveValue()
	owner, err := ev.v.VerifyControl(ctx, name, signingInput, sig)
	if err != nil {
		return nil, err
	}

	vm, err := json.Marshal(map[string]string{
		"id":                  fmt.Sprintf("ens:%s#owner", name),
		"type":                "EcdsaSecp256k1RecoveryMethod2020",
		"controller":          fmt.Sprintf("ens:%s", name),
		"blockchainAccountId": owner,
	})
	if err != nil {
		// SAFETY: a map of strings always marshals; handled defensively.
		return nil, domain.NewInternalError("PROOF_SEAL", "could not build ens verification method", err)
	}
	return []identityevent.ProvenKey{{
		VerificationMethod: vm,
		SignedProof:        sig.Signature,
		ProofEncoding:      sig.Encoding,
		SigningInput:       signingInput,
	}}, nil
}

// canonicalEthSignature validates the ethSignature envelope and returns
// its canonical form. The encoding must be exactly "eip191" or "eip712"
// (the wire enum — no case folding), and the signature a 0x-prefixed,
// even-length hex string, lowercased for the seal. A bare "0x" (zero
// bytes) is well-formed: a contract-account owner may accept an empty
// ERC-1271 signature (e.g. a Safe message pre-approved on-chain).
// Anything else is a malformed envelope, IDENTIFIER_PROOF_INVALID;
// whether the bytes are a valid signature is the verifier's
// ENS_SIGNATURE_INVALID.
func canonicalEthSignature(in *port.EthSignature) (port.EthSignature, error) {
	if in == nil || in.Signature == "" {
		return port.EthSignature{}, domain.NewValidationError("IDENTIFIER_PROOF_INVALID", "ethSignature is required")
	}
	if in.Encoding != port.EthEncodingEIP191 && in.Encoding != port.EthEncodingEIP712 {
		return port.EthSignature{}, domain.NewValidationError("IDENTIFIER_PROOF_INVALID",
			fmt.Sprintf("ethSignature.encoding must be %q or %q", port.EthEncodingEIP191, port.EthEncodingEIP712))
	}
	body, ok := strings.CutPrefix(in.Signature, "0x")
	if !ok {
		return port.EthSignature{}, domain.NewValidationError("IDENTIFIER_PROOF_INVALID",
			"ethSignature.signature must be 0x-prefixed hex")
	}
	if _, err := hex.DecodeString(body); err != nil {
		return port.EthSignature{}, domain.NewValidationError("IDENTIFIER_PROOF_INVALID",
			"ethSignature.signature must be 0x-prefixed hex")
	}
	return port.EthSignature{Encoding: in.Encoding, Signature: "0x" + strings.ToLower(body)}, nil
}

// compile-time conformance.
var _ controlVerifier = (*ensVerifier)(nil)

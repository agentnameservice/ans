package port

import "context"

// The two ens proof framings (the closed wire enum of
// ethSignature.encoding and the sealed proofEncoding).
const (
	// EthEncodingEIP191 is EIP-191 personal_sign over the signingInput.
	EthEncodingEIP191 = "eip191"
	// EthEncodingEIP712 is EIP-712 typed data: IdentityProof{string
	// signingInput} under the ans:identity-proof domain.
	EthEncodingEIP712 = "eip712"
)

// EthSignature is an Ethereum account signature submitted as an ens
// control proof: a message framing plus the signature bytes.
type EthSignature struct {
	// Encoding is the framing the signature was produced under:
	// EthEncodingEIP191 or EthEncodingEIP712.
	Encoding string
	// Signature is the 0x-prefixed hex signature: 65 bytes
	// ([R || S || v], v ∈ {27, 28}, low-S) from an EOA owner, or
	// whatever a contract-account owner's ERC-1271 isValidSignature
	// accepts (bounded by the verifier; may be empty, "0x").
	Signature string
}

// ENSControlVerifier is the outbound port behind the ens identifier
// kind. ens is account-based rather than a DID, so — following the
// DNS / LEI precedent — it gets its own port with a noop quickstart
// adapter and an rpc adapter selected by config (ens.type: noop | rpc).
//
// The controlling account is the current owner of the ENS name,
// resolved on-chain from the ENSv2 UniversalHelper (findExactOwner);
// control is an Ethereum account signature from that owner (EOA
// recovery, or ERC-1271 for a contract-account owner). The rpc adapter
// owns all chain I/O; the noop quickstart adapter verifies the signature
// (pure crypto) but waives the on-chain owner binding.
type ENSControlVerifier interface {
	// ResolveOwner resolves the ens name's current owner as a CAIP-10
	// account ("eip155:<chainId>:<eip55>"). It is advisory — it seeds
	// the 202 challenge's kid — and returns "" whenever no owner can be
	// named ahead of a proof: the adapter cannot resolve (the noop) or
	// the canonical walk yields no owner (unregistered, reserved,
	// expired, or a registry on the walk reverted). The binding check
	// happens at VerifyControl. An error means the lookup itself failed
	// and blocks the challenge: ENS_BAD_FORMAT,
	// ENS_OFFCHAIN_LOOKUP_BLOCKED, or the retryable ENS_CHAIN_UNAVAILABLE.
	ResolveOwner(ctx context.Context, name string) (ownerAccount string, err error)

	// VerifyControl establishes the name's controlling account and
	// checks that sig, over the served signingInput, proves control by
	// that account. It returns the owner as a CAIP-10 account for the
	// seal, or a typed ENS_* domain error (ENS_NAME_UNOWNED,
	// ENS_SIGNATURE_INVALID, ENS_CHAIN_UNAVAILABLE,
	// ENS_OFFCHAIN_LOOKUP_BLOCKED). Implementations never consume the
	// challenge nonce; the service owns nonce/transaction discipline.
	VerifyControl(ctx context.Context, name, signingInput string, sig EthSignature) (ownerAccount string, err error)
}

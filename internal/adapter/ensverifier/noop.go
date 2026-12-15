package ensverifier

import (
	"context"

	"github.com/agentnameservice/ans/internal/port"
)

// Noop is the quickstart ens control verifier. It never dials a chain.
//
// It consumes the SAME proof a client sends the rpc adapter — an
// Ethereum account signature over the served signingInput — and
// verifies that signature for real (secp256k1 recovery over the EIP-191
// / EIP-712 digest). What it WAIVES is the on-chain owner binding: it
// treats the recovered signer as the name's owner instead of resolving
// it on-chain, so a well-formed signature proves control of ANY name.
// This is the DNS / did:web / lei noop precedent — identical client
// bytes in either mode, the answer derived from the request, the
// external binding waived. Strictly for local development and tests;
// NOT for production.
type Noop struct {
	chainID uint64
}

// NewNoop returns the quickstart verifier for the given chain id, used
// only to shape the sealed CAIP-10 account and the EIP-712 digest.
func NewNoop(chainID uint64) *Noop { return &Noop{chainID: chainID} }

// ResolveOwner cannot resolve without a chain, so it returns "" — the
// challenge then offers a single unkeyed entry (the did:web-noop
// precedent) and the client names its account by signing.
func (n *Noop) ResolveOwner(_ context.Context, _ string) (string, error) {
	return "", nil
}

// VerifyControl recovers the signer from the proof and returns it as the
// owner CAIP-10 account, waiving the on-chain ownership check. A
// malformed or unverifiable signature is ENS_SIGNATURE_INVALID.
func (n *Noop) VerifyControl(_ context.Context, _, signingInput string, sig port.EthSignature) (string, error) {
	signer, err := recoverEthSigner(n.chainID, signingInput, sig)
	if err != nil {
		return "", err
	}
	return caip10(n.chainID, signer), nil
}

// compile-time conformance.
var _ port.ENSControlVerifier = (*Noop)(nil)

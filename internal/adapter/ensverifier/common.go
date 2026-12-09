// Package ensverifier provides the two port.ENSControlVerifier adapters
// behind the ens identifier kind:
//
//   - Noop — a zero-infrastructure quickstart verifier. It performs REAL
//     Ethereum signature recovery but WAIVES the on-chain owner binding,
//     treating the recovered signer as the name's owner. Any well-formed
//     signature thus "proves" control of any name — strictly for local
//     development and tests, NOT for production (the DNS / did:web / lei
//     noop precedent).
//   - RPC — the real adapter: resolves the owner on-chain via the ENSv2
//     UniversalHelper (findExactOwner) and verifies the signature against
//     that owner — EOA recovery (EIP-191 / EIP-712), or ERC-1271 when the
//     owner is a contract account.
//
// Selected by ens.type ("noop" | "rpc") in the RA config — the same
// pattern as dns.type ("noop" | "lookup") and the did:web resolver's
// identity.resolver.type ("noop" | "web").
package ensverifier

import (
	"encoding/hex"
	"fmt"
	"strings"

	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
)

// maxSignatureBytes caps a decoded proof signature. An EOA signature is
// exactly 65 bytes; an ERC-1271 contract-account signature has no fixed
// length (a Safe concatenates one 65-byte signature per required
// owner), so the cap only bounds the request — 8 KiB admits a 100+
// signer multisig.
const maxSignatureBytes = 8 << 10

// recoverEthSigner recovers the EIP-55 signer address from a 65-byte
// Ethereum account signature over the served signingInput, dispatching
// on the framing. Any malformed or unrecoverable input (including a
// non-65-byte signature or a high-S value) is ENS_SIGNATURE_INVALID.
// chainID binds the EIP-712 digest (ignored by the EIP-191 framing).
func recoverEthSigner(chainID uint64, signingInput string, sig port.EthSignature) (string, error) {
	raw, err := decodeSignature(sig.Signature)
	if err != nil {
		return "", err
	}
	return recoverRawSigner(chainID, signingInput, sig.Encoding, raw)
}

// recoverRawSigner is recoverEthSigner over already-decoded signature
// bytes.
func recoverRawSigner(chainID uint64, signingInput, encoding string, raw []byte) (string, error) {
	var (
		signer string
		err    error
	)
	switch encoding {
	case port.EthEncodingEIP191:
		signer, err = anscrypto.RecoverEIP191Signer([]byte(signingInput), raw)
	case port.EthEncodingEIP712:
		signer, err = anscrypto.RecoverEIP712Signer(chainID, signingInput, raw)
	default:
		return "", unsupportedEncoding(encoding)
	}
	if err != nil {
		return "", domain.NewValidationError("ENS_SIGNATURE_INVALID", err.Error())
	}
	return signer, nil
}

// proofDigest returns the 32-byte hash the signature commits to under
// the given framing — the value an ERC-1271 contract account is asked
// to validate.
func proofDigest(chainID uint64, signingInput, encoding string) ([]byte, error) {
	switch encoding {
	case port.EthEncodingEIP191:
		return anscrypto.EIP191Digest([]byte(signingInput)), nil
	case port.EthEncodingEIP712:
		return anscrypto.EIP712IdentityProofDigest(chainID, signingInput), nil
	default:
		return nil, unsupportedEncoding(encoding)
	}
}

func unsupportedEncoding(encoding string) error {
	return domain.NewValidationError("ENS_SIGNATURE_INVALID",
		fmt.Sprintf("unsupported eth signature encoding %q (want eip191 or eip712)", encoding))
}

// decodeSignature parses a 0x-prefixed hex signature of 0..8 KiB. The
// 65-byte EOA length is enforced by recovery, not here, because an
// ERC-1271 signature may be any length, including empty ("0x").
func decodeSignature(s string) ([]byte, error) {
	body, ok := strings.CutPrefix(s, "0x")
	if !ok {
		return nil, domain.NewValidationError("ENS_SIGNATURE_INVALID", "signature must be 0x-prefixed hex")
	}
	raw, err := hex.DecodeString(body)
	if err != nil {
		return nil, domain.NewValidationError("ENS_SIGNATURE_INVALID", "signature is not valid hex")
	}
	if len(raw) > maxSignatureBytes {
		return nil, domain.NewValidationError("ENS_SIGNATURE_INVALID",
			fmt.Sprintf("signature must be at most %d bytes, got %d", maxSignatureBytes, len(raw)))
	}
	return raw, nil
}

// caip10 formats an eip155 CAIP-10 account id from a chain id and an
// EIP-55 address.
func caip10(chainID uint64, eip55Addr string) string {
	return fmt.Sprintf("eip155:%d:%s", chainID, eip55Addr)
}

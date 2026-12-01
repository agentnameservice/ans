package crypto

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"golang.org/x/crypto/sha3"
)

// Ethereum account-signature primitives for account-based identifier
// kinds (the ens kind). These are the
// non-JOSE half of the proof system: secp256k1 over a Keccak-256 digest
// with Ethereum's own message framings, verified by public-key recovery
// (there is no published key to verify against — the signer address IS
// the key). All functions are pure; chain I/O lives behind a port.
//
// Two message framings are supported, both over the served signingInput
// (crypto.IdentityProofInput.SigningInput):
//
//   - EIP-191 personal_sign: keccak256("\x19Ethereum Signed Message:\n"
//     + len + signingInput).
//   - EIP-712 typed data: the profile's IdentityProof{string signingInput}
//     struct under the ans:identity-proof domain, bound to a chain id.
//
// Recovery yields the signer address in EIP-55 (ERC-55) checksummed
// form, the one canonical string a resolved owner is compared against.

const (
	// eip712DomainName / eip712DomainVersion are the fixed EIP-712
	// domain fields for ANS identity proofs (profile §10). chainId is
	// supplied per deployment (one deployment = one chain).
	eip712DomainName    = "ans:identity-proof"
	eip712DomainVersion = "1"
)

// ChecksumAddress renders a 20-byte Ethereum address in EIP-55 (ERC-55)
// mixed-case checksum form (e.g. 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed).
// The checksummed string is the canonical representation sealed and
// compared, so a given account yields exactly one string.
func ChecksumAddress(addr []byte) (string, error) {
	if len(addr) != 20 {
		return "", fmt.Errorf("eth: address must be 20 bytes, got %d", len(addr))
	}
	lower := hex.EncodeToString(addr)
	hash := keccak256([]byte(lower))
	var sb strings.Builder
	sb.Grow(2 + len(lower))
	sb.WriteString("0x")
	for i := range len(lower) {
		c := lower[i]
		if c >= 'a' && c <= 'f' {
			nibble := hash[i/2]
			if i%2 == 0 {
				nibble >>= 4
			} else {
				nibble &= 0x0f
			}
			if nibble >= 8 {
				c -= 'a' - 'A' // uppercase this hex letter
			}
		}
		sb.WriteByte(c)
	}
	return sb.String(), nil
}

// RecoverEIP191Signer recovers the EIP-55 signer address from an
// Ethereum personal_sign (EIP-191) signature over message.
func RecoverEIP191Signer(message, sig []byte) (string, error) {
	return recoverSigner(EIP191Digest(message), sig)
}

// RecoverEIP712Signer recovers the EIP-55 signer address from an EIP-712
// signature over the ANS IdentityProof typed data (profile §10): the
// IdentityProof{string signingInput} struct under the ans:identity-proof
// domain bound to chainID. signingInput is the served base64url proof
// input.
func RecoverEIP712Signer(chainID uint64, signingInput string, sig []byte) (string, error) {
	return recoverSigner(EIP712IdentityProofDigest(chainID, signingInput), sig)
}

// recoverSigner recovers the EIP-55 signer address from a 65-byte
// Ethereum signature ([R || S || v]) over digest. Only the canonical
// form is accepted, so one proof has exactly one sealed encoding:
//   - v is 27 or 28 — the form wallets emit for personal_sign and
//     typed data (the 0/1 recovery-id spelling of the same signature is
//     rejected);
//   - s is in the lower half of the curve order (EIP-2, as enforced by
//     Ethereum transactions and OpenZeppelin's ECDSA library): for every
//     valid (r, s) the pair (r, n-s) also verifies.
func recoverSigner(digest, sig []byte) (string, error) {
	if len(sig) != 65 {
		return "", fmt.Errorf("eth: signature must be 65 bytes, got %d", len(sig))
	}
	var s secp256k1.ModNScalar
	if overflow := s.SetByteSlice(sig[32:64]); overflow || s.IsOverHalfOrder() {
		return "", errors.New("eth: signature s value is not in the lower half of the curve order")
	}
	if sig[64] != 27 && sig[64] != 28 {
		return "", fmt.Errorf("eth: v must be 27 or 28, got %d", sig[64])
	}
	v := sig[64] - 27
	// decred's RecoverCompact takes [27+recid || R || S] for an
	// uncompressed key — the same layout Ethereum uses for v=27/28.
	compact := make([]byte, 65)
	compact[0] = 27 + v
	copy(compact[1:], sig[:64])
	pub, _, err := ecdsa.RecoverCompact(compact, digest)
	if err != nil {
		return "", fmt.Errorf("eth: recover signer: %w", err)
	}
	return ChecksumAddress(addressFromPubKey(pub))
}

// addressFromPubKey derives the 20-byte Ethereum address from a public
// key: the low 20 bytes of keccak256(X || Y).
func addressFromPubKey(pub *secp256k1.PublicKey) []byte {
	uncompressed := pub.SerializeUncompressed() // 0x04 || X(32) || Y(32)
	return keccak256(uncompressed[1:])[12:]
}

// EIP191Digest returns the EIP-191 personal_sign digest of message:
// keccak256("\x19Ethereum Signed Message:\n" + len(message) + message).
// It is the hash an ERC-1271 contract account is asked to validate for
// an eip191-framed proof.
func EIP191Digest(message []byte) []byte {
	prefix := fmt.Sprintf("\x19Ethereum Signed Message:\n%d", len(message))
	return keccak256([]byte(prefix), message)
}

// EIP712IdentityProofDigest computes the EIP-712 signing digest
// keccak256(0x1901 || domainSeparator || hashStruct(IdentityProof)) of
// the ANS IdentityProof{string signingInput} typed data bound to
// chainID. It is the hash an ERC-1271 contract account is asked to
// validate for an eip712-framed proof.
func EIP712IdentityProofDigest(chainID uint64, signingInput string) []byte {
	domainTypeHash := keccak256([]byte("EIP712Domain(string name,string version,uint256 chainId)"))
	domainSeparator := keccak256(
		domainTypeHash,
		keccak256([]byte(eip712DomainName)),
		keccak256([]byte(eip712DomainVersion)),
		uint256(chainID),
	)
	structTypeHash := keccak256([]byte("IdentityProof(string signingInput)"))
	structHash := keccak256(structTypeHash, keccak256([]byte(signingInput)))
	return keccak256([]byte{0x19, 0x01}, domainSeparator, structHash)
}

func keccak256(parts ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, p := range parts {
		_, _ = h.Write(p)
	}
	return h.Sum(nil)
}

// uint256 left-pads n into a 32-byte big-endian word (EIP-712 encoding
// of a uint256 value).
func uint256(n uint64) []byte {
	b := make([]byte, 32)
	binary.BigEndian.PutUint64(b[24:], n)
	return b
}

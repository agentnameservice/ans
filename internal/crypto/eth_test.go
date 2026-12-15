package crypto

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)

// ethSign produces an Ethereum-format 65-byte signature ([R||S||v],
// v in {27,28}) over digest, the way a wallet would.
func ethSign(t *testing.T, priv *secp256k1.PrivateKey, digest []byte) []byte {
	t.Helper()
	compact := ecdsa.SignCompact(priv, digest, false) // [27+recid || R || S]
	sig := make([]byte, 65)
	copy(sig, compact[1:65])
	sig[64] = compact[0]
	return sig
}

func TestChecksumAddress(t *testing.T) {
	// Canonical EIP-55 (ERC-55) test vectors.
	for _, want := range []string{
		"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
		"0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
		"0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
		"0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
	} {
		raw, err := hex.DecodeString(strings.TrimPrefix(strings.ToLower(want), "0x"))
		if err != nil {
			t.Fatalf("decode vector: %v", err)
		}
		got, err := ChecksumAddress(raw)
		if err != nil {
			t.Fatalf("ChecksumAddress: %v", err)
		}
		if got != want {
			t.Errorf("ChecksumAddress = %s, want %s", got, want)
		}
	}

	if _, err := ChecksumAddress(make([]byte, 19)); err == nil {
		t.Error("a 19-byte address should error")
	}
}

func TestRecoverEIP191Signer(t *testing.T) {
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	want, err := ChecksumAddress(addressFromPubKey(priv.PubKey()))
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("eyJpZGVudGlmaWVyIjoidGVzdG1vbi5ldGgifQ") // a served signingInput
	got, err := RecoverEIP191Signer(msg, ethSign(t, priv, EIP191Digest(msg)))
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if got != want {
		t.Fatalf("recovered %s, want %s", got, want)
	}

	// Message binding: a signature over a different message must not
	// recover the same signer against msg.
	other := ethSign(t, priv, EIP191Digest([]byte("a different message")))
	if wrong, _ := RecoverEIP191Signer(msg, other); wrong == want {
		t.Error("a signature over a different message must not recover the signer")
	}

	// The signed message is the served string itself, not the JCS bytes
	// it encodes: a signature over the base64url-decoded bytes must not
	// recover the signer.
	decoded, err := base64.RawURLEncoding.DecodeString(string(msg))
	if err != nil {
		t.Fatal(err)
	}
	overDecoded := ethSign(t, priv, EIP191Digest(decoded))
	if wrong, _ := RecoverEIP191Signer(msg, overDecoded); wrong == want {
		t.Error("a signature over the decoded JCS bytes must not recover the signer")
	}
}

func TestRecoverEIP191SignerErrors(t *testing.T) {
	msg := []byte("m")
	if _, err := RecoverEIP191Signer(msg, make([]byte, 64)); err == nil {
		t.Error("a 64-byte signature should error")
	}
	badV := make([]byte, 65)
	badV[64] = 5
	if _, err := RecoverEIP191Signer(msg, badV); err == nil {
		t.Error("recovery id 5 should error")
	}
	// R = 0 with an in-range S and a valid v passes every format check
	// but is not a recoverable signature.
	zeroR := make([]byte, 65)
	zeroR[63] = 1
	zeroR[64] = 27
	if _, err := RecoverEIP191Signer(msg, zeroR); err == nil || !strings.Contains(err.Error(), "recover signer") {
		t.Errorf("R = 0 should fail in recovery, got %v", err)
	}
}

func TestRecoverEIP712Signer(t *testing.T) {
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	want, err := ChecksumAddress(addressFromPubKey(priv.PubKey()))
	if err != nil {
		t.Fatal(err)
	}

	const chainID = 11155111 // Sepolia
	signingInput := "eyJpZGVudGlmaWVyIjoidGVzdG1vbi5ldGgifQ"
	got, err := RecoverEIP712Signer(chainID, signingInput, ethSign(t, priv, EIP712IdentityProofDigest(chainID, signingInput)))
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if got != want {
		t.Fatalf("recovered %s, want %s", got, want)
	}

	// Chain binding: the same signature under a different chain id must
	// not recover the same signer (chainId is inside the domain).
	if wrong, _ := RecoverEIP712Signer(1, signingInput, ethSign(t, priv, EIP712IdentityProofDigest(chainID, signingInput))); wrong == want {
		t.Error("an EIP-712 proof must be bound to the chain id")
	}
}

// Wallet-reproduced vectors: the fixed key 0x0102…1f20 signing the
// served signingInput below. Both signatures were produced
// independently of this package with Foundry (`cast wallet sign` for
// EIP-191, `cast wallet sign --data` with the IdentityProof typed data
// under the ans:identity-proof domain, chainId 11155111), so they pin
// the digest construction against a third-party implementation.
const (
	walletVecSigner       = "0x6370eF2f4Db3611D657b90667De398a2Cc2a370C"
	walletVecSigningInput = "eyJpZGVudGlmaWVyIjoidGVzdG1vbi5ldGgifQ"
	walletVecEIP191Sig    = "391db7848a4677191105329a67f458ac32379841d1913ebd2af2431f378acdeb32253f0413a015d87e35ea856c0c444c3d25910a9412f9457776e85d3af1d2fa1b"
	walletVecEIP712Sig    = "5a87f211b24371d325d47dbdee4b806cee6fd1abc372a05199bf9e5a8d3b90ed6710c794a8405ebee656b787a92834cf5641dce9a3c854a8896a144399f3b50c1c"
)

func TestRecoverWalletVectors(t *testing.T) {
	sig191, _ := hex.DecodeString(walletVecEIP191Sig)
	if got, err := RecoverEIP191Signer([]byte(walletVecSigningInput), sig191); err != nil || got != walletVecSigner {
		t.Fatalf("EIP-191 vector: (%s, %v)", got, err)
	}
	sig712, _ := hex.DecodeString(walletVecEIP712Sig)
	if got, err := RecoverEIP712Signer(11155111, walletVecSigningInput, sig712); err != nil || got != walletVecSigner {
		t.Fatalf("EIP-712 vector: (%s, %v)", got, err)
	}
}

// TestRecoverRejectsHighS checks the EIP-2 low-S rule: the malleated
// twin (r, n-s, v^1) of a valid signature verifies mathematically for
// the same key, so it must be rejected rather than accepted as a second
// encoding of the same proof.
func TestRecoverRejectsHighS(t *testing.T) {
	sig, _ := hex.DecodeString(walletVecEIP191Sig)
	var s secp256k1.ModNScalar
	s.SetByteSlice(sig[32:64])
	s.Negate() // n - s: the high-S twin
	high := append([]byte{}, sig...)
	sBytes := s.Bytes()
	copy(high[32:64], sBytes[:])
	high[64] ^= 1 // 27 <-> 28: the twin recovers under the other parity
	if _, err := RecoverEIP191Signer([]byte(walletVecSigningInput), high); err == nil {
		t.Fatal("a high-S signature must be rejected")
	}

	// An S at or above the curve order overflows and is rejected too.
	over := append([]byte{}, sig...)
	for i := 32; i < 64; i++ {
		over[i] = 0xff
	}
	if _, err := RecoverEIP191Signer([]byte(walletVecSigningInput), over); err == nil {
		t.Fatal("an overflowing S must be rejected")
	}
}

// TestRecoverRejectsRecoveryIDSpelling checks that the 0/1 spelling of
// v — the same signature as 27/28 — is rejected, so a proof has one
// sealed encoding.
func TestRecoverRejectsRecoveryIDSpelling(t *testing.T) {
	sig, _ := hex.DecodeString(walletVecEIP191Sig)
	alt := append([]byte{}, sig...)
	alt[64] -= 27
	if _, err := RecoverEIP191Signer([]byte(walletVecSigningInput), alt); err == nil {
		t.Fatal("v in {0,1} must be rejected")
	}
}

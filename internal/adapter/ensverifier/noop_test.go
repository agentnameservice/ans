package ensverifier

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
)

// Deterministic vectors: a fixed key (seed 0x0102..20) signs vecSigningInput.
// The recovered signer is stable and independent of any signing library.
const (
	vecChainID      = 11155111
	vecSigner       = "0x6370eF2f4Db3611D657b90667De398a2Cc2a370C"
	vecSigningInput = "eyJpZGVudGlmaWVyIjoidGVzdG1vbi5ldGgifQ"
	vecEIP191Sig    = "0x391db7848a4677191105329a67f458ac32379841d1913ebd2af2431f378acdeb32253f0413a015d87e35ea856c0c444c3d25910a9412f9457776e85d3af1d2fa1b"
	vecEIP712Sig    = "0x5a87f211b24371d325d47dbdee4b806cee6fd1abc372a05199bf9e5a8d3b90ed6710c794a8405ebee656b787a92834cf5641dce9a3c854a8896a144399f3b50c1c"
)

func wantOwner() string { return "eip155:11155111:" + vecSigner }

func TestNoopResolveOwnerIsWaived(t *testing.T) {
	owner, err := NewNoop(vecChainID).ResolveOwner(context.Background(), "testmon.eth")
	if err != nil || owner != "" {
		t.Fatalf(`ResolveOwner = (%q, %v), want ("", nil)`, owner, err)
	}
}

func TestNoopVerifyControlAcceptsRealSignatures(t *testing.T) {
	n := NewNoop(vecChainID)
	for _, tc := range []struct{ name, encoding, sig string }{
		{"eip191", "eip191", vecEIP191Sig},
		{"eip712", "eip712", vecEIP712Sig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner, err := n.VerifyControl(context.Background(), "any.eth", vecSigningInput,
				port.EthSignature{Encoding: tc.encoding, Signature: tc.sig})
			if err != nil {
				t.Fatalf("VerifyControl: %v", err)
			}
			if owner != wantOwner() {
				t.Fatalf("owner = %s, want %s", owner, wantOwner())
			}
		})
	}
}

// The waiver made explicit: the recovered signer becomes the owner
// regardless of the name, so a name the signer does NOT own still
// "verifies" in noop mode.
func TestNoopVerifyControlWaivesTheNameBinding(t *testing.T) {
	owner, err := NewNoop(vecChainID).VerifyControl(context.Background(), "not-the-signers-name.eth", vecSigningInput,
		port.EthSignature{Encoding: "eip191", Signature: vecEIP191Sig})
	if err != nil || owner != wantOwner() {
		t.Fatalf("waived owner = (%q, %v)", owner, err)
	}
}

func TestNoopVerifyControlRejectsBadSignatures(t *testing.T) {
	n := NewNoop(vecChainID)
	for _, tc := range []struct{ name, encoding, sig string }{
		{"not hex", "eip191", "0xzz"},
		{"wrong length", "eip191", "0x1234"},
		{"empty (an EOA signature is 65 bytes)", "eip191", "0x"},
		{"unknown encoding", "eip155", vecEIP191Sig},
		{"encoding is case-sensitive", "EIP712", vecEIP712Sig},
		{"missing 0x prefix", "eip191", strings.TrimPrefix(vecEIP191Sig, "0x")},
		{"unrecoverable (zero)", "eip191", "0x" + strings.Repeat("00", 65)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := n.VerifyControl(context.Background(), "x.eth", vecSigningInput,
				port.EthSignature{Encoding: tc.encoding, Signature: tc.sig})
			var de *domain.Error
			if !errors.As(err, &de) || de.Code != "ENS_SIGNATURE_INVALID" {
				t.Fatalf("%s: want ENS_SIGNATURE_INVALID, got %v", tc.name, err)
			}
		})
	}
}

package service

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
)

// fakeENS is a scripted port.ENSControlVerifier for the seam tests.
type fakeENS struct {
	owner       string
	resolveErr  error
	verifyOwner string
	verifyErr   error
	gotName     string
	gotInput    string
	gotSig      port.EthSignature
}

func (f *fakeENS) ResolveOwner(_ context.Context, name string) (string, error) {
	f.gotName = name
	return f.owner, f.resolveErr
}

func (f *fakeENS) VerifyControl(_ context.Context, name, signingInput string, sig port.EthSignature) (string, error) {
	f.gotName, f.gotInput, f.gotSig = name, signingInput, sig
	return f.verifyOwner, f.verifyErr
}

func ensIdentity(t *testing.T) *domain.VerifiedIdentity {
	t.Helper()
	v, err := domain.NewVerifiedIdentity("01ENSID", "PID-1", "testmon.eth", time.Unix(0, 0).UTC())
	if err != nil {
		t.Fatalf("NewVerifiedIdentity: %v", err)
	}
	return v
}

func TestENSVerifierChallenges(t *testing.T) {
	id := ensIdentity(t)

	t.Run("resolved owner becomes the kid", func(t *testing.T) {
		f := &fakeENS{owner: "eip155:11155111:0xabc"}
		ch, err := (&ensVerifier{v: f}).Challenges(context.Background(), id, "SIGIN")
		if err != nil {
			t.Fatal(err)
		}
		if len(ch) != 1 || ch[0].Kid != "eip155:11155111:0xabc" || ch[0].SigningInput != "SIGIN" {
			t.Fatalf("challenges = %+v", ch)
		}
		if f.gotName != "testmon.eth" {
			t.Fatalf("resolved name = %q", f.gotName)
		}
	})

	t.Run("no resolvable owner yields one unkeyed entry", func(t *testing.T) {
		ch, err := (&ensVerifier{v: &fakeENS{owner: ""}}).Challenges(context.Background(), id, "SIGIN")
		if err != nil {
			t.Fatal(err)
		}
		if len(ch) != 1 || ch[0].Kid != "" || ch[0].SigningInput != "SIGIN" {
			t.Fatalf("challenges = %+v", ch)
		}
	})

	t.Run("resolve error propagates", func(t *testing.T) {
		want := domain.NewUnavailableError("ENS_CHAIN_UNAVAILABLE", "boom")
		_, err := (&ensVerifier{v: &fakeENS{resolveErr: want}}).Challenges(context.Background(), id, "SIGIN")
		if !errors.Is(err, want) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestENSVerifierVerifyProofs(t *testing.T) {
	id := ensIdentity(t)
	sig := &port.EthSignature{Encoding: "eip712", Signature: "0xabcd"}

	t.Run("seals the account VM and the proof", func(t *testing.T) {
		f := &fakeENS{verifyOwner: "eip155:11155111:0x6370eF2f4Db3611D657b90667De398a2Cc2a370C"}
		keys, err := (&ensVerifier{v: f}).VerifyProofs(context.Background(), id,
			ProofSubmission{EthSignature: sig}, "SIGIN")
		if err != nil {
			t.Fatalf("VerifyProofs: %v", err)
		}
		if len(keys) != 1 {
			t.Fatalf("want 1 proven key, got %d", len(keys))
		}
		if keys[0].SignedProof != "0xabcd" || keys[0].ProofEncoding != "eip712" || keys[0].SigningInput != "SIGIN" {
			t.Fatalf("proof = %+v", keys[0])
		}
		var vm map[string]string
		if err := json.Unmarshal(keys[0].VerificationMethod, &vm); err != nil {
			t.Fatalf("vm: %v", err)
		}
		if vm["id"] != "ens:testmon.eth#owner" ||
			vm["type"] != "EcdsaSecp256k1RecoveryMethod2020" ||
			vm["controller"] != "ens:testmon.eth" ||
			vm["blockchainAccountId"] != f.verifyOwner {
			t.Fatalf("verification method = %+v", vm)
		}
		// The proof material and signing input reached the port intact.
		if f.gotInput != "SIGIN" || f.gotSig != *sig || f.gotName != "testmon.eth" {
			t.Fatalf("port received name=%q input=%q sig=%+v", f.gotName, f.gotInput, f.gotSig)
		}
	})

	t.Run("the sealed signature is canonical lowercase hex", func(t *testing.T) {
		f := &fakeENS{verifyOwner: "eip155:11155111:0x6370eF2f4Db3611D657b90667De398a2Cc2a370C"}
		keys, err := (&ensVerifier{v: f}).VerifyProofs(context.Background(), id,
			ProofSubmission{EthSignature: &port.EthSignature{Encoding: "eip191", Signature: "0xABcD"}}, "SIGIN")
		if err != nil {
			t.Fatal(err)
		}
		if keys[0].SignedProof != "0xabcd" || f.gotSig.Signature != "0xabcd" {
			t.Fatalf("sealed %q, port got %q; want 0xabcd for both", keys[0].SignedProof, f.gotSig.Signature)
		}
	})

	t.Run("an empty signature (bare 0x) is well-formed and reaches the verifier", func(t *testing.T) {
		// A contract-account owner may accept an empty ERC-1271
		// signature (e.g. a Safe message pre-approved on-chain), so the
		// envelope check must not reject it; the verifier decides.
		f := &fakeENS{verifyOwner: "eip155:11155111:0x6370eF2f4Db3611D657b90667De398a2Cc2a370C"}
		keys, err := (&ensVerifier{v: f}).VerifyProofs(context.Background(), id,
			ProofSubmission{EthSignature: &port.EthSignature{Encoding: "eip191", Signature: "0x"}}, "SIGIN")
		if err != nil {
			t.Fatal(err)
		}
		if keys[0].SignedProof != "0x" || f.gotSig.Signature != "0x" {
			t.Fatalf("sealed %q, port got %q; want 0x for both", keys[0].SignedProof, f.gotSig.Signature)
		}
	})

	t.Run("malformed envelopes are IDENTIFIER_PROOF_INVALID before any chain read", func(t *testing.T) {
		for name, sub := range map[string]ProofSubmission{
			"absent":                {},
			"empty signature":       {EthSignature: &port.EthSignature{Encoding: "eip191"}},
			"missing encoding":      {EthSignature: &port.EthSignature{Signature: "0xabcd"}},
			"unknown encoding":      {EthSignature: &port.EthSignature{Encoding: "eip155", Signature: "0xabcd"}},
			"encoding not verbatim": {EthSignature: &port.EthSignature{Encoding: "EIP712", Signature: "0xabcd"}},
			"no 0x prefix":          {EthSignature: &port.EthSignature{Encoding: "eip191", Signature: "abcd"}},
			"odd-length hex":        {EthSignature: &port.EthSignature{Encoding: "eip191", Signature: "0xabc"}},
			"non-hex":               {EthSignature: &port.EthSignature{Encoding: "eip191", Signature: "0xzz"}},
		} {
			t.Run(name, func(t *testing.T) {
				f := &fakeENS{}
				_, err := (&ensVerifier{v: f}).VerifyProofs(context.Background(), id, sub, "SIGIN")
				var de *domain.Error
				if !errors.As(err, &de) || de.Code != "IDENTIFIER_PROOF_INVALID" {
					t.Fatalf("want IDENTIFIER_PROOF_INVALID, got %v", err)
				}
				if f.gotName != "" {
					t.Fatal("a malformed envelope must not reach the verifier")
				}
			})
		}
	})

	t.Run("verify error propagates", func(t *testing.T) {
		want := domain.NewValidationError("ENS_SIGNATURE_INVALID", "nope")
		_, err := (&ensVerifier{v: &fakeENS{verifyErr: want}}).VerifyProofs(context.Background(), id,
			ProofSubmission{EthSignature: sig}, "SIGIN")
		if !errors.Is(err, want) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestValidateExactlyOneFamilyWithEth(t *testing.T) {
	eth := &port.EthSignature{Encoding: "eip191", Signature: "0xabcd"}
	cases := []struct {
		name string
		sub  ProofSubmission
		ok   bool
	}{
		{"eth only", ProofSubmission{EthSignature: eth}, true},
		{"jws only", ProofSubmission{SignedProofs: []string{"jws"}}, true},
		{"cesr only", ProofSubmission{CESRSignature: "0Bsig"}, true},
		{"none", ProofSubmission{}, false},
		{"eth + jws", ProofSubmission{EthSignature: eth, SignedProofs: []string{"jws"}}, false},
		{"eth + cesr", ProofSubmission{EthSignature: eth, CESRSignature: "0Bsig"}, false},
		{"jws + empty eth object", ProofSubmission{SignedProofs: []string{"jws"}, EthSignature: &port.EthSignature{}}, false},
		{"eth present but empty signature", ProofSubmission{EthSignature: &port.EthSignature{Encoding: "eip191"}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.sub.validateExactlyOneFamily()
			if tc.ok && err != nil {
				t.Fatalf("want pass, got %v", err)
			}
			if !tc.ok && err == nil {
				t.Fatal("want error")
			}
		})
	}
}

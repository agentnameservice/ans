package keymanager

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/rs/zerolog"
)

const rootKeyARN = "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab"

var _ crypto.Signer = (*AWSKMSRootSigner)(nil)

// TestAWSKMSRootSigner_SignAndVerify — the signer hands KMS the
// SHA-256 digest as-is and returns a DER signature that verifies
// against the key's public key.
func TestAWSKMSRootSigner_SignAndVerify(t *testing.T) {
	stub := newStub(t, rootKeyARN)
	signer, err := NewAWSKMSRootSigner(context.Background(), stub, rootKeyARN,
		WithAWSKMSRootSignerLogger(zerolog.Nop()), WithAWSKMSRootSignerTimeout(5*time.Second))
	if err != nil {
		t.Fatalf("NewAWSKMSRootSigner: %v", err)
	}

	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("Public() is not an ECDSA key")
	}
	want := stub.keys[rootKeyARN].priv.Public()
	if !pub.Equal(want) {
		t.Error("Public() does not match the KMS key's public key")
	}

	digest := sha256.Sum256([]byte("tbs certificate bytes"))
	sig, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Error("signature does not verify")
	}
	if stub.lastSign == nil {
		t.Fatal("stub recorded no Sign call")
	}
	if stub.lastSign.MessageType != types.MessageTypeDigest {
		t.Errorf("MessageType = %v, want DIGEST", stub.lastSign.MessageType)
	}
	if stub.lastSign.SigningAlgorithm != types.SigningAlgorithmSpecEcdsaSha256 {
		t.Errorf("SigningAlgorithm = %v, want ECDSA_SHA_256", stub.lastSign.SigningAlgorithm)
	}
}

// TestAWSKMSRootSigner_SignRejectsNonSHA256 — only SHA-256 digests
// are signed; anything else is refused before a KMS call.
func TestAWSKMSRootSigner_SignRejectsNonSHA256(t *testing.T) {
	stub := newStub(t, rootKeyARN)
	signer, err := NewAWSKMSRootSigner(context.Background(), stub, rootKeyARN)
	if err != nil {
		t.Fatalf("NewAWSKMSRootSigner: %v", err)
	}
	digest384 := sha512.Sum384([]byte("x"))
	if _, err := signer.Sign(rand.Reader, digest384[:], crypto.SHA384); err == nil {
		t.Error("expected refusal for a SHA-384 digest")
	}
	if _, err := signer.Sign(rand.Reader, []byte{0x01, 0x02}, crypto.SHA256); err == nil {
		t.Error("expected refusal for a short digest")
	}
	if stub.signCalls != 0 {
		t.Errorf("KMS Sign called %d times for refused digests", stub.signCalls)
	}
}

// TestAWSKMSRootSigner_SignDetectsBadSignature — a signature KMS
// returns that does not verify against the key's public key is
// refused, mirroring the key manager's local verification.
func TestAWSKMSRootSigner_SignDetectsBadSignature(t *testing.T) {
	stub := newStub(t, rootKeyARN)
	other := newStubKey(t, "arn:aws:kms:us-east-1:111122223333:key/other")
	stub.signWith = other.priv
	signer, err := NewAWSKMSRootSigner(context.Background(), stub, rootKeyARN)
	if err != nil {
		t.Fatalf("NewAWSKMSRootSigner: %v", err)
	}
	digest := sha256.Sum256([]byte("x"))
	if _, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256); err == nil {
		t.Error("expected refusal when the KMS signature does not verify")
	}
}

// TestAWSKMSRootSigner_RejectsUnusableKey — a key that cannot sign
// (wrong usage) fails construction, not first use.
func TestAWSKMSRootSigner_RejectsUnusableKey(t *testing.T) {
	sk := newStubKey(t, rootKeyARN)
	sk.md.KeyUsage = types.KeyUsageTypeEncryptDecrypt
	stub := &stubKMS{keys: map[string]*stubKey{rootKeyARN: sk}}
	if _, err := NewAWSKMSRootSigner(context.Background(), stub, rootKeyARN); err == nil {
		t.Error("expected refusal for a non-SIGN_VERIFY key")
	}
}

// TestAWSKMSRootSigner_KMSErrorsPropagate — KMS failures at
// construction and at signing surface as errors, not panics or bad
// signatures.
func TestAWSKMSRootSigner_KMSErrorsPropagate(t *testing.T) {
	stub := newStub(t, rootKeyARN)
	stub.describeErr = errors.New("boom")
	if _, err := NewAWSKMSRootSigner(context.Background(), stub, rootKeyARN); err == nil {
		t.Error("expected construction to fail when DescribeKey fails")
	}

	stub = newStub(t, rootKeyARN)
	signer, err := NewAWSKMSRootSigner(context.Background(), stub, rootKeyARN)
	if err != nil {
		t.Fatalf("NewAWSKMSRootSigner: %v", err)
	}
	stub.signErr = errors.New("boom")
	digest := sha256.Sum256([]byte("x"))
	if _, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256); err == nil {
		t.Error("expected Sign to fail when KMS Sign fails")
	}
}

// TestParseKMSKeyARN pins the ARN rules: full key ARNs pass and give
// their region; aliases and other shapes are rejected.
func TestParseKMSKeyARN(t *testing.T) {
	region, err := ParseKMSKeyARN(rootKeyARN)
	if err != nil {
		t.Fatalf("ParseKMSKeyARN(valid): %v", err)
	}
	if region != "us-east-1" {
		t.Errorf("region = %q, want us-east-1", region)
	}
	for _, bad := range []string{
		"",
		"alias/root",
		"arn:aws:kms:us-east-1:111122223333:alias/root",
		"arn:aws:kms::111122223333:key/1234abcd",
		"arn:aws:kms:us-east-1:111122223333:key/",
		"arn:aws:s3:::my-bucket",
		"1234abcd-12ab-34cd-56ef-1234567890ab",
	} {
		if _, err := ParseKMSKeyARN(bad); err == nil {
			t.Errorf("ParseKMSKeyARN(%q): expected refusal", bad)
		} else if !strings.Contains(err.Error(), "keymanager:") {
			t.Errorf("ParseKMSKeyARN(%q): error %q lacks the keymanager prefix", bad, err)
		}
	}
}

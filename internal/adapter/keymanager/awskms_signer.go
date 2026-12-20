package keymanager

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/rs/zerolog"
)

// AWSKMSRootSigner is a crypto.Signer backed by one existing AWS KMS
// key, for callers that need a signer rather than the digest-oriented
// port.KeyManager — the identity CA's root key, held in KMS so the
// private key never reaches the host. It is built for
// x509.CreateCertificate: the certificate library hands Sign a SHA-256
// digest, which KMS signs as-is (MessageType DIGEST), and the returned
// DER signature is verified against the cached public key before use,
// like the key manager's signatures.
type AWSKMSRootSigner struct {
	client  AWSKMSClient
	keyARN  string
	pub     *ecdsa.PublicKey
	logger  zerolog.Logger
	timeout time.Duration
}

// AWSKMSRootSignerOption configures an AWSKMSRootSigner.
type AWSKMSRootSignerOption func(*AWSKMSRootSigner)

// WithAWSKMSRootSignerLogger sets the logger. The default discards logs.
func WithAWSKMSRootSignerLogger(logger zerolog.Logger) AWSKMSRootSignerOption {
	return func(s *AWSKMSRootSigner) {
		s.logger = logger.With().Str("component", "aws-kms-root-signer").Logger()
	}
}

// WithAWSKMSRootSignerTimeout overrides the time limit for each AWS
// KMS call (default 10s, the key manager's default). A non-positive d
// keeps the default.
func WithAWSKMSRootSignerTimeout(d time.Duration) AWSKMSRootSignerOption {
	return func(s *AWSKMSRootSigner) {
		if d > 0 {
			s.timeout = d
		}
	}
}

// ParseKMSKeyARN splits a full KMS key ARN and returns its region. It
// rejects anything that is not a key ARN — in particular alias ARNs
// and bare aliases, so repointing an alias cannot silently change the
// signing identity.
func ParseKMSKeyARN(arn string) (string, error) {
	parts := strings.Split(arn, ":")
	if len(parts) != 6 || parts[0] != "arn" || parts[2] != "kms" {
		return "", fmt.Errorf("keymanager: %q is not an AWS KMS key ARN", arn)
	}
	if parts[3] == "" {
		return "", fmt.Errorf("keymanager: kms key ARN %q has no region", arn)
	}
	if !strings.HasPrefix(parts[5], "key/") || parts[5] == "key/" {
		return "", fmt.Errorf("keymanager: %q is not a key ARN (aliases are not accepted)", arn)
	}
	return parts[3], nil
}

// NewAWSKMSRootSigner returns a signer for the KMS key named by
// keyARN, which must be a full key ARN (see ParseKMSKeyARN). The key
// is described and its public key loaded up front, so a key that
// cannot sign — wrong spec, usage or state — fails construction, not
// first use. The adapter never creates a key.
func NewAWSKMSRootSigner(ctx context.Context, client AWSKMSClient, keyARN string, opts ...AWSKMSRootSignerOption) (*AWSKMSRootSigner, error) {
	if client == nil {
		return nil, errors.New("keymanager: aws kms client is required")
	}
	if _, err := ParseKMSKeyARN(keyARN); err != nil {
		return nil, err
	}
	s := &AWSKMSRootSigner{
		client:  client,
		keyARN:  keyARN,
		logger:  zerolog.Nop(),
		timeout: defaultAWSKMSTimeout,
	}
	for _, opt := range opts {
		opt(s)
	}

	out, err := callSignerKMS(ctx, s, "describe key", func(ctx context.Context) (*kms.DescribeKeyOutput, error) {
		return s.client.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(keyARN)})
	})
	if err != nil {
		return nil, err
	}
	if err := checkSigningKey(out.KeyMetadata); err != nil {
		return nil, fmt.Errorf("keymanager: root key: %w", err)
	}

	pubOut, err := callSignerKMS(ctx, s, "get public key", func(ctx context.Context) (*kms.GetPublicKeyOutput, error) {
		return s.client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(keyARN)})
	})
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKIXPublicKey(pubOut.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("keymanager: parse kms public key for root key: %w", err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("keymanager: kms public key for root key is %T, want ECDSA P-256", parsed)
	}
	s.pub = pub
	s.logger.Info().
		Str("kmsKeyArn", keyARN).
		Str("fingerprint", KeyFingerprint(pub)).
		Msg("KMS root signing key ready")
	return s, nil
}

// Public returns the KMS key's public key, loaded at construction.
func (s *AWSKMSRootSigner) Public() crypto.PublicKey {
	return s.pub
}

// Sign signs digest, which must be a SHA-256 digest, with the KMS key
// and returns the ASN.1 DER signature after verifying it against the
// public key. The rand source is unused: KMS generates the signature.
func (s *AWSKMSRootSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 {
		return nil, errors.New("keymanager: root signer signs SHA-256 digests only")
	}
	if len(digest) != sha256.Size {
		return nil, fmt.Errorf("keymanager: root signer expects a %d-byte SHA-256 digest, got %d bytes", sha256.Size, len(digest))
	}
	out, err := callSignerKMS(context.Background(), s, "sign", func(ctx context.Context) (*kms.SignOutput, error) {
		return s.client.Sign(ctx, &kms.SignInput{
			KeyId:            aws.String(s.keyARN),
			Message:          digest,
			MessageType:      types.MessageTypeDigest,
			SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha256,
		})
	})
	if err != nil {
		return nil, err
	}
	if !ecdsa.VerifyASN1(s.pub, digest, out.Signature) {
		err := errors.New("keymanager: kms root signature does not verify with the key's public key")
		s.logger.Error().Err(err).Str("kmsKey", s.keyARN).Str("op", "sign").Msg("KMS root signature does not verify")
		return nil, err
	}
	return out.Signature, nil
}

// callSignerKMS runs a KMS call under the per-call timeout and keeps
// only the AWS error code of a failure, mirroring the key manager's
// wrapping.
func callSignerKMS[T any](ctx context.Context, s *AWSKMSRootSigner, op string, call func(context.Context) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	out, err := call(ctx)
	if err != nil {
		s.logger.Error().Err(err).Str("kmsKey", s.keyARN).Str("op", op).Msg("KMS call failed")
		var notFound *types.NotFoundException
		if errors.As(err, &notFound) {
			return out, fmt.Errorf("%w: root key: kms %s: %s", ErrKeyNotFound, op, notFound.ErrorCode())
		}
		return out, fmt.Errorf("keymanager: root key: kms %s: request failed", op)
	}
	return out, nil
}

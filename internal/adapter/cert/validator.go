package cert

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
)

// X509Validator checks leaf identity, role, trust and available issuer status.
type X509Validator struct {
	skipChainVerify bool
	roots           *x509.CertPool
	identityCA      *SelfCA
	lists           []*x509.RevocationList
}

// WithIdentityCA trusts the private issuer for caller credentials only.
func WithIdentityCA(ca *SelfCA) ValidatorOption {
	return func(v *X509Validator) { v.identityCA = ca }
}

// WithRevocationLists supplies local issuer CRLs. Caller-supplied PEM cannot set this policy.
func WithRevocationLists(lists []*x509.RevocationList) ValidatorOption {
	return func(v *X509Validator) { v.lists = slices.Clone(lists) }
}

// ValidatorOption configures an X509Validator.
type ValidatorOption func(*X509Validator)

// WithSkipChainVerify disables chain verification against public roots.
// Use only in local-dev configurations where the operator may submit
// self-signed BYOC certificates for testing.
func WithSkipChainVerify() ValidatorOption {
	return func(v *X509Validator) { v.skipChainVerify = true }
}

// WithTrustedRoots pins the configured roots for chain verification. A copy
// prevents callers from changing a validator's trust after construction.
func WithTrustedRoots(roots *x509.CertPool) ValidatorOption {
	return func(v *X509Validator) {
		if roots != nil {
			v.roots = roots.Clone()
		}
	}
}

// NewX509Validator constructs a validator with the given options.
func NewX509Validator(opts ...ValidatorOption) *X509Validator {
	v := &X509Validator{}
	for _, opt := range opts {
		opt(v)
	}
	return v
}

func (v *X509Validator) ValidateServerCertificate(_ context.Context, leafPEM, chainPEM, host string) (*port.ValidatedCert, error) {
	return v.validate(leafPEM, chainPEM, host, "")
}

func (v *X509Validator) ValidateIdentityCertificate(_ context.Context, leafPEM, chainPEM, ansName string) (*port.ValidatedCert, error) {
	name, err := domain.ParseAnsName(ansName)
	if err != nil {
		return nil, err
	}
	return v.validate(leafPEM, chainPEM, name.FQDN(), name.String())
}

func (v *X509Validator) validate(leafPEM, chainPEM, host, ansName string) (*port.ValidatedCert, error) {
	leaf, err := anscrypto.ParseCertificatePEM(leafPEM)
	if err != nil {
		return nil, err
	}
	if err := anscrypto.CheckSignatureAlgorithm(leaf.SignatureAlgorithm); err != nil {
		return nil, err
	}
	if err := anscrypto.CheckKeyStrength(leaf.PublicKey); err != nil {
		return nil, err
	}
	if err := anscrypto.CheckCertificateValidity(leaf, time.Now()); err != nil {
		return nil, err
	}
	if err := anscrypto.MatchCertificateToFQDN(leaf, host); err != nil {
		return nil, err
	}
	if ansName != "" {
		if _, err := anscrypto.CheckANSURIs(leaf.URIs, ansName); err != nil {
			return nil, err
		}
	}
	usages, err := permittedUsages(leaf, ansName != "")
	if err != nil {
		return nil, err
	}
	chain, err := anscrypto.ParseCertificateChainPEM(chainPEM)
	if err != nil {
		return nil, err
	}
	if chainPEM != "" && len(chain) == 0 {
		return nil, fmt.Errorf("%w: no certificates in supplied chain", anscrypto.ErrPEMParse)
	}
	status, err := v.verifyIssuer(leaf, chain, host, usages, ansName != "")
	if err != nil {
		return nil, err
	}
	keyHash, err := anscrypto.PublicKeyFingerprint(leaf.PublicKey)
	if err != nil {
		return nil, err
	}
	return &port.ValidatedCert{
		LeafPEM: leafPEM, ChainPEM: chainPEM, CN: leaf.Subject.CommonName, SANs: leaf.DNSNames,
		IssuerDN: leaf.Issuer.String(), ValidFrom: leaf.NotBefore, ValidTo: leaf.NotAfter,
		Fingerprint: anscrypto.CertificateFingerprint(leaf), SerialNumber: leaf.SerialNumber.Text(16),
		PublicKeyHash: keyHash, IssuerRevocationStatus: status,
	}, nil
}

// Method B accepts a serverAuth leaf only for ES256 request signing.
// Method A requires clientAuth. Both require a signing-capable end entity.
func permittedUsages(leaf *x509.Certificate, identity bool) ([]x509.ExtKeyUsage, error) {
	if leaf.IsCA || leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, errors.New("certificate must be a signing-capable end entity")
	}
	usages := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if identity {
		usages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		if key, ok := leaf.PublicKey.(*ecdsa.PublicKey); ok && key.Curve == elliptic.P256() {
			usages = append(usages, x509.ExtKeyUsageServerAuth)
		}
	}
	if len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) == 0 || slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return usages, nil
	}
	for _, purpose := range usages {
		if slices.Contains(leaf.ExtKeyUsage, purpose) {
			return usages, nil
		}
	}
	return nil, errors.New("extended key usage does not permit the requested role")
}

func (v *X509Validator) verifyIssuer(leaf *x509.Certificate, chain []*x509.Certificate, host string, usages []x509.ExtKeyUsage, identity bool) (string, error) {
	if v.skipChainVerify {
		return "unknown", nil
	}
	opts := x509.VerifyOptions{Roots: v.roots, Intermediates: x509.NewCertPool(), KeyUsages: usages, DNSName: host}
	for _, c := range chain {
		opts.Intermediates.AddCert(c)
	}
	if identity && v.identityCA != nil && leaf.CheckSignatureFrom(v.identityCA.rootCert) == nil {
		opts.Roots = x509.NewCertPool()
		opts.Roots.AddCert(v.identityCA.rootCert)
		if v.identityCA.IsRevoked(leaf.SerialNumber.Text(16)) {
			return "", errors.New("identity issuer revoked this certificate")
		}
	}
	verified, err := leaf.Verify(opts)
	if err != nil {
		return "", fmt.Errorf("%w: %w", anscrypto.ErrChainInvalid, err)
	}
	return v.issuerStatus(leaf, verified, time.Now())
}

func (v *X509Validator) issuerStatus(leaf *x509.Certificate, chains [][]*x509.Certificate, now time.Time) (string, error) {
	status := "unknown"
	for _, chain := range chains {
		if len(chain) < 2 {
			continue
		}
		for _, list := range v.lists {
			if list.Issuer.String() != chain[1].Subject.String() || list.CheckSignatureFrom(chain[1]) != nil {
				continue
			}
			for _, entry := range list.RevokedCertificateEntries {
				if entry.SerialNumber.Cmp(leaf.SerialNumber) == 0 {
					return "", errors.New("issuer revoked this certificate")
				}
			}
			if !now.Before(list.ThisUpdate) && now.Before(list.NextUpdate) {
				status = "good"
			}
		}
	}
	return status, nil
}

// ValidateIdentityCSR implements port.CertificateValidator.
func (v *X509Validator) ValidateIdentityCSR(
	ctx context.Context,
	csrPEM string,
	expectedAnsName string,
) error {
	_, err := anscrypto.ValidateIdentityCSR(csrPEM, expectedAnsName)
	return err
}

// ValidateServerCSR implements port.CertificateValidator for the
// server-cert issuance path. Server CSRs carry the agent's FQDN as
// a DNS SAN (TLS server-auth convention, distinct from the identity
// CSR's URI SAN).
func (v *X509Validator) ValidateServerCSR(
	ctx context.Context,
	csrPEM string,
	expectedFQDN string,
) error {
	_, err := anscrypto.ValidateServerCSR(csrPEM, expectedFQDN)
	return err
}

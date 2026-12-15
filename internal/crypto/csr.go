package crypto

import (
	"crypto/x509"
	"fmt"
	"net/url"
	"strings"

	"github.com/agentnameservice/ans/internal/domain"
)

// ValidateIdentityCSR permits DNS-only requests and legacy requests carrying
// the complete ANS URI. The private issuer always supplies the verified DNS SAN.
func ValidateIdentityCSR(csrPEM, expectedAnsName string) (*x509.CertificateRequest, error) {
	csr, err := validatedCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	name, err := domain.ParseAnsName(expectedAnsName)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid registration name", ErrFQDNMismatch)
	}
	hasANS, err := CheckANSURIs(csr.URIs, name.String())
	if err != nil {
		return nil, err
	}
	if len(csr.DNSNames) > 0 || !hasANS {
		if err := MatchCertificateToFQDN(&x509.Certificate{DNSNames: csr.DNSNames}, name.FQDN()); err != nil {
			return nil, err
		}
	}
	return csr, nil
}

// CheckANSURIs checks every ANS identifier. Other URI schemes do not
// select a registration and are never used for DNS coverage.
func CheckANSURIs(uris []*url.URL, expected string) (bool, error) {
	found := false
	for _, u := range uris {
		if !strings.EqualFold(u.Scheme, "ans") {
			continue
		}
		if !strings.EqualFold(u.String(), expected) {
			return false, fmt.Errorf("%w: ANS URI must match %q", ErrFQDNMismatch, expected)
		}
		found = true
	}
	return found, nil
}

// ValidateServerCSR limits forwarded CSRs to the one authorized hostname.
// An external ACME issuer receives the signed request unchanged.
func ValidateServerCSR(csrPEM, expectedFQDN string) (*x509.CertificateRequest, error) {
	csr, err := validatedCSR(csrPEM)
	if err != nil {
		return nil, err
	}
	if len(csr.DNSNames) != 1 || !strings.EqualFold(csr.DNSNames[0], expectedFQDN) || expectedFQDN == "" ||
		len(csr.URIs)+len(csr.EmailAddresses)+len(csr.IPAddresses) != 0 {
		return nil, fmt.Errorf("%w: server CSR must request only the DNS SAN %q", ErrFQDNMismatch, expectedFQDN)
	}
	return csr, nil
}

func validatedCSR(raw string) (*x509.CertificateRequest, error) {
	csr, err := ParseCSRPEM(raw)
	if err != nil {
		return nil, err
	}
	if err := CheckSignatureAlgorithm(csr.SignatureAlgorithm); err != nil {
		return nil, err
	}
	if err := CheckKeyStrength(csr.PublicKey); err != nil {
		return nil, err
	}
	return csr, nil
}

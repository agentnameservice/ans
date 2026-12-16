package crypto

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"github.com/agentnameservice/ans/internal/domain"
)

// ValidateIdentityCSR verifies an identity CSR before it is signed.
// It checks: PEM parsing, self-signature, algorithm allowlist,
// key strength, exactly one matching URI and DNS SAN with no other SANs,
// and optional ASCII CN binding.
func ValidateIdentityCSR(csrPEM, expectedAnsName string) (*x509.CertificateRequest, error) {
	csr, err := ParseCSRPEM(csrPEM)
	if err != nil {
		return nil, err
	}

	if err := CheckSignatureAlgorithm(csr.SignatureAlgorithm); err != nil {
		return nil, err
	}

	if err := CheckKeyStrength(csr.PublicKey); err != nil {
		return nil, err
	}

	if err := matchURISAN(csr.URIs, expectedAnsName); err != nil {
		return nil, err
	}
	name, err := domain.ParseAnsName(expectedAnsName)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid expected ANS name", ErrFQDNMismatch)
	}
	if len(csr.DNSNames) != 1 || !strings.EqualFold(csr.DNSNames[0], name.AgentHost()) {
		return nil, fmt.Errorf("%w: identity CSR must have exactly one DNS SAN matching agentHost", ErrFQDNMismatch)
	}
	// x509 omits some GeneralName types from the parsed fields; count the raw SAN entries too.
	for _, ext := range csr.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var sans []asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &sans)
		if err != nil || len(rest) != 0 || len(sans) != 2 {
			return nil, fmt.Errorf("%w: identity CSR must contain only the required DNS and URI SANs", ErrFQDNMismatch)
		}
	}
	if err := matchIdentityCommonNames(csr.Subject, name.AgentHost()); err != nil {
		return nil, err
	}

	return csr, nil
}

// pkix.Name.CommonName holds only the last CN, so check every subject attribute.
func matchIdentityCommonNames(subject pkix.Name, host string) error {
	oidCommonName := asn1.ObjectIdentifier{2, 5, 4, 3}
	for _, attr := range subject.Names {
		if !attr.Type.Equal(oidCommonName) {
			continue
		}
		cn, ok := attr.Value.(string)
		for _, r := range cn {
			if r > unicode.MaxASCII {
				return fmt.Errorf("%w: identity CSR common name must be ASCII", ErrFQDNMismatch)
			}
		}
		if !ok || !strings.EqualFold(cn, host) {
			return fmt.Errorf("%w: identity CSR common name must match agentHost when present", ErrFQDNMismatch)
		}
	}
	return nil
}

// ValidateServerCSR verifies a CSR intended for server-certificate
// issuance. Unlike the identity CSR (URI SAN = ANS name), server CSRs
// carry the agent's FQDN as a DNS SAN — the standard CA/Browser Forum
// shape for TLS server certs. Checks: PEM parsing, self-signature,
// algorithm allowlist, key strength, and that a DNS SAN (or CN as a
// fallback) matches the expected FQDN.
//
// Matches the reference RA's server-CSR validation path, which also
// requires the FQDN to appear as a DNS SAN because most public CAs
// have deprecated CN-only matching since CA/B Forum BR 2017.
func ValidateServerCSR(csrPEM, expectedFQDN string) (*x509.CertificateRequest, error) {
	csr, err := ParseCSRPEM(csrPEM)
	if err != nil {
		return nil, err
	}

	if err := CheckSignatureAlgorithm(csr.SignatureAlgorithm); err != nil {
		return nil, err
	}

	if err := CheckKeyStrength(csr.PublicKey); err != nil {
		return nil, err
	}

	if err := matchDNSSAN(csr.DNSNames, csr.Subject.CommonName, expectedFQDN); err != nil {
		return nil, err
	}

	return csr, nil
}

// matchDNSSAN returns nil if the expected FQDN appears in the CSR's
// DNSNames list. Falls back to matching against the CSR subject CN
// as a compatibility path — some SDKs still set only CN and not a
// DNS SAN. If neither matches, returns ErrFQDNMismatch.
func matchDNSSAN(dnsNames []string, commonName, expectedFQDN string) error {
	expected := strings.TrimSpace(strings.ToLower(expectedFQDN))
	if expected == "" {
		return fmt.Errorf("%w: expected FQDN is empty", ErrFQDNMismatch)
	}
	for _, name := range dnsNames {
		if strings.EqualFold(strings.TrimSpace(name), expected) {
			return nil
		}
	}
	if strings.EqualFold(strings.TrimSpace(commonName), expected) {
		return nil
	}
	return fmt.Errorf("%w: no DNS SAN or CN matched %q (got SANs=%v, CN=%q)",
		ErrFQDNMismatch, expectedFQDN, dnsNames, commonName)
}

// matchURISAN returns nil if exactly one URI is present and matches
// the expected ANS name string (ans://vX.Y.Z.host).
//
// crypto/x509 guarantees parsed CSR `URIs` entries are non-nil — any
// malformed URI in the SAN extension would fail ParseCertificateRequest
// before we see it — so this loop does not need a nil guard.
func matchURISAN(uris []*url.URL, expected string) error {
	expected = strings.TrimSpace(expected)
	if expected == "" {
		return fmt.Errorf("%w: expected ANS name is empty", ErrFQDNMismatch)
	}
	if len(uris) == 1 && uris[0].String() == expected {
		return nil
	}
	return fmt.Errorf("%w: identity CSR must have exactly one URI SAN matching %q", ErrFQDNMismatch, expected)
}

package crypto_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"net/url"
	"testing"

	anscrypto "github.com/agentnameservice/ans/internal/crypto"
)

// mustURL panics on parse error, acceptable for test fixtures.
func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("bad URI fixture %q: %v", raw, err)
	}
	return u
}

// ----- ValidateIdentityCSR -----
//
// Identity CSRs bind the versioned URI SAN and the agent-host DNS SAN.
// A Common Name is optional, but must match the agent host when present.

func TestValidateIdentityCSR_OK(t *testing.T) {
	t.Parallel()
	ans := "ans://v1.0.0.example.com"
	csrPEM := issueCSR(t, "ecdsa-p256", "example.com", []string{"example.com"}, mustURL(t, ans))

	csr, err := anscrypto.ValidateIdentityCSR(csrPEM, ans)
	if err != nil {
		t.Fatalf("want nil, got %v", err)
	}
	if csr == nil {
		t.Fatal("want parsed CSR, got nil")
	}
}

func signedCSRPEM(t *testing.T, tmpl *x509.CertificateRequest) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestValidateIdentityCSR_RejectsAdditionalSANs(t *testing.T) {
	t.Parallel()
	const ans = "ans://v1.0.0.example.com"
	for _, tc := range []struct {
		name  string
		extra asn1.RawValue
	}{
		{"email", asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, Bytes: []byte("owner@example.com")}},
		{"IPv4", asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 7, Bytes: []byte{192, 0, 2, 1}}},
		{"IPv6", asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 7, Bytes: make([]byte, 16)}},
		{"registeredID", asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 8, Bytes: []byte{42, 3}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sans, err := asn1.Marshal([]asn1.RawValue{
				{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte("example.com")},
				{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(ans)},
				tc.extra,
			})
			if err != nil {
				t.Fatal(err)
			}
			csrPEM := signedCSRPEM(t, &x509.CertificateRequest{
				ExtraExtensions: []pkix.Extension{
					{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}},
					{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: sans},
				},
			})
			parsed, err := anscrypto.ParseCSRPEM(csrPEM)
			if err != nil {
				t.Fatalf("parse CSR fixture: %v", err)
			}
			if len(parsed.DNSNames) != 1 || len(parsed.URIs) != 1 {
				t.Fatal("fixture must contain both required SANs")
			}
			csr, err := anscrypto.ValidateIdentityCSR(csrPEM, ans)
			if !errors.Is(err, anscrypto.ErrFQDNMismatch) || csr != nil {
				t.Fatalf("want rejection of extra SAN, got csr=%v err=%v", csr != nil, err)
			}
		})
	}
}

func TestValidateIdentityCSR_CommonName(t *testing.T) {
	t.Parallel()
	const host = "keys.example.com"
	const ans = "ans://v1.0.0." + host
	for _, tc := range []struct {
		name string
		cns  []string
		ok   bool
	}{
		{"absent", nil, true},
		{"empty", []string{""}, false},
		{"matching", []string{host}, true},
		{"ASCII case", []string{"KEYS.EXAMPLE.COM"}, true},
		{"different host", []string{"other.example.com"}, false},
		{"matching CNs", []string{host, "KEYS.EXAMPLE.COM"}, true},
		{"conflicting first CN", []string{"other.example.com", host}, false},
		{"conflicting last CN", []string{host, "other.example.com"}, false},
		{"Unicode Kelvin sign", []string{"\u212Aeys.example.com"}, false},
		{"Unicode long s", []string{"key\u017F.example.com"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			subject := pkix.Name{Organization: []string{"Example"}}
			for _, cn := range tc.cns {
				subject.ExtraNames = append(subject.ExtraNames, pkix.AttributeTypeAndValue{
					Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: cn,
				})
			}
			csrPEM := signedCSRPEM(t, &x509.CertificateRequest{
				Subject:  subject,
				DNSNames: []string{host},
				URIs:     []*url.URL{mustURL(t, ans)},
			})
			csr, err := anscrypto.ValidateIdentityCSR(csrPEM, ans)
			if tc.ok {
				if err != nil || csr == nil {
					t.Fatalf("want accepted CSR, got %v", err)
				}
			} else if !errors.Is(err, anscrypto.ErrFQDNMismatch) || csr != nil {
				t.Fatalf("want CN rejection, got csr=%v err=%v", csr != nil, err)
			}
		})
	}
}

func TestValidateIdentityCSR_RejectsBadPEM(t *testing.T) {
	t.Parallel()
	_, err := anscrypto.ValidateIdentityCSR("not a pem", "ans://v1.0.0.x")
	if !errors.Is(err, anscrypto.ErrPEMParse) {
		t.Errorf("want ErrPEMParse, got %v", err)
	}
}

func TestValidateIdentityCSR_RejectsWeakKey(t *testing.T) {
	t.Parallel()
	// RSA-1024 is below MinRSAKeyBits (2048).
	csrPEM := issueCSR(t, "rsa-1024", "cn", nil, mustURL(t, "ans://v1.0.0.x"))
	_, err := anscrypto.ValidateIdentityCSR(csrPEM, "ans://v1.0.0.x")
	if !errors.Is(err, anscrypto.ErrWeakKey) {
		t.Errorf("want ErrWeakKey, got %v", err)
	}
}

func TestValidateIdentityCSR_RejectsWeakCurve(t *testing.T) {
	t.Parallel()
	// P-224 isn't on the allowed curve list.
	csrPEM := issueCSR(t, "ecdsa-p224", "cn", nil, mustURL(t, "ans://v1.0.0.x"))
	_, err := anscrypto.ValidateIdentityCSR(csrPEM, "ans://v1.0.0.x")
	if !errors.Is(err, anscrypto.ErrWeakKey) {
		t.Errorf("want ErrWeakKey, got %v", err)
	}
}

func TestValidateIdentityCSR_RejectsMismatchedURISAN(t *testing.T) {
	t.Parallel()
	csrPEM := issueCSR(t, "ecdsa-p256", "cn", nil, mustURL(t, "ans://v1.0.0.other.com"))
	_, err := anscrypto.ValidateIdentityCSR(csrPEM, "ans://v1.0.0.expected.com")
	if !errors.Is(err, anscrypto.ErrFQDNMismatch) {
		t.Errorf("want ErrFQDNMismatch, got %v", err)
	}
}

func TestValidateIdentityCSR_RejectsMissingURISAN(t *testing.T) {
	t.Parallel()
	// No URIs attached at all.
	csrPEM := issueCSR(t, "ecdsa-p256", "cn", []string{"example.com"}, nil)
	_, err := anscrypto.ValidateIdentityCSR(csrPEM, "ans://v1.0.0.example.com")
	if !errors.Is(err, anscrypto.ErrFQDNMismatch) {
		t.Errorf("want ErrFQDNMismatch, got %v", err)
	}
}

// ----- ValidateServerCSR -----
//
// Server CSRs must carry the agent FQDN as a DNS SAN. CN fallback is
// allowed for SDK compatibility but the SAN is the primary binding.

func TestValidateServerCSR_OK_DNSSAN(t *testing.T) {
	t.Parallel()
	csrPEM := issueCSR(t, "ecdsa-p256", "ignored", []string{"agent.example.com"}, nil)
	if _, err := anscrypto.ValidateServerCSR(csrPEM, "agent.example.com"); err != nil {
		t.Errorf("want nil, got %v", err)
	}
}

func TestValidateServerCSR_OK_CNFallback(t *testing.T) {
	t.Parallel()
	// No DNS SAN — CN-only CSRs still pass the compatibility path.
	csrPEM := issueCSR(t, "ecdsa-p256", "agent.example.com", nil, nil)
	if _, err := anscrypto.ValidateServerCSR(csrPEM, "agent.example.com"); err != nil {
		t.Errorf("want nil, got %v", err)
	}
}

func TestValidateServerCSR_RejectsBadPEM(t *testing.T) {
	t.Parallel()
	_, err := anscrypto.ValidateServerCSR("not pem", "agent.example.com")
	if !errors.Is(err, anscrypto.ErrPEMParse) {
		t.Errorf("want ErrPEMParse, got %v", err)
	}
}

func TestValidateServerCSR_RejectsWeakKey(t *testing.T) {
	t.Parallel()
	csrPEM := issueCSR(t, "rsa-1024", "agent.example.com", nil, nil)
	_, err := anscrypto.ValidateServerCSR(csrPEM, "agent.example.com")
	if !errors.Is(err, anscrypto.ErrWeakKey) {
		t.Errorf("want ErrWeakKey, got %v", err)
	}
}

func TestValidateServerCSR_RejectsMismatchedFQDN(t *testing.T) {
	t.Parallel()
	csrPEM := issueCSR(t, "ecdsa-p256", "other.example.com", []string{"other.example.com"}, nil)
	_, err := anscrypto.ValidateServerCSR(csrPEM, "agent.example.com")
	if !errors.Is(err, anscrypto.ErrFQDNMismatch) {
		t.Errorf("want ErrFQDNMismatch, got %v", err)
	}
}

// ----- matchDNSSAN (via ValidateServerCSR paths) + empty FQDN path -----

func TestValidateServerCSR_RejectsEmptyExpected(t *testing.T) {
	t.Parallel()
	// A well-formed CSR but the caller passes an empty expected FQDN
	// — this hits the "expected FQDN is empty" branch in matchDNSSAN.
	csrPEM := issueCSR(t, "ecdsa-p256", "agent.example.com", []string{"agent.example.com"}, nil)
	_, err := anscrypto.ValidateServerCSR(csrPEM, "   ")
	if !errors.Is(err, anscrypto.ErrFQDNMismatch) {
		t.Errorf("want ErrFQDNMismatch, got %v", err)
	}
}

// ----- matchURISAN empty-expected path -----

func TestValidateIdentityCSR_RejectsEmptyExpected(t *testing.T) {
	t.Parallel()
	// Identity CSR with a URI SAN, but the caller passes empty. Hits
	// the "expected ANS name is empty" branch in matchURISAN.
	csrPEM := issueCSR(t, "ecdsa-p256", "cn", nil, mustURL(t, "ans://v1.0.0.x"))
	_, err := anscrypto.ValidateIdentityCSR(csrPEM, "")
	if !errors.Is(err, anscrypto.ErrFQDNMismatch) {
		t.Errorf("want ErrFQDNMismatch, got %v", err)
	}
}

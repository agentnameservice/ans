package domain

import (
	"crypto/x509"
	"net"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// ServerCertificateMatchesFQDN reports whether a TLS server certificate
// with the given subject CN and DNS SANs is valid for fqdn under RFC 9525
// DNS-ID matching (§6.3), the rule ANS-6 §5.1 applies to the certificate
// an agent serves.
//
// DNS SAN matching is delegated to crypto/x509's VerifyHostname, so the
// RA accepts exactly the names a Go TLS client would accept when it
// connects to the agent: case-insensitive comparison, a wildcard only as
// the entire left-most label standing for exactly one label, and no SAN
// with a trailing dot. On top of that, a wildcard SAN never matches when
// the name under it is a single label or an ICANN public suffix
// ("*.com", "*.co.uk"), which CAs are not permitted to issue (CA/Browser
// Forum Baseline Requirements §3.2.2.6).
//
// The subject CN is ignored whenever DNS SANs are present (RFC 9525 §6.3),
// as VerifyHostname does. VerifyHostname never consults the CN, so a
// certificate with no DNS SANs gets an explicit legacy fallback here: an
// exact, case-insensitive CN match, never a wildcard match.
//
// This rule is for server certificates only. Identity certificates are
// bound by their exact URI and DNS SANs, and ANS-2 forbids wildcards there.
func ServerCertificateMatchesFQDN(commonName string, dnsSANs []string, fqdn string) bool {
	host := strings.TrimSuffix(fqdn, ".")
	if host == "" || strings.Contains(host, "*") || net.ParseIP(host) != nil {
		return false
	}
	if len(dnsSANs) == 0 {
		return strings.EqualFold(commonName, host)
	}
	permitted := make([]string, 0, len(dnsSANs))
	for _, san := range dnsSANs {
		if base, isWildcard := strings.CutPrefix(san, "*."); isWildcard && !wildcardBasePermitted(base) {
			continue
		}
		permitted = append(permitted, san)
	}
	cert := &x509.Certificate{DNSNames: permitted}
	return cert.VerifyHostname(host) == nil
}

// wildcardBasePermitted reports whether a wildcard SAN "*.<base>" may
// match at all: base must have at least two labels and must not itself
// be an ICANN-section public suffix. Names under the PRIVATE section of
// the public suffix list (for example "pages.dev") are permitted, as the
// Baseline Requirements recommend for CAs that consult the list.
func wildcardBasePermitted(base string) bool {
	base = strings.ToLower(base)
	if !strings.Contains(base, ".") {
		return false
	}
	suffix, icann := publicsuffix.PublicSuffix(base)
	return !icann || suffix != base
}

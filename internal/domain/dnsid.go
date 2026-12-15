package domain

import (
	"strings"

	"golang.org/x/net/publicsuffix"
)

// ServerCertificateMatchesFQDN reports whether a TLS server certificate
// with the given subject CN and DNS SANs is valid for fqdn under RFC 9525
// DNS-ID matching (§6.3), the rule ANS-6 §5.1 applies to the certificate
// an agent serves:
//
//   - a DNS SAN equal to the FQDN (case-insensitive, ignoring one trailing
//     dot) matches;
//   - a DNS SAN "*.<rest>" matches when the wildcard is the entire
//     left-most label and stands for exactly one label of the FQDN, so
//     "*.example.com" matches "a.example.com" but not "example.com" or
//     "a.b.example.com";
//   - partial-label wildcards ("f*.example.com"), wildcards outside the
//     left-most label, and wildcards whose <rest> is a single label or a
//     public suffix ("*.com", "*.co.uk", "*.pages.dev") never match.
//
// The subject CN is ignored whenever DNS SANs are present (RFC 9525 §6.3).
// A certificate with no DNS SANs falls back to an exact, case-insensitive
// CN match, never a wildcard match, for older certificates.
//
// This rule is for server certificates only. Identity certificates are
// bound by their exact URI SAN, and ANS-2 forbids wildcards there.
func ServerCertificateMatchesFQDN(commonName string, dnsSANs []string, fqdn string) bool {
	expected := normalizeDNSName(fqdn)
	if expected == "" || strings.Contains(expected, "*") {
		return false
	}
	if len(dnsSANs) == 0 {
		return normalizeDNSName(commonName) == expected
	}
	for _, san := range dnsSANs {
		if dnsIDMatches(normalizeDNSName(san), expected) {
			return true
		}
	}
	return false
}

func normalizeDNSName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// dnsIDMatches applies RFC 9525 §6.3 to one normalized DNS SAN against a
// normalized, wildcard-free FQDN.
func dnsIDMatches(san, fqdn string) bool {
	rest, isWildcard := strings.CutPrefix(san, "*.")
	if !isWildcard {
		return san == fqdn // fqdn never contains "*", so neither can a match
	}
	// The wildcard is the whole left-most label; it may not appear again,
	// and it must sit under a registrable name, not a bare label or a
	// public suffix (ICANN or private section of the PSL).
	if strings.Contains(rest, "*") || !strings.Contains(rest, ".") {
		return false
	}
	if strings.HasPrefix(rest, ".") || strings.Contains(rest, "..") {
		return false
	}
	if suffix, _ := publicsuffix.PublicSuffix(rest); suffix == rest {
		return false
	}
	// The wildcard stands for exactly one non-empty label of fqdn.
	label, fqdnRest, ok := strings.Cut(fqdn, ".")
	return ok && label != "" && fqdnRest == rest
}

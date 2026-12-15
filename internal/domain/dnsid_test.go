package domain

import "testing"

func TestServerCertificateMatchesFQDN(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		cn    string
		sans  []string
		fqdn  string
		match bool
	}{
		{"exact SAN", "", []string{"alt.example.com", "alt2.example.com"}, "alt2.example.com", true},
		{"exact SAN case-insensitive", "", []string{"alt.example.com"}, "ALT.Example.com", true},
		{"trailing root dot", "", []string{"alt.example.com."}, "alt.example.com.", true},
		{"no matching SAN", "", []string{"alt.example.com"}, "nope.example.com", false},
		{"wildcard matches one label", "", []string{"youko.dev", "*.youko.dev"}, "yan.youko.dev", true},
		{"wildcard SAN case-insensitive", "", []string{"*.Youko.DEV"}, "yan.youko.dev", true},
		{"wildcard does not match two labels", "", []string{"*.youko.dev"}, "a.b.youko.dev", false},
		{"wildcard does not match its own base", "", []string{"*.youko.dev"}, "youko.dev", false},
		{"partial-label wildcard", "", []string{"f*.youko.dev"}, "foo.youko.dev", false},
		{"wildcard outside the left-most label", "", []string{"yan.*.dev"}, "yan.youko.dev", false},
		{"second wildcard label", "", []string{"*.*.dev"}, "yan.youko.dev", false},
		{"wildcard under a TLD", "", []string{"*.com"}, "example.com", false},
		{"wildcard under a multi-label public suffix", "", []string{"*.co.uk"}, "example.co.uk", false},
		{"wildcard under a private public suffix", "", []string{"*.pages.dev"}, "site.pages.dev", false},
		{"wildcard with an empty label", "", []string{"*..youko.dev"}, "yan..youko.dev", false},
		{"wildcard rest with leading dot", "", []string{"*..dev"}, "a..dev", false},
		{"bare wildcard label", "", []string{"*."}, "yan", false},
		{"lone asterisk", "", []string{"*"}, "yan", false},
		{"empty left-most label in fqdn", "", []string{"*.youko.dev"}, ".youko.dev", false},
		{"single-label fqdn under wildcard", "", []string{"*.youko.dev"}, "yan", false},
		{"wildcard reference identifier", "", []string{"*.youko.dev"}, "*.youko.dev", false},
		{"CN ignored when SANs exist", "primary.example.com", []string{"alt.example.com"}, "primary.example.com", false},
		{"CN exact when no SANs", "primary.example.com", nil, "Primary.Example.com", true},
		{"CN never wildcard-matches", "*.youko.dev", nil, "yan.youko.dev", false},
		{"CN mismatch when no SANs", "primary.example.com", nil, "other.example.com", false},
		{"empty expected", "", nil, "   ", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := ServerCertificateMatchesFQDN(tc.cn, tc.sans, tc.fqdn); got != tc.match {
				t.Fatalf("ServerCertificateMatchesFQDN(%q, %v, %q) = %v, want %v", tc.cn, tc.sans, tc.fqdn, got, tc.match)
			}
		})
	}
}

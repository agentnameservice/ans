package service_test

import (
	"testing"

	"github.com/agentnameservice/ans/internal/ra/service"
)

// Both API versions classify DNSSEC mismatches as incorrect records,
// including the legacy TLSA wire code.
func TestDNSMismatch_Classification(t *testing.T) {
	cases := []struct {
		name          string
		code          string
		wantMissing   bool
		wantIncorrect bool
	}{
		{"missing", "MISSING", true, false},
		{"plain_mismatch", "MISMATCH", false, true},
		{"legacy_tlsa_dnssec", "TLSA_DNSSEC_MISMATCH", false, true},
		{"svcb_dnssec", "SVCB_DNSSEC_MISMATCH", false, true},
		{"https_dnssec", "HTTPS_DNSSEC_MISMATCH", false, true},
		{"unknown_code_is_neither", "SOMETHING_ELSE", false, false},
		{"empty_code_is_neither", "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := service.DNSMismatch{Code: tc.code}
			if got := m.IsMissing(); got != tc.wantMissing {
				t.Errorf("IsMissing(%q) = %v, want %v", tc.code, got, tc.wantMissing)
			}
			if got := m.IsIncorrect(); got != tc.wantIncorrect {
				t.Errorf("IsIncorrect(%q) = %v, want %v", tc.code, got, tc.wantIncorrect)
			}
		})
	}
}

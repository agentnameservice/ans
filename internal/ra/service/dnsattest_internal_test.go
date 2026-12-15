package service

import (
	"strings"
	"testing"

	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
)

func verified(r domain.ExpectedDNSRecord, found bool) port.RecordVerification {
	return port.RecordVerification{Record: r, Found: found}
}

func mismatched(r domain.ExpectedDNSRecord, live string) port.RecordVerification {
	return port.RecordVerification{Record: r, Found: false, Actual: live}
}

// lookupFailed models a per-record lookup fault. LookupVerifier only
// returns a hard error when it cannot resolve a nameserver at all; a
// SERVFAIL, REFUSED, or timeout on one record comes back as Found=false
// with Error set and Actual empty, and VerifyRecords still reports success.
func lookupFailed(r domain.ExpectedDNSRecord, errText string) port.RecordVerification {
	return port.RecordVerification{Record: r, Found: false, Error: errText}
}

func TestAttestedDNSRecords(t *testing.T) {
	t.Parallel()

	const (
		fqdn      = "agent.example.com"
		txtName   = "_ans.agent.example.com"
		badgeName = "_ans-badge.agent.example.com"
	)

	var (
		svcb  = rec(fqdn, domain.DNSRecordSVCB, "1 . alpn=mcp port=443", true)
		txt   = rec(txtName, domain.DNSRecordTXT, "v=ans1; ...", true)
		badge = rec(badgeName, domain.DNSRecordTXT, "v=ans-badge1; ...", true)
		a2a   = rec(fqdn, domain.DNSRecordSVCB, "1 . alpn=a2a port=443", false)
		https = rec(fqdn, domain.DNSRecordHTTPS, "1 . alpn=h2", false)
	)

	cases := []struct {
		name        string
		expected    []domain.ExpectedDNSRecord
		perRecord   []port.RecordVerification
		want        []domain.ExpectedDNSRecord
		wantDropped []droppedRecord
	}{
		{
			name:     "nil_perRecord_passes_expected_through",
			expected: []domain.ExpectedDNSRecord{txt, https, badge},
			want:     []domain.ExpectedDNSRecord{txt, https, badge},
		},
		{
			name:     "unpublished_optional_is_dropped",
			expected: []domain.ExpectedDNSRecord{txt, https, badge},
			perRecord: []port.RecordVerification{
				verified(txt, true), verified(https, false), verified(badge, true),
			},
			want:        []domain.ExpectedDNSRecord{txt, badge},
			wantDropped: []droppedRecord{{Name: fqdn, Type: "HTTPS", Cause: "MISSING"}},
		},
		{
			name:     "optional_with_mismatched_value_is_dropped",
			expected: []domain.ExpectedDNSRecord{txt, https, badge},
			perRecord: []port.RecordVerification{
				verified(txt, true), mismatched(https, "1 . alpn=h3"), verified(badge, true),
			},
			want:        []domain.ExpectedDNSRecord{txt, badge},
			wantDropped: []droppedRecord{{Name: fqdn, Type: "HTTPS", Cause: "MISMATCH"}},
		},
		{
			name:     "optional_lookup_error_is_dropped_and_not_reported_as_missing",
			expected: []domain.ExpectedDNSRecord{txt, https, badge},
			perRecord: []port.RecordVerification{
				verified(txt, true), lookupFailed(https, "rcode SERVFAIL"), verified(badge, true),
			},
			want: []domain.ExpectedDNSRecord{txt, badge},
			wantDropped: []droppedRecord{
				{Name: fqdn, Type: "HTTPS", Cause: "LOOKUP_ERROR", Error: "rcode SERVFAIL"},
			},
		},
		{
			name:     "published_optional_records_keep_announced_order",
			expected: []domain.ExpectedDNSRecord{txt, https, svcb, badge},
			perRecord: []port.RecordVerification{
				verified(https, true), verified(badge, true),
				verified(svcb, true), verified(txt, true),
			},
			want: []domain.ExpectedDNSRecord{txt, https, svcb, badge},
		},
		{
			name:     "two_svcb_values_at_one_name_attest_independently",
			expected: []domain.ExpectedDNSRecord{txt, a2a, svcb, badge},
			perRecord: []port.RecordVerification{
				verified(txt, true), verified(a2a, false), verified(svcb, true), verified(badge, true),
			},
			want:        []domain.ExpectedDNSRecord{txt, svcb, badge},
			wantDropped: []droppedRecord{{Name: fqdn, Type: "SVCB", Cause: "MISSING"}},
		},
		{
			// A record absent from perRecord entirely (not merely Found=false)
			// is also unattestable — no evidence is not evidence. Guards
			// against a future verifier that returns a short result list.
			name:        "record_missing_from_perRecord_is_dropped",
			expected:    []domain.ExpectedDNSRecord{svcb, badge},
			perRecord:   []port.RecordVerification{verified(svcb, true)},
			want:        []domain.ExpectedDNSRecord{svcb},
			wantDropped: []droppedRecord{{Name: badgeName, Type: "TXT", Cause: "NO_RESULT"}},
		},
		{
			// Empty-but-non-nil perRecord is distinct from nil: the verifier
			// ran and answered with nothing, so nothing is attestable. Only a
			// nil perRecord means "no verifier wired".
			name:      "empty_perRecord_drops_everything",
			expected:  []domain.ExpectedDNSRecord{svcb, badge},
			perRecord: []port.RecordVerification{},
			want:      []domain.ExpectedDNSRecord{},
			wantDropped: []droppedRecord{
				{Name: fqdn, Type: "SVCB", Cause: "NO_RESULT"},
				{Name: badgeName, Type: "TXT", Cause: "NO_RESULT"},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, dropped := attestedDNSRecords(tc.expected, tc.perRecord)
			if len(got) != len(tc.want) {
				t.Fatalf("attested count: got %d want %d (got %+v)", len(got), len(tc.want), got)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("record[%d]: got %+v want %+v", i, got[i], tc.want[i])
				}
			}
			if len(dropped) != len(tc.wantDropped) {
				t.Fatalf("dropped count: got %d want %d (got %+v)", len(dropped), len(tc.wantDropped), dropped)
			}
			for i := range tc.wantDropped {
				if dropped[i] != tc.wantDropped[i] {
					t.Errorf("dropped[%d]: got %+v want %+v", i, dropped[i], tc.wantDropped[i])
				}
			}
			// Attested and dropped must together account for every
			// expected record exactly once. A record that fell out of both
			// would be silently missing from the leaf with nothing in the
			// logs to explain it.
			if tc.perRecord != nil && len(got)+len(dropped) != len(tc.expected) {
				t.Errorf("attested %d + dropped %d != expected %d", len(got), len(dropped), len(tc.expected))
			}
		})
	}
}

func TestAttestedDNSRecords_DropSummaryIsLogSafe(t *testing.T) {
	t.Parallel()
	const (
		expectedHTTPS = "1 . alpn=h2"
		liveHTTPS     = "1 . alpn=h3"
		expectedSVCB  = "1 . alpn=mcp port=8443"
	)
	txtRec := rec("_ans.a.example.com", domain.DNSRecordTXT, "v=ans1", true)
	httpsRec := rec("a.example.com", domain.DNSRecordHTTPS, expectedHTTPS, false)
	svcbRec := rec("a.example.com", domain.DNSRecordSVCB, expectedSVCB, false)

	_, dropped := attestedDNSRecords(
		[]domain.ExpectedDNSRecord{txtRec, httpsRec, svcbRec},
		[]port.RecordVerification{
			verified(txtRec, true),
			mismatched(httpsRec, liveHTTPS),
			lookupFailed(svcbRec, "rcode SERVFAIL"),
		},
	)
	if len(dropped) != 2 {
		t.Fatalf("dropped count: got %d want 2 (%+v)", len(dropped), dropped)
	}

	secrets := []string{expectedHTTPS, liveHTTPS, expectedSVCB, "v=ans1"}
	for _, d := range dropped {
		for _, field := range []string{d.Name, d.Type, d.Cause, d.Error} {
			for _, s := range secrets {
				if strings.Contains(field, s) {
					t.Errorf("record value %q leaked into the log summary: %+v", s, d)
				}
			}
		}
	}

	// The resolver's own message is the one thing that must survive: it is
	// why the record went unattested, and nothing else in the RA reports it.
	if dropped[1].Cause != dropCauseLookupError || dropped[1].Error != "rcode SERVFAIL" {
		t.Errorf("resolver failure must reach the log with its cause: %+v", dropped[1])
	}
}

func TestDropCauseMatchesLookupAdapterShapes(t *testing.T) {
	t.Parallel()
	rec := rec("a.example.com", domain.DNSRecordHTTPS, "1 . alpn=h2", false)

	cases := []struct {
		name string
		// dnsOutcome names the real-world DNS response this models.
		dnsOutcome string
		v          port.RecordVerification
		haveResult bool
		want       string
	}{
		{
			name:       "nxdomain",
			dnsOutcome: "NXDOMAIN — owner name absent",
			v:          port.RecordVerification{Record: rec},
			haveResult: true,
			want:       dropCauseMissing,
		},
		{
			name:       "nodata",
			dnsOutcome: "NOERROR, empty answer — name exists, no record of this type",
			v:          port.RecordVerification{Record: rec},
			haveResult: true,
			want:       dropCauseMissing,
		},
		{
			name:       "value_disagrees",
			dnsOutcome: "NOERROR with a record whose value differs",
			v:          port.RecordVerification{Record: rec, Actual: "1 . alpn=h3"},
			haveResult: true,
			want:       dropCauseMismatch,
		},
		{
			name:       "servfail",
			dnsOutcome: "SERVFAIL — the question went unanswered",
			v:          port.RecordVerification{Record: rec, Error: "rcode SERVFAIL"},
			haveResult: true,
			want:       dropCauseLookupError,
		},
		{
			name:       "refused",
			dnsOutcome: "REFUSED — likewise a fault, not an answer",
			v:          port.RecordVerification{Record: rec, Error: "rcode REFUSED"},
			haveResult: true,
			want:       dropCauseLookupError,
		},
		{
			name:       "transport_failure",
			dnsOutcome: "no response at all (timeout / unreachable resolver)",
			v:          port.RecordVerification{Record: rec, Error: "read udp: i/o timeout"},
			haveResult: true,
			want:       dropCauseLookupError,
		},
		{
			name:       "no_result_for_record",
			dnsOutcome: "verifier returned a short result list — no evidence either way",
			v:          port.RecordVerification{},
			haveResult: false,
			want:       dropCauseNoResult,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := dropCause(tc.v, tc.haveResult); got != tc.want {
				t.Errorf("%s\n  got %q want %q", tc.dnsOutcome, got, tc.want)
			}
		})
	}
}

// TestDroppedForLookupError pins the level gate. The distinction is the
// point of the whole summary: an operator skipping an optional record is
// INFO, an upstream resolver fault that narrowed a signed leaf is WARN.
func TestDroppedForLookupError(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		dropped []droppedRecord
		want    bool
	}{
		{"nothing_dropped", nil, false},
		{"operator_skipped", []droppedRecord{{Cause: dropCauseMissing}}, false},
		{"stale_value", []droppedRecord{{Cause: dropCauseMismatch}}, false},
		{"no_result", []droppedRecord{{Cause: dropCauseNoResult}}, false},
		{"resolver_failed", []droppedRecord{{Cause: dropCauseLookupError}}, true},
		{
			// One fault among ordinary drops still has to escalate, or a
			// SERVFAIL hides behind an operator's skipped HTTPS.
			"one_fault_among_normal_drops",
			[]droppedRecord{{Cause: dropCauseMissing}, {Cause: dropCauseLookupError}},
			true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := droppedForLookupError(tc.dropped); got != tc.want {
				t.Errorf("got %v want %v", got, tc.want)
			}
		})
	}
}

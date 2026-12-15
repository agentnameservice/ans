package dns

import (
	"context"
	"testing"
	"time"

	"github.com/agentnameservice/ans/internal/domain"
)

func TestLookupVerifier_HTTPS_Mismatch(t *testing.T) {
	t.Parallel()
	s := newTestServer(t)
	s.add("agent.example.com.", "HTTPS",
		`agent.example.com. 3600 IN HTTPS 1 . alpn="h2"`)

	recs := []domain.ExpectedDNSRecord{{
		Name: "agent.example.com", Type: domain.DNSRecordHTTPS,
		Value:    `99 different.example. alpn=h3`, // intentionally different
		Required: true,
	}}
	got := s.verifyAgainst(t, recs)
	if got[0].found {
		t.Error("mismatched HTTPS must not be Found")
	}
	if got[0].actual == "" {
		t.Error("mismatched HTTPS should still surface r.Actual")
	}
}

// TestLookupVerifier_HTTPS_NXDOMAIN — server returns no records and the
// owner name does not exist → NXDOMAIN → not Found, and Error stays empty
// because absence is not a lookup fault. The CNAME-at-apex operator who
// structurally cannot publish an HTTPS RR (RFC 1034 §3.6.2) lands here,
// and their activation must not read as an upstream problem.
func TestLookupVerifier_HTTPS_NXDOMAIN(t *testing.T) {
	t.Parallel()
	s := newTestServer(t)
	recs := []domain.ExpectedDNSRecord{{
		Name: "missing.agent.example.com", Type: domain.DNSRecordHTTPS,
		Value: "1 . alpn=h2", Required: true,
	}}
	got := s.verifyAgainst(t, recs)
	if got[0].found {
		t.Error("NXDOMAIN HTTPS must not be Found")
	}
	if got[0].errString != "" {
		t.Errorf("NXDOMAIN is absence, not a fault; Error must stay empty, got %q", got[0].errString)
	}
}

// TestLookupVerifier_TXTServerUnreachable_SurfacesError — point the
// verifier at an unreachable address with a small timeout to drive
// the exchange failure path in verifyTXT.
func TestLookupVerifier_TXTServerUnreachable_SurfacesError(t *testing.T) {
	t.Parallel()
	v := NewLookupVerifier(WithServer("127.0.0.1:1"), WithTimeout(50*time.Millisecond))
	recs := []domain.ExpectedDNSRecord{{
		Name: "agent.example.com", Type: domain.DNSRecordTXT,
		Value: "anything", Required: true,
	}}
	got, err := v.VerifyRecords(context.Background(), "agent.example.com", recs)
	if err != nil {
		t.Fatalf("VerifyRecords: %v", err)
	}
	if got.Results[0].Found {
		t.Error("unreachable server must not yield Found=true")
	}
	if got.Results[0].Error == "" {
		t.Error("unreachable server should surface a transport error")
	}
}

func TestLookupVerifier_HTTPS_ServerUnreachable(t *testing.T) {
	t.Parallel()
	v := NewLookupVerifier(WithServer("127.0.0.1:1"), WithTimeout(50*time.Millisecond))
	recs := []domain.ExpectedDNSRecord{{
		Name: "agent.example.com", Type: domain.DNSRecordHTTPS,
		Value: "1 . alpn=h2", Required: true,
	}}
	got, err := v.VerifyRecords(context.Background(), "agent.example.com", recs)
	if err != nil {
		t.Fatalf("VerifyRecords: %v", err)
	}
	if got.Results[0].Error == "" {
		t.Error("unreachable server should surface a transport error for HTTPS")
	}
}

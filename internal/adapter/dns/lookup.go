package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
)

// LookupVerifier performs real DNS queries via miekg/dns so we can
// check every record type ANS uses (TXT, TLSA, HTTPS) and surface
// the DNSSEC authenticated-data bit on TLSA responses.
//
// By default queries go through the system resolver (reads
// /etc/resolv.conf via dns.ClientConfigFromFile). Override with
// WithServer("host:port") to target a specific nameserver — used by
// the local `ans-dns` dev server and by tests.
type LookupVerifier struct {
	// server is "host:port"; empty means "use the OS resolv.conf".
	server  string
	timeout time.Duration
	client  *dns.Client
}

// LookupOption configures a LookupVerifier.
type LookupOption func(*LookupVerifier)

// WithTimeout sets the per-query timeout (default 5s).
func WithTimeout(d time.Duration) LookupOption {
	return func(v *LookupVerifier) { v.timeout = d }
}

// WithServer targets a specific DNS server (e.g. "127.0.0.1:15353"
// for the local `ans-dns` dev server). Empty string restores the
// default behavior of reading /etc/resolv.conf.
func WithServer(addr string) LookupOption {
	return func(v *LookupVerifier) { v.server = addr }
}

// NewLookupVerifier returns a verifier backed by miekg/dns.
func NewLookupVerifier(opts ...LookupOption) *LookupVerifier {
	v := &LookupVerifier{
		timeout: 5 * time.Second,
		client:  new(dns.Client),
	}
	for _, opt := range opts {
		opt(v)
	}
	v.client.Timeout = v.timeout
	return v
}

// VerifyRecords runs one DNS query per expected record and reports
// the per-record result. TLSA queries set the AD bit on the outgoing
// message so a DNSSEC-validating resolver will signal validation via
// msg.AuthenticatedData on the response.
func (v *LookupVerifier) VerifyRecords(
	ctx context.Context,
	fqdn string,
	expected []domain.ExpectedDNSRecord,
) (*port.VerificationResult, error) {
	_ = fqdn // retained for future per-agent scoping; not needed for the lookup itself

	server, err := v.resolverAddress()
	if err != nil {
		return nil, err
	}

	results := make([]port.RecordVerification, len(expected))
	allRequired := true

	for i, rec := range expected {
		r := port.RecordVerification{Record: rec}
		lookupCtx, cancel := context.WithTimeout(ctx, v.timeout)
		switch rec.Type {
		case domain.DNSRecordTXT:
			r = v.verifyTXT(lookupCtx, server, rec)
		case domain.DNSRecordTLSA:
			r = v.verifyTLSA(lookupCtx, server, rec)
		case domain.DNSRecordHTTPS:
			r = v.verifyHTTPS(lookupCtx, server, rec)
		case domain.DNSRecordSVCB:
			r = v.verifySVCB(lookupCtx, server, rec)
		default:
			r.Error = fmt.Sprintf("unsupported record type: %s", rec.Type)
		}
		cancel()
		results[i] = r
		if rec.Required && !r.Found {
			allRequired = false
		}
	}
	return &port.VerificationResult{AllRequired: allRequired, Results: results}, nil
}

// resolverAddress returns the host:port of the nameserver to query.
// When WithServer set it explicitly, use that; otherwise read
// /etc/resolv.conf and take the first entry. Returns an error only
// if neither source provides an address.
func (v *LookupVerifier) resolverAddress() (string, error) {
	if v.server != "" {
		return v.server, nil
	}
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return "", fmt.Errorf("dns: load resolv.conf: %w", err)
	}
	if len(cfg.Servers) == 0 {
		return "", errors.New("dns: no nameservers configured in /etc/resolv.conf")
	}
	return net.JoinHostPort(cfg.Servers[0], cfg.Port), nil
}

// exchange issues a single DNS query through miekg/dns, requesting
// DNSSEC-validated answers where applicable via the AD bit.
func (v *LookupVerifier) exchange(ctx context.Context, server string, name string, qtype uint16) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	// AD bit asks a validating resolver to set the
	// authenticated-data flag on its reply if the answer validated
	// against the DNSSEC chain.
	m.AuthenticatedData = true
	// EDNS0 with DO=1 so the server includes signatures / signals
	// validation. SetEdns0 enables DO by default.
	m.SetEdns0(4096, true)
	resp, _, err := v.client.ExchangeContext(ctx, m, server)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// inspectAnswers records the response's rcode outcome on r and reports whether
// the answer section is worth inspecting.
//
// NXDOMAIN is an answer, not a fault. The resolver is stating
// authoritatively that the name does not exist, so the record is
// definitively unpublished, and Error stays empty. That empty Error is
// what keeps the record on the MISSING path in the service layer's drop
// classification: an operator who declines an optional record never
// creates the owner name at all — no `_443._tcp.<fqdn>` when they skip
// DANE — so real DNS answers NXDOMAIN rather than NODATA (RFC 2308 §2).
// Reporting that as a lookup fault would escalate every such activation
// to WARN and bury the genuine narrowing that channel exists to surface.
//
// NODATA (SUCCESS with an empty answer section — the name exists but
// carries no records of this type, which is what an apex with A but no
// HTTPS returns) also reaches the caller with Error empty, via the
// SUCCESS arm and an answer loop that matches nothing. Both shapes of
// ordinary absence therefore look the same to the service layer, which is
// the intent: neither is a fault.
//
// Every other non-success rcode — SERVFAIL, REFUSED, and the rest — is a
// genuine fault: we did not learn whether the record exists. Those
// populate Error, the only signal the RA has that a signed attestation was
// narrowed by an upstream problem rather than by an operator's choice.
//
// Returning early on NXDOMAIN means DNSSECVerified stays false even when
// the denial of existence was itself authenticated. That is deliberate:
// the field has exactly one consumer, the service layer's hard-fail rule
// for a rewritten record in a signed zone, and that rule requires a live
// value to disagree with (Actual != ""). Nothing answered here, so the
// rule cannot apply, and a record dropped from the attestation never
// reaches the wire where the flag would be published. Setting it would be
// inert.
func inspectAnswers(r *port.RecordVerification, resp *dns.Msg) bool {
	switch resp.Rcode {
	case dns.RcodeSuccess:
		return true
	case dns.RcodeNameError:
		return false
	default:
		r.Error = fmt.Sprintf("rcode %s", dns.RcodeToString[resp.Rcode])
		return false
	}
}

func (v *LookupVerifier) verifyTXT(ctx context.Context, server string, rec domain.ExpectedDNSRecord) port.RecordVerification {
	r := port.RecordVerification{Record: rec}
	resp, err := v.exchange(ctx, server, rec.Name, dns.TypeTXT)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	if !inspectAnswers(&r, resp) {
		return r
	}
	wantNorm := strings.TrimSpace(rec.Value)
	for _, rr := range resp.Answer {
		txt, ok := rr.(*dns.TXT)
		if !ok {
			continue
		}
		joined := strings.TrimSpace(strings.Join(txt.Txt, ""))
		if r.Actual == "" {
			r.Actual = joined
		}
		if joined == wantNorm {
			r.Found = true
			r.Actual = joined
			return r
		}
	}
	return r
}

// verifyTLSA matches on the full record wire format ("usage selector
// mtype hex"). Captures the DNSSEC AuthenticatedData bit — surfacing
// to the TL attestation when true so verifiers downstream can trust
// the cert-binding without re-querying DNS themselves.
//
// DNSSECVerified is set from the response's AD bit regardless of
// whether the value matched. This is load-bearing for the service
// layer's post-verify rule: a DNSSEC-authenticated response whose
// TLSA value doesn't match the expected fingerprint is a hard fail
// (an attacker rewrote the record in a signed zone), so the service
// needs the AD signal on mismatches too.
func (v *LookupVerifier) verifyTLSA(ctx context.Context, server string, rec domain.ExpectedDNSRecord) port.RecordVerification {
	r := port.RecordVerification{Record: rec}
	resp, err := v.exchange(ctx, server, rec.Name, dns.TypeTLSA)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	if !inspectAnswers(&r, resp) {
		return r
	}
	r.DNSSECVerified = resp.AuthenticatedData
	wantNorm := normalizeTLSA(rec.Value)
	for _, rr := range resp.Answer {
		tlsa, ok := rr.(*dns.TLSA)
		if !ok {
			continue
		}
		got := fmt.Sprintf("%d %d %d %s",
			tlsa.Usage, tlsa.Selector, tlsa.MatchingType, tlsa.Certificate)
		if r.Actual == "" {
			r.Actual = got
		}
		if normalizeTLSA(got) == wantNorm {
			r.Found = true
			r.Actual = got
			return r
		}
	}
	return r
}

// verifyHTTPS checks for an HTTPS-type record (RFC 9460) at the
// agent's bare FQDN. HTTPS is SVCB with a fixed service, so matching
// uses the same subset rule as verifySVCB: priority must equal the
// expected value, targets must designate the same effective TargetName
// (§2.5.2), every expected SvcParam must be present, and additional
// SvcParams are tolerated (§8).
//
// The subset rule is not a nicety here — for HTTPS it is the only rule
// an operator behind a CDN can satisfy. Where the RA expects
// `1 . alpn=h2`, an edge that also speaks HTTP/3 answers
// `1 . alpn=h3,h2` with `ech` and address hints attached, and on a
// proxied name the operator cannot publish anything else: the provider
// synthesizes that record and serves it in place of a manual one. A
// verbatim comparison marks it not-found, and in a DNSSEC-signed zone
// the lifecycle layer then reads the disagreement as tampering
// (HTTPS_DNSSEC_MISMATCH, a hard fail regardless of Required) — so the
// record's optionality, which exists precisely for operators who cannot
// publish it, never reaches them: the branch that grants the exemption
// requires the record to be absent, and theirs is present with content
// they do not control.
//
// Captures the DNSSEC AuthenticatedData bit on the response, mirroring
// verifyTLSA and verifySVCB. Real tampering still fails: a different
// priority, a different effective target, or an alpn that does not
// carry the expected protocol.
func (v *LookupVerifier) verifyHTTPS(ctx context.Context, server string, rec domain.ExpectedDNSRecord) port.RecordVerification {
	r := port.RecordVerification{Record: rec}
	resp, err := v.exchange(ctx, server, rec.Name, dns.TypeHTTPS)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	if !inspectAnswers(&r, resp) {
		return r
	}
	r.DNSSECVerified = resp.AuthenticatedData

	expected, err := domain.ParseSVCBValue(rec.Value)
	if err != nil {
		r.Error = fmt.Sprintf("expected HTTPS value: %v", err)
		return r
	}
	for _, rr := range resp.Answer {
		https, ok := rr.(*dns.HTTPS)
		if !ok {
			continue
		}
		gotStr := formatHTTPSValue(&https.SVCB)
		if r.Actual == "" {
			r.Actual = gotStr
		}
		actual, err := domain.ParseSVCBValue(gotStr)
		if err != nil {
			// Skip records we can't parse — they'll surface as
			// not-found if no other answer matches.
			continue
		}
		if expected.SatisfiedBy(actual, rec.Name) {
			r.Found = true
			r.Actual = gotStr
			return r
		}
	}
	return r
}

// formatHTTPSValue renders an HTTPS/SVCB record as "priority target key=val ..."
// matching the zone-file presentation format the RA's
// ComputeRequiredDNSRecords uses (e.g. "1 . alpn=h2").
func formatHTTPSValue(s *dns.SVCB) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "%d %s", s.Priority, s.Target)
	for _, p := range s.Value {
		fmt.Fprintf(&sb, " %s=%s", p.Key(), p.String())
	}
	return sb.String()
}

// verifySVCB checks for a Consolidated Approach SVCB record (RFC 9460)
// at the agent's bare FQDN. Multiple SVCB records can share one RRset
// name distinguished by alpn, and the Consolidated Approach explicitly
// designs for multi-family coexistence in a single record — sibling
// families can share one SVCB row, distinguished by their own
// SvcParamKeys. Verification therefore implements RFC 9460 §8
// unknown-key ignore semantics as a *subset* match: priority must
// equal the expected value exactly, targets must designate the same
// effective TargetName (RFC 9460 §2.5.2 — "." and the explicit owner
// FQDN are the same target in ServiceMode), every expected SvcParam
// must be present in the live record with an equal value, and
// additional SvcParams in the live record are tolerated.
//
// A strict-equality matcher would mark a multi-spec record not-found
// and (in a DNSSEC-signed zone) trip the SVCB_DNSSEC_MISMATCH hard
// fail in the lifecycle layer — defeating the entire point of the
// Consolidated Approach.
func (v *LookupVerifier) verifySVCB(ctx context.Context, server string, rec domain.ExpectedDNSRecord) port.RecordVerification {
	r := port.RecordVerification{Record: rec}
	resp, err := v.exchange(ctx, server, rec.Name, dns.TypeSVCB)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	if !inspectAnswers(&r, resp) {
		return r
	}
	r.DNSSECVerified = resp.AuthenticatedData

	expected, err := domain.ParseSVCBValue(rec.Value)
	if err != nil {
		r.Error = fmt.Sprintf("expected SVCB value: %v", err)
		return r
	}
	for _, rr := range resp.Answer {
		svcb, ok := rr.(*dns.SVCB)
		if !ok {
			continue
		}
		gotStr := formatHTTPSValue(svcb)
		if r.Actual == "" {
			r.Actual = gotStr
		}
		actual, err := domain.ParseSVCBValue(gotStr)
		if err != nil {
			// Skip records we can't parse — they'll surface as
			// not-found if no other answer matches.
			continue
		}
		if expected.SatisfiedBy(actual, rec.Name) {
			r.Found = true
			r.Actual = gotStr
			return r
		}
	}
	return r
}

// normalizeTLSA collapses whitespace and lowercases the hex so
// "3 1 1 abcd..." matches "3  1  1 ABCD...".
func normalizeTLSA(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

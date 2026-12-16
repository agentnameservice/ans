package domain

import (
	"fmt"
	"strconv"
	"strings"
)

// SVCBValue is the structured form of an SVCB or HTTPS record's
// presentation value: priority, target, and a SvcParam map.
type SVCBValue struct {
	Priority int
	Target   string
	Params   map[string]string
}

// ParseSVCBValue parses the presentation form
// "<priority> <target> [k=v] [k=v] ..." that the DNS verifier renders
// from live answers and that ComputeRequiredDNSRecords stores in
// ExpectedDNSRecord.Value. Whitespace inside SvcParam values is not
// supported because neither side emits it.
func ParseSVCBValue(s string) (SVCBValue, error) {
	fields := strings.Fields(s)
	if len(fields) < 2 {
		return SVCBValue{}, fmt.Errorf("svcb: too few fields in %q", s)
	}
	priority, err := strconv.Atoi(fields[0])
	if err != nil {
		return SVCBValue{}, fmt.Errorf("svcb: priority %q: %w", fields[0], err)
	}
	out := SVCBValue{
		Priority: priority,
		Target:   fields[1],
		Params:   make(map[string]string, len(fields)-2),
	}
	for _, f := range fields[2:] {
		eq := strings.IndexByte(f, '=')
		if eq < 0 {
			// Valueless SvcParamKey (e.g. `no-default-alpn`); store
			// with empty value so an expected entry can still match.
			out.Params[f] = ""
			continue
		}
		out.Params[f[:eq]] = f[eq+1:]
	}
	return out, nil
}

// SatisfiedBy reports whether actual carries all SvcParams in expected
// (with equal values), tolerating any additional SvcParams in actual.
// Priority must match exactly; targets are compared as effective
// TargetNames (see effectiveSVCBTarget), so a ServiceMode "." and the
// explicit owner FQDN — the same target per RFC 9460 §2.5.2 — match
// regardless of which presentation form a publishing tool emitted.
//
// This is RFC 9460 §8 unknown-key ignore semantics: the RA only checks
// the SvcParams it committed to write; SvcParams from other agentic
// specs, or from a sibling version, sharing the same SVCB row pass
// through unexamined. The DNS verifier uses it to decide whether a
// live record satisfies an expected one, and the revocation path uses
// it to decide whether a record still satisfies a sibling version, so
// the two can never disagree.
func (expected SVCBValue) SatisfiedBy(actual SVCBValue, owner string) bool {
	if expected.Priority != actual.Priority {
		return false
	}
	serviceMode := expected.Priority != 0
	if effectiveSVCBTarget(expected.Target, owner, serviceMode) !=
		effectiveSVCBTarget(actual.Target, owner, serviceMode) {
		return false
	}
	for k, want := range expected.Params {
		got, ok := actual.Params[k]
		if !ok || !svcParamMatches(k, want, got) {
			return false
		}
	}
	return true
}

// svcParamMatches reports whether a live SvcParam value satisfies the
// expected one. Every key compares by equality except `alpn`, which
// RFC 9460 §7.1.1 defines as a *list* of protocol ids rather than a
// scalar: the expected ids must all be advertised, and the server may
// advertise more. An edge that speaks HTTP/3 as well as HTTP/2 serves
// `alpn=h3,h2`, which satisfies an expected `alpn=h2` — the binding
// the RA committed to is there, alongside another. An alpn that does
// not carry the expected protocol still fails, so a record swapped for
// one advertising a different service is caught.
func svcParamMatches(key, want, got string) bool {
	if key != "alpn" {
		return want == got
	}
	advertised := make(map[string]struct{})
	for _, id := range splitAlpn(got) {
		advertised[id] = struct{}{}
	}
	for _, id := range splitAlpn(want) {
		if _, ok := advertised[id]; !ok {
			return false
		}
	}
	return true
}

// splitAlpn splits an alpn SvcParam value on its unescaped commas.
// RFC 9460 §7.1.1 lets a protocol id contain a comma when escaped, and
// zone files commonly double the escape; a backslash therefore always
// consumes the byte after it, so `f\\,oo` is one id in the
// single-escaped `\,` form.
//
// Segments are returned verbatim rather than unescaped: both sides of the
// comparison arrive as presentation text, and unescaping one convention
// but not the other would make a served value differ from an identically
// written expected one.
func splitAlpn(s string) []string {
	out := []string{}
	start, i := 0, 0
	for i < len(s) {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			// Skip the escape and the byte it escapes, so a comma that is
			// part of an escape sequence is not read as a separator.
			i += 2
		case s[i] == ',':
			out = append(out, s[start:i])
			i++
			start = i
		default:
			i++
		}
	}
	return append(out, s[start:])
}

// effectiveSVCBTarget returns the canonical effective TargetName of
// an SVCB record for comparison purposes. RFC 9460 §2.5.2: "For
// ServiceMode SVCB RRs, if TargetName has the value '.', then the
// owner name of this record MUST be used as the effective
// TargetName." So at owner `agent.example.com`, a target of "." and
// an explicit `agent.example.com.` designate the same target; which
// form appears is a choice of the publishing tool, not an identity.
// In AliasMode (priority 0) "." means "service not available" and is
// left as-is. Canonicalization (lowercase, trailing dot) also makes
// the comparison case- and FQDN-dot-insensitive, as DNS names are.
func effectiveSVCBTarget(target, owner string, serviceMode bool) string {
	if serviceMode && target == "." {
		return canonicalDNSName(owner)
	}
	return canonicalDNSName(target)
}

// canonicalDNSName lowercases ASCII letters and ensures a trailing,
// unescaped root dot. It matches miekg/dns CanonicalName (Fqdn plus
// ASCII lowercasing) so moving this comparison out of the DNS adapter
// changes nothing; the adapter's tests pin the equivalence.
func canonicalDNSName(s string) string {
	if !isFQDN(s) {
		s += "."
	}
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		return r
	}, s)
}

// isFQDN reports whether s ends in a root dot that is not itself
// escaped, i.e. preceded by an even number of backslashes.
func isFQDN(s string) bool {
	if !strings.HasSuffix(s, ".") {
		return false
	}
	trimmed := strings.TrimRight(s[:len(s)-1], `\`)
	return (len(s)-1-len(trimmed))%2 == 0
}

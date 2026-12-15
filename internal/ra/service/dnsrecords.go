package service

import (
	"context"
	"slices"

	"github.com/rs/zerolog/log"

	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
)

// ComputeRequiredDNSRecords returns the DNS records the operator must
// publish for reg, composed by walking the discovery registry. The RA
// does not create these records — the operator manages their own DNS;
// the RA only verifies they exist.
//
// This is the asked-for set, not the attested set. What reaches the TL
// as `dnsRecordsProvisioned[]` is this set narrowed to the records DNS
// actually answered with; see attestedDNSRecords.
//
// Composition rules:
//
//  1. The set of profiles to emit is reg.DiscoveryProfiles, filtered to
//     those the registry actually has wired. Empty after filtering
//     (operator omitted discoveryProfiles, or every entry was unknown
//     to the registry) normalizes to domain.DefaultDiscoveryProfiles().
//  2. Iteration order is the registry's insertion order (cmd/main
//     wires [TXTProfile, DNSAIDProfile], so emission proceeds TXT-first
//     then SVCB). User-supplied order on reg.DiscoveryProfiles has no
//     effect — `discoveryProfiles` is set semantics on the wire.
//  3. Each profile's full record list (discovery + family trust records)
//     is collected and deduped by (Name, Type, Value). Family trust
//     records that overlap across sibling profiles in the same family
//     (e.g. `_ans-badge` from both ANS_DNSAID and ANS_TXT) emit once.
//  4. Publish discovery records before the shared badge.
//  5. SVCB rows arrive from the adapter with Required=true. When TXT
//     is also resolved, every SVCB row is post-processed to
//     Required=false — during the §4.4.2 transition the legacy
//     `_ans` TXT family carries the operator's required signal and
//     SVCB rides along as optional.
func (s *RegistrationService) ComputeRequiredDNSRecords(reg *domain.AgentRegistration) []domain.ExpectedDNSRecord {
	requested := s.resolveRequestedProfiles(reg)

	logger := log.Debug().
		Str("agentId", reg.AgentID).
		Strs("requestedProfiles", profileStrings(reg.DiscoveryProfiles)).
		Strs("resolvedProfiles", profileStrings(setToSlice(requested)))
	logger.Msg("computing required DNS records")

	collected, seen := []domain.ExpectedDNSRecord{}, make(map[string]bool)
	for _, id := range s.discoveryRegistry.IDs() {
		if !requested[id] {
			continue
		}
		profile, ok := s.discoveryRegistry.Get(id)
		if !ok {
			continue
		}
		emitted := profile.Records(reg)
		log.Debug().
			Str("agentId", reg.AgentID).
			Str("profile", string(id)).
			Int("emittedCount", len(emitted)).
			Msg("profile emitted records")
		for _, r := range emitted {
			if r.Type == domain.DNSRecordTLSA {
				continue // DANE publication belongs exclusively to the operator.
			}
			key := recordKey(r)
			if seen[key] {
				continue
			}
			seen[key] = true
			collected = append(collected, r)
		}
	}

	result := make([]domain.ExpectedDNSRecord, 0, len(collected))
	var trust []domain.ExpectedDNSRecord
	for _, r := range collected {
		if r.Purpose == domain.PurposeDiscovery {
			result = append(result, r)
		} else {
			trust = append(trust, r)
		}
	}
	result = append(result, trust...)

	// SVCB Required-flag post-process: §4.4.2 says TXT carries the
	// required signal during the transition; SVCB stays optional
	// alongside.
	if requested[domain.DiscoveryProfileANSTXT] {
		for i := range result {
			if result[i].Type == domain.DNSRecordSVCB {
				result[i].Required = false
			}
		}
	}

	if len(result) == 0 && len(reg.Endpoints) > 0 {
		log.Warn().
			Str("agentId", reg.AgentID).
			Strs("resolvedProfiles", profileStrings(setToSlice(requested))).
			Msg("DNS record computation produced no records despite having endpoints; check discovery registry wiring")
	}

	return result
}

// A host can have multiple owners preparing DNS and multiple live versions.
// Compare individual values across all of them, without exposing their details.
func (s *RegistrationService) dnsRecordsToRemove(ctx context.Context, reg *domain.AgentRegistration) ([]domain.ExpectedDNSRecord, error) {
	regs, err := s.agents.FindAllByAgentHost(ctx, reg.FQDN())
	if err != nil {
		return nil, err
	}
	ids := []string{reg.AgentID}
	var others []*domain.AgentRegistration
	for _, r := range regs {
		if r.AgentID != reg.AgentID && (r.Status.IsActivated() || r.Status == domain.StatusPendingDNS) {
			ids = append(ids, r.AgentID)
			others = append(others, r)
		}
	}
	eps, err := s.endpoints.FindByAgentIDs(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if eps[id] == nil {
			return nil, domain.NewNotFoundError("ENDPOINTS_NOT_FOUND", "missing registration endpoints")
		}
	}
	shared := make(map[string]bool)
	for _, r := range others {
		r.Endpoints = eps[r.AgentID].Endpoints
		for _, value := range s.ComputeRequiredDNSRecords(r) {
			shared[recordKey(value)] = true
		}
	}
	reg.Endpoints = eps[reg.AgentID].Endpoints
	return slices.DeleteFunc(s.ComputeRequiredDNSRecords(reg), func(r domain.ExpectedDNSRecord) bool {
		return shared[recordKey(r)]
	}), nil
}

// Compare individual values because several registrations can share an RRset.
func recordKey(r domain.ExpectedDNSRecord) string {
	return r.Name + "|" + string(r.Type) + "|" + r.Value
}

// Optional records enter the signed set only when observed. A nil result
// means the verifier is disabled. An empty result attests nothing.
func attestedDNSRecords(
	expected []domain.ExpectedDNSRecord, perRecord []port.RecordVerification,
) ([]domain.ExpectedDNSRecord, []droppedRecord) {
	if perRecord == nil {
		return expected, nil
	}
	// One entry per key: ComputeRequiredDNSRecords dedups `expected` on
	// exactly recordKey, and the port contract is one result per expected
	// record, so the map is 1:1 with no collisions to resolve.
	byKey := make(map[string]port.RecordVerification, len(perRecord))
	for _, r := range perRecord {
		byKey[recordKey(r.Record)] = r
	}
	attested := make([]domain.ExpectedDNSRecord, 0, len(expected))
	var dropped []droppedRecord
	for _, r := range expected {
		v, ok := byKey[recordKey(r)]
		if ok && v.Found {
			attested = append(attested, r)
			continue
		}
		dropped = append(dropped, droppedRecord{
			Name:  r.Name,
			Type:  string(r.Type),
			Cause: dropCause(v, ok),
			Error: v.Error,
		})
	}
	return attested, dropped
}

// Causes reported on a dropped record. MISSING and MISMATCH reuse the 422
// classification codes so one vocabulary covers both surfaces.
// LOOKUP_ERROR and NO_RESULT have no 422 equivalent: a required record
// failing either way is reported as MISSING and blocks activation, so they
// only ever reach the seal on an optional record.
const (
	dropCauseMissing     = dnsCodeMissing
	dropCauseMismatch    = dnsCodeMismatch
	dropCauseLookupError = "LOOKUP_ERROR"
	dropCauseNoResult    = "NO_RESULT"
)

// droppedRecord is the log-safe view of a record attestedDNSRecords
// removed. Name, type and cause only: record values carry cert
// fingerprints and endpoint metadata that have no business in log
// aggregation, matching the 422 mismatch log's discipline. Error is the
// resolver's own text (an rcode or a network error), present only on the
// LOOKUP_ERROR cause.
type droppedRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Cause string `json:"cause"`
	Error string `json:"error,omitempty"`
}

// A failed lookup can have an empty Actual despite the record being present.
func dropCause(v port.RecordVerification, haveResult bool) string {
	switch {
	case !haveResult:
		return dropCauseNoResult
	case v.Error != "":
		return dropCauseLookupError
	case v.Actual == "":
		return dropCauseMissing
	default:
		return dropCauseMismatch
	}
}

// droppedForLookupError reports whether any record went unattested because
// the lookup itself failed rather than because of the zone's contents.
// Callers log those at WARN: LookupVerifier only returns a hard error when
// it cannot find a resolver at all, so a per-record SERVFAIL, REFUSED, or
// timeout arrives looking like a clean not-found.
func droppedForLookupError(dropped []droppedRecord) bool {
	for _, d := range dropped {
		if d.Cause == dropCauseLookupError {
			return true
		}
	}
	return false
}

// resolveRequestedProfiles filters reg.DiscoveryProfiles to those the
// registry has wired, normalizing empty/all-invalid to the default
// set. Unknown profiles trigger a WARN log so an operator can spot a
// post-decommission row in their data without parsing verify-dns
// failures.
func (s *RegistrationService) resolveRequestedProfiles(reg *domain.AgentRegistration) map[domain.DiscoveryProfile]bool {
	requested := make(map[domain.DiscoveryProfile]bool)
	for _, id := range reg.DiscoveryProfiles {
		if _, ok := s.discoveryRegistry.Get(id); ok {
			requested[id] = true
			continue
		}
		log.Warn().
			Str("agentId", reg.AgentID).
			Str("profile", string(id)).
			Msg("registration carries discovery profile unknown to the running registry; skipping")
	}
	if len(requested) == 0 {
		if len(reg.DiscoveryProfiles) > 0 {
			// Non-empty requested set collapsed to the default: every
			// requested profile was unknown to the running registry (e.g.
			// a stale value from before a rename, or a profile this
			// deployment doesn't wire). The agent will be verified against
			// the default record set, not what it published — surface this
			// distinctly so it isn't mistaken for an operator zone error at
			// verify-dns.
			log.Warn().
				Str("agentId", reg.AgentID).
				Strs("requestedProfiles", profileStrings(reg.DiscoveryProfiles)).
				Strs("defaultProfiles", profileStrings(domain.DefaultDiscoveryProfiles())).
				Msg("all requested discovery profiles were unknown to the running registry; falling back to the default set")
		}
		for _, id := range domain.DefaultDiscoveryProfiles() {
			requested[id] = true
		}
	}
	return requested
}

func profileStrings(profiles []domain.DiscoveryProfile) []string {
	out := make([]string, len(profiles))
	for i, s := range profiles {
		out[i] = string(s)
	}
	return out
}

// setToSlice converts the requested-set map to a deterministic slice
// for logging. Order tracks domain.ValidDiscoveryProfiles() so logs are
// stable across runs.
func setToSlice(set map[domain.DiscoveryProfile]bool) []domain.DiscoveryProfile {
	var out []domain.DiscoveryProfile
	for _, valid := range domain.ValidDiscoveryProfiles() {
		id := domain.DiscoveryProfile(valid)
		if set[id] {
			out = append(out, id)
		}
	}
	return out
}

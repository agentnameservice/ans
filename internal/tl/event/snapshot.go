package event

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/agentnameservice/ans/internal/domain"
	v1 "github.com/agentnameservice/ans/internal/tl/event/v1"
)

// DecodeAgentEvent projects a signed event for comparison. Never serialize this
// projection as a replacement for the original signed bytes.
func DecodeAgentEvent(version string, raw []byte) (*Event, error) {
	if version == SchemaVersion || version == SchemaVersionV3 {
		var ev Event
		if err := json.Unmarshal(raw, &ev); err != nil {
			return nil, err
		}
		return &ev, nil
	}
	if version != v1.SchemaVersion {
		return nil, fmt.Errorf("unsupported agent event version %q", version)
	}
	var legacy v1.Event
	if err := json.Unmarshal(raw, &legacy); err != nil {
		return nil, err
	}
	ev := &Event{
		AnsID: legacy.AnsID, AnsName: legacy.AnsName, EventType: Type(legacy.EventType),
		IssuedAt: legacy.IssuedAt, Timestamp: legacy.Timestamp, ExpiresAt: legacy.ExpiresAt,
		RenewalStatus: legacy.RenewalStatus, RaID: legacy.RaID,
	}
	if a := legacy.Agent; a != nil {
		ev.Agent = &Agent{Host: a.Host, Version: strings.TrimPrefix(a.Version, "v"), Name: a.Name, ProviderID: a.ProviderID}
	}
	a := legacy.Attestations
	if a == nil {
		return ev, nil
	}
	out := &Attestations{DomainValidation: a.DomainValidation, MetadataHashes: a.MetadataHashes}
	ev.Attestations = out
	renewal := ev.EventType == TypeAgentRenewed
	var err error
	out.ServerCerts, err = legacyRole(a.ServerCert, a.ValidServerCerts, renewal)
	if err != nil {
		return nil, err
	}
	out.IdentityCerts, err = legacyRole(a.IdentityCert, a.ValidIdentityCerts, renewal)
	if err != nil {
		return nil, err
	}
	// V1 is pinned to ANS_TXT. The apex is its HTTPS hint and the
	// underscored discovery and badge names are TXT records.
	for _, name := range slices.Sorted(maps.Keys(a.DNSRecordsProvisioned)) {
		if strings.Contains(strings.ToLower(name), "._tcp.") {
			continue
		}
		typ := "TXT"
		if ev.Agent != nil && strings.EqualFold(name, ev.Agent.Host) {
			typ = "HTTPS"
		}
		out.DNSRecordsProvisioned = append(out.DNSRecordsProvisioned, DNSRecord{Name: name, Type: typ, Data: a.DNSRecordsProvisioned[name]})
	}
	return ev, nil
}

func legacyRole(primary *v1.CertificateInfo, set []v1.CertificateInfoExtended, renewal bool) ([]CertificateInfo, error) {
	if renewal && ((primary == nil) != (set == nil) || (set != nil && len(set) == 0)) {
		return nil, errors.New("V1 renewal requires both primary and rotation evidence for each role")
	}
	if set == nil && primary != nil {
		return []CertificateInfo{{Fingerprint: primary.Fingerprint, CertType: primary.CertType}}, nil
	}
	var out []CertificateInfo
	found := false
	for _, c := range set {
		out = append(out, CertificateInfo{Fingerprint: c.Fingerprint, CertType: c.CertType, NotAfter: c.NotAfter})
		if primary != nil && primary.Fingerprint == c.Fingerprint && primary.CertType == c.CertType {
			found = true
		}
	}
	if renewal && primary != nil && !found {
		return nil, errors.New("V1 renewal primary certificate is missing from its rotation set")
	}
	return out, nil
}

// SnapshotExpiry is the earliest role deadline. An empty server role is
// immediately ineligible, even when identity certificates remain valid.
func (a *Attestations) SnapshotExpiry(at time.Time) (time.Time, error) {
	var expiry time.Time
	for _, role := range [][]CertificateInfo{a.ServerCerts, a.IdentityCerts} {
		var latest time.Time
		for _, c := range role {
			t, err := time.Parse(time.RFC3339, c.NotAfter)
			if err != nil {
				return time.Time{}, fmt.Errorf("invalid certificate notAfter: %w", err)
			}
			if t.After(latest) {
				latest = t
			}
		}
		if !latest.IsZero() && (expiry.IsZero() || latest.Before(expiry)) {
			expiry = latest
		}
	}
	if len(a.ServerCerts) == 0 {
		return at, nil
	}
	return expiry, nil
}

// ValidateSnapshot checks complete V3 snapshots and legacy renewal evidence.
// Registration-only requirements must never be applied to historical reads.
func (ev *Event) ValidateSnapshot(version string, previous *Attestations) error {
	v3 := version == SchemaVersionV3
	if ev.EventType == TypeAgentRenewed && ev.RenewalStatus != "SUCCESS" {
		return errors.New("a renewal must report SUCCESS")
	}
	if _, err := time.Parse(time.RFC3339, ev.IssuedAt); err != nil {
		return errors.New("issuedAt is required")
	}
	at, err := time.Parse(time.RFC3339, ev.Timestamp)
	if err != nil {
		return err
	}
	a := ev.Attestations
	if a == nil || (!v3 && len(a.ServerCerts) == 0) {
		return errors.New("missing certificate snapshot")
	}
	if v3 && (a.ServerCerts == nil || a.IdentityCerts == nil || a.DNSRecordsProvisioned == nil) {
		return errors.New("V3 requires explicit server, identity and DNS arrays")
	}
	if !v3 && len(a.IdentityCerts) == 0 && (a.IdentityCerts != nil || (previous != nil && len(previous.IdentityCerts) > 0)) {
		return errors.New("legacy renewal cannot remove identity evidence")
	}
	if err := checkRole(a.ServerCerts, false, v3); err != nil {
		return err
	}
	if err := checkRole(a.IdentityCerts, true, v3); err != nil {
		return err
	}
	expiry, err := a.SnapshotExpiry(at)
	if err != nil {
		return err
	}
	if declared, err := time.Parse(time.RFC3339, ev.ExpiresAt); err != nil || !declared.Equal(expiry) {
		return errors.New("expiresAt must equal the certificate snapshot deadline")
	}
	if !v3 {
		return nil
	}
	if ev.EventType == TypeAgentRegistered && (len(a.ServerCerts) == 0 || at.After(expiry)) {
		return errors.New("activation requires current certificate evidence")
	}
	return ev.validateV3Attestations(previous)
}

func (ev *Event) validateV3Attestations(previous *Attestations) error {
	a := ev.Attestations
	for _, r := range a.DNSRecordsProvisioned {
		if r.Name == "" || r.Data == "" || (r.Type != "TXT" && r.Type != "HTTPS" && r.Type != "SVCB") {
			return errors.New("invalid V3 DNS record")
		}
	}
	for _, hash := range a.MetadataHashes {
		if !domain.ValidSHA256Digest(hash) {
			return errors.New("invalid metadata digest")
		}
	}
	retirement := a.DomainValidation == ""
	if retirement {
		if ev.EventType != TypeAgentRenewed || previous == nil || previous.DomainValidation != "" ||
			len(a.ServerCerts)+len(a.IdentityCerts) >= len(previous.ServerCerts)+len(previous.IdentityCerts) ||
			!maps.Equal(a.MetadataHashes, previous.MetadataHashes) || !slices.Equal(a.DNSRecordsProvisioned, previous.ManagedDNS()) {
			return errors.New("domain validation may be omitted only for a proven legacy retirement")
		}
	} else if a.DomainValidation != "ACME-DNS-01" && a.DomainValidation != "ACME-HTTP-01" && a.DomainValidation != "ACME-TLS-ALPN-01" {
		return errors.New("invalid domain validation method")
	}
	if previous != nil {
		if err := checkCarried(a.ServerCerts, previous.ServerCerts, retirement); err != nil {
			return err
		}
		return checkCarried(a.IdentityCerts, previous.IdentityCerts, retirement)
	}
	return nil
}

// ManagedDNS preserves existing observations except operator-managed TLSA.
func (a *Attestations) ManagedDNS() []DNSRecord {
	records := make([]DNSRecord, 0, len(a.DNSRecordsProvisioned))
	for _, r := range a.DNSRecordsProvisioned {
		if !strings.EqualFold(r.Type, "TLSA") {
			records = append(records, r)
		}
	}
	return records
}

func checkRole(role []CertificateInfo, identity, v3 bool) error {
	seen := make(map[string]bool, len(role))
	for _, c := range role {
		if !domain.ValidSHA256Digest(c.Fingerprint) || seen[c.Fingerprint] {
			return errors.New("invalid or repeated certificate fingerprint")
		}
		seen[c.Fingerprint] = true
		switch c.CertType {
		case "X509-EXTERNAL":
			if !identity || !v3 || c.SharedKey == nil || (c.IssuerRevocationStatus != "unknown" && c.IssuerRevocationStatus != "good") {
				return errors.New("invalid external identity certificate evidence")
			}
		case "X509-DV-CLIENT", "X509-OV-CLIENT", "X509-EV-CLIENT":
			if !identity {
				return errors.New("client certificate in server role")
			}
		case "X509-DV-SERVER", "X509-OV-SERVER", "X509-EV-SERVER":
			if identity {
				return errors.New("server certificate in identity role")
			}
		default:
			return fmt.Errorf("unknown certificate type %q", c.CertType)
		}
	}
	return nil
}

func checkCarried(current, prior []CertificateInfo, retirement bool) error {
	byFingerprint := make(map[string]CertificateInfo, len(prior))
	for _, c := range prior {
		byFingerprint[c.Fingerprint] = c
	}
	for _, c := range current {
		old, ok := byFingerprint[c.Fingerprint]
		if !ok {
			if retirement {
				return errors.New("retirement cannot introduce a new binding")
			}
			continue
		}
		if c.CertType != old.CertType || c.IssuerRevocationStatus != old.IssuerRevocationStatus ||
			(c.SharedKey == nil) != (old.SharedKey == nil) || (c.SharedKey != nil && *c.SharedKey != *old.SharedKey) ||
			(old.NotAfter != "" && !sameExpiry(c.NotAfter, old.NotAfter)) || (retirement && old.NotAfter == "") {
			return errors.New("certificate facts changed for an existing binding")
		}
	}
	return nil
}

// Different producers can encode the same RFC 3339 instant with different
// offsets or fractional precision. The signed strings remain untouched.
func sameExpiry(a, b string) bool {
	if a == b {
		return true
	}
	current, err := time.Parse(time.RFC3339, a)
	previous, priorErr := time.Parse(time.RFC3339, b)
	return err == nil && priorErr == nil && current.Equal(previous)
}

func (ev *Event) ValidateV3(previous *Attestations) error {
	if err := ev.Validate(); err != nil {
		return err
	}
	if uuid.Validate(ev.AnsID) != nil || ev.RaID == "" || ev.Agent == nil {
		return errors.New("V3 requires a registration UUID, raId and agent")
	}
	name, err := domain.ParseAnsName(ev.AnsName)
	if err != nil || name.String() != ev.AnsName || name.FQDN() != ev.Agent.Host || name.VersionString() != ev.Agent.Version {
		return errors.New("ANS name does not match agent host and version")
	}
	if ev.EventType == TypeAgentRevoked {
		if _, err := time.Parse(time.RFC3339, ev.IssuedAt); err != nil {
			return errors.New("issuedAt is required")
		}
		if _, err := time.Parse(time.RFC3339, ev.RevokedAt); err != nil || ev.RevocationReasonCode == "" {
			return errors.New("revocation requires revokedAt and a reason")
		}
		return nil
	}
	return ev.ValidateSnapshot(SchemaVersionV3, previous)
}

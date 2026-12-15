package service

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/tl/event"
)

// Preserve the original signed payload for badges and audit entries.
// Derived status fields never enter the signed envelope.
type envelopeWrapper struct {
	noServer      bool
	expiry        time.Time
	SchemaVersion string          `json:"schemaVersion,omitempty"`
	Signature     string          `json:"signature,omitempty"`
	Status        string          `json:"status,omitempty"`
	Payload       json.RawMessage `json:"payload,omitempty"`
}

type certInfoView struct {
	NotAfter string `json:"notAfter"`
}

// The unified list takes precedence. A V1 singleton is a fallback only
// when the corresponding rotation list was omitted.
func certificateDates(current, legacy []certInfoView, primary *certInfoView) []certInfoView {
	if current != nil {
		return current
	}
	if legacy == nil && primary != nil {
		return []certInfoView{*primary}
	}
	return legacy
}

func parseEnvelopeWrapper(raw string) (*envelopeWrapper, error) {
	var w envelopeWrapper
	if err := json.Unmarshal([]byte(raw), &w); err != nil {
		return nil, fmt.Errorf("service: parse envelope wrapper: %w", err)
	}
	if len(w.Payload) == 0 {
		return &w, nil
	}
	var payload struct {
		Producer struct {
			Event struct {
				ExpiresAt    string `json:"expiresAt"`
				Attestations struct {
					Identity       []certInfoView `json:"identityCerts"`
					Server         []certInfoView `json:"serverCerts"`
					LegacyIdentity []certInfoView `json:"validIdentityCerts"`
					LegacyServer   []certInfoView `json:"validServerCerts"`
					IdentityCert   *certInfoView  `json:"identityCert"`
					ServerCert     *certInfoView  `json:"serverCert"`
				} `json:"attestations"`
			} `json:"event"`
		} `json:"producer"`
	}
	if err := json.Unmarshal(w.Payload, &payload); err != nil {
		return nil, fmt.Errorf("decode attested certificate dates: %w", err)
	}
	ev := payload.Producer.Event
	a := ev.Attestations
	w.noServer = w.SchemaVersion == event.SchemaVersionV3 && len(a.Server) == 0
	declared, err := domain.ParseAttestedExpiry(ev.ExpiresAt)
	if err != nil {
		return nil, err
	}
	// Each role survives until its last certificate expires. A legacy
	// event can supply an overall deadline without per-leaf dates.
	w.expiry = declared
	for _, family := range [][]certInfoView{
		certificateDates(a.Identity, a.LegacyIdentity, a.IdentityCert),
		certificateDates(a.Server, a.LegacyServer, a.ServerCert),
	} {
		var latest time.Time
		for _, cert := range family {
			t, err := domain.ParseAttestedExpiry(cert.NotAfter)
			if err != nil {
				return nil, err
			}
			if t.IsZero() {
				t = declared
			}
			if t.After(latest) {
				latest = t
			}
		}
		if !latest.IsZero() && (w.expiry.IsZero() || latest.Before(w.expiry)) {
			w.expiry = latest
		}
	}
	return &w, nil
}

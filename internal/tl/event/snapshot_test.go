package event_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/agentnameservice/ans/internal/tl/event"
)

func TestSnapshotExpiry(t *testing.T) {
	now := time.Date(2026, 9, 13, 12, 0, 0, 0, time.UTC)
	role := func(hours ...int) []event.CertificateInfo {
		out := make([]event.CertificateInfo, 0, len(hours))
		for _, h := range hours {
			out = append(out, event.CertificateInfo{NotAfter: now.Add(time.Duration(h) * time.Hour).Format(time.RFC3339)})
		}
		return out
	}
	for _, tc := range []struct {
		name             string
		identity, server []event.CertificateInfo
		hours            int
	}{
		{"no-credentials", role(), role(), 0},
		{"no-server", role(12), role(), 0},
		{"no-identity", role(), role(1, 2), 2},
		{"latest-identity", role(1, 2), role(5), 2},
		{"latest-server", role(5), role(2, 1), 2},
		{"identity-lapsed", role(-1), role(90), -1},
		{"server-lapsed", role(90), role(-1), -1},
		{"both-lapsed", role(-1), role(-2), -2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := event.Attestations{IdentityCerts: tc.identity, ServerCerts: tc.server}
			expiry, err := a.SnapshotExpiry(now)
			require.NoError(t, err)
			require.Equal(t, now.Add(time.Duration(tc.hours)*time.Hour), expiry)
		})
	}
	a := event.Attestations{ServerCerts: []event.CertificateInfo{{}}}
	_, err := a.SnapshotExpiry(now)
	require.Error(t, err)
}

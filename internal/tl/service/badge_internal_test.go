package service

import (
	"testing"
	"time"

	sqlitetl "github.com/agentnameservice/ans/internal/adapter/store/sqlitetl"
)

func TestCurrentAgentStatus(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	future := now.Add(90 * 24 * time.Hour)
	for _, tc := range []struct {
		name, event          string
		expiry               time.Time
		noServer, deprecated bool
		want                 BadgeStatus
	}{
		{"no deadline", "AGENT_REGISTERED", time.Time{}, false, false, BadgeActive},
		{"valid renewal", "AGENT_RENEWED", future, false, false, BadgeActive},
		{"imminent expiry", "AGENT_REGISTERED", now.Add(time.Hour), false, false, BadgeWarning},
		{"valid through deadline", "AGENT_REGISTERED", now, false, false, BadgeWarning},
		{"past deadline", "AGENT_REGISTERED", now.Add(-time.Nanosecond), false, false, BadgeExpired},
		{"deprecated", "AGENT_DEPRECATED", future, false, false, BadgeDeprecated},
		{"deprecated renewal", "AGENT_RENEWED", now, false, true, BadgeDeprecated},
		{"expired deprecation", "AGENT_DEPRECATED", now.Add(-time.Second), false, true, BadgeExpired},
		{"server retired", "AGENT_RENEWED", now, true, false, BadgeExpired},
		{"revoked", "AGENT_REVOKED", future, false, false, BadgeRevoked},
		{"revoked without server", "AGENT_REVOKED", time.Time{}, true, true, BadgeRevoked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &sqlitetl.EventRecord{EventType: tc.event, Deprecated: tc.deprecated}
			w := &envelopeWrapper{expiry: tc.expiry, noServer: tc.noServer}
			if got := currentAgentStatus(rec, w, now); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

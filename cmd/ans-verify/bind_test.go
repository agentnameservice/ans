package main

import (
	"crypto/ecdsa"
	"testing"
	"time"

	"github.com/agentnameservice/ans/internal/adapter/keymanager"
	"github.com/agentnameservice/ans/internal/port"
	"github.com/agentnameservice/ans/internal/tl/receipt"
)

func TestBadgeBindsSignedRegistration(t *testing.T) {
	t.Parallel()
	const host = "agent.example.com"
	for _, tc := range []struct {
		label, version, id, name, eventHost string
		want                                bool
	}{
		{"exact", "v1.0.0", testAgentID, "ans://v1.0.0." + host, host, true},
		{"ansName alone", "v1.0.0", testAgentID, "ans://v1.0.0." + host, "", true},
		{"versionless", "", testAgentID, "ans://" + host, host, true},
		{"zero", "v0.0.0", testAgentID, "ans://v0.0.0." + host, host, true},
		{"missing version", "", testAgentID, "ans://v0.0.0." + host, host, false},
		{"extra version", "v0.0.0", testAgentID, "ans://" + host, host, false},
		{"sibling", "v1.0.0", testAgentID, "ans://v1.0.1." + host, host, false},
		{"reassigned", "", "11111111-2222-3333-4444-555555555555", "ans://" + host, host, false},
		{"no id", "", "", "ans://" + host, host, false},
		{"no name", "", testAgentID, "", host, false},
		{"other name", "", testAgentID, "ans://sub." + host, host, false},
		{"other host", "", testAgentID, "ans://" + host, "sub." + host, false},
		{"other registration", "", testAgentID, "ans://example.com", "example.com", false},
		{"malformed name", "", testAgentID, "invalid", host, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			b := badge{Version: tc.version, AgentID: testAgentID}
			payload := makeEnvelopeWithID(tc.id, tc.name, tc.eventHost, "AGENT_REGISTERED")
			_, err := b.bind("AGENT.Example.COM.", payload)
			if (err == nil) != tc.want {
				t.Errorf("binding checked as %v, want %v", err, tc.want)
			}
		})
	}
}

func TestStatusTokenMatchesSignedReceipt(t *testing.T) {
	t.Parallel()
	km, err := keymanager.NewFileKeyManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	kid, err := km.CreateKey(t.Context(), port.AlgorithmECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	g, err := receipt.NewKeyManagerStatusTokenGenerator(t.Context(), km, kid, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keys := []*ecdsa.PublicKey{g.PublicKey()}
	claims := &receipt.StatusTokenClaims{AgentID: testAgentID, Status: "ACTIVE", ANSName: "ans://agent.example.com"}
	signed := agentIdentity{AgentID: testAgentID, AnsName: "ans://AGENT.example.com"}
	token, err := g.GenerateStatusToken(t.Context(), claims)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyStatusToken(token, keys, nil, signed); err != nil {
		t.Fatal(err)
	}
	byKid := map[string]*ecdsa.PublicKey{kidFromReceipt(token): g.PublicKey()}
	for _, other := range []agentIdentity{
		{AgentID: testAgentID, AnsName: "ans://v0.0.0.agent.example.com"},
		{AgentID: "11111111-2222-3333-4444-555555555555", AnsName: claims.ANSName},
	} {
		if err := verifyStatusToken(token, keys, byKid, other); err == nil {
			t.Errorf("accepted token for different registration %+v", other)
		}
	}
	if err := verifyStatusToken(token, nil, nil, signed); err == nil {
		t.Error("accepted untrusted token")
	}
	g.WithClock(func() time.Time { return time.Now().Add(-2 * time.Hour) })
	expired, err := g.GenerateStatusToken(t.Context(), claims)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyStatusToken(expired, keys, byKid, signed); err == nil {
		t.Error("accepted expired token")
	}
}

package handler_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDomainValidationHTTP(t *testing.T) {
	fx := newHandlerFixture(t)
	owner := fx.asOwner("alice")
	base := "/v2/ans/agents/" + fx.registerAgent(t, "alice", "agent.example.com", "1.0.0")
	rival := "/v2/ans/agents/" + fx.registerAgent(t, "alice", "agent.example.com", "1.0.1")
	rec := fx.request(t, "POST", base+"/domain-validation", nil, fx.asOwner("bob"))
	require.Equal(t, 403, rec.Code)
	rec = fx.request(t, "POST", base+"/domain-validation", bytes.NewReader([]byte(`{"domain":"example.com"}`)), owner)
	require.Equal(t, 202, rec.Code, rec.Body.String())
	var issued struct {
		ValidationID string `json:"validationId"`
		Domain       string `json:"domain"`
		Challenge    struct {
			Type      string `json:"type"`
			DNSRecord struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"dnsRecord"`
		} `json:"challenge"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &issued))
	require.NotEmpty(t, issued.ValidationID)
	require.Equal(t, "example.com", issued.Domain)
	require.Equal(t, "DNS_01", issued.Challenge.Type)
	require.Contains(t, issued.Challenge.DNSRecord.Name, "example.com")
	require.NotEmpty(t, issued.Challenge.DNSRecord.Value)
	body := []byte(`{"validationId":"` + issued.ValidationID + `"}`)
	rec = fx.request(t, "POST", rival+"/verify-acme", bytes.NewReader(body), owner)
	require.Equal(t, 404, rec.Code)
	rec = fx.request(t, "POST", base+"/verify-acme", bytes.NewReader(body), owner)
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"reusable":true`)
	proof := rec.Body.String()
	rec = fx.request(t, "POST", base+"/verify-acme", bytes.NewReader(body), owner)
	require.JSONEq(t, proof, rec.Body.String())
	rec = fx.request(t, "GET", base, nil, owner)
	require.Equal(t, 200, rec.Code)
	var detail struct {
		AgentStatus      string          `json:"agentStatus"`
		DomainValidation json.RawMessage `json:"domainValidation"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &detail))
	require.Equal(t, "PENDING_VALIDATION", detail.AgentStatus)
	require.JSONEq(t, proof, string(detail.DomainValidation))
}

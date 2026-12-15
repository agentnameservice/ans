package ans

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/agentnameservice/ans/internal/domain"
)

func TestBadgeRecord(t *testing.T) {
	const base = "https://tl.example.org"
	reg := mustReg(t, "agent.example.com", []domain.AgentEndpoint{
		{Protocol: domain.ProtocolA2A, AgentURL: "https://agent.example.com/a2a"},
		{Protocol: domain.ProtocolMCP, AgentURL: "https://agent.example.com/mcp"},
	}, nil)
	records := BadgeRecord(reg, base)
	require.Len(t, records, 1)
	r := records[0]
	assert.Equal(t, "_ans-badge.agent.example.com", r.Name)
	assert.Equal(t, domain.DNSRecordTXT, r.Type)
	assert.Equal(t, "v=ans-badge1; version=v1.0.0; url=https://tl.example.org/v1/agents/test-agent-id", r.Value)
	assert.Equal(t, domain.PurposeBadge, r.Purpose)
	assert.True(t, r.Required)
	assert.Equal(t, 3600, r.TTL)
	assert.Empty(t, BadgeRecord(reg, ""))
	reg.AgentID = ""
	assert.Empty(t, BadgeRecord(reg, base))
	reg.AgentID = "test-agent-id"
	reg.Endpoints = nil
	assert.Empty(t, BadgeRecord(reg, base))
}

package ans

import (
	"fmt"
	"net/url"

	"github.com/agentnameservice/ans/internal/domain"
)

// BadgeRecord points to this registration's badge on the public log.
func BadgeRecord(reg *domain.AgentRegistration, tlPublicBaseURL string) []domain.ExpectedDNSRecord {
	if len(reg.Endpoints) == 0 || tlPublicBaseURL == "" || reg.AgentID == "" {
		return nil
	}
	badgeURL, err := url.JoinPath(tlPublicBaseURL, "v1", "agents", reg.AgentID)
	if err != nil {
		return nil
	}
	value := "v=ans-badge1;" + txtVersion(reg.AnsName) + " url=" + badgeURL
	return []domain.ExpectedDNSRecord{{
		Name:     fmt.Sprintf("_ans-badge.%s", reg.FQDN()),
		Type:     domain.DNSRecordTXT,
		Value:    value,
		Purpose:  domain.PurposeBadge,
		Required: true,
		TTL:      3600,
	}}
}

func txtVersion(name domain.AnsName) string {
	if version := name.VersionSegment(); version != "" {
		return " version=" + version + ";"
	}
	return ""
}

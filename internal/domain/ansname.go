package domain

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

const (
	ansProtocolPrefix = "ans://"
	maxHostnameLength = 253
	maxLabelLength    = 63
)

// RFC 1123 hostname label: alphanumeric, hyphens allowed (not at start/end), max 63 chars.
var labelPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// A prefix is reserved even if one of its components has leading zeros.
var versionPrefix = regexp.MustCompile(`(?i)^v([0-9]+\.[0-9]+\.[0-9]+)\.`)

// AnsName identifies a registration. An omitted version is distinct from v0.0.0.
type AnsName struct {
	version   SimplifiedSemVer
	versioned bool
	agentHost string
}

// NewAnsName constructs a versioned name.
func NewAnsName(version SimplifiedSemVer, agentHost string) (AnsName, error) {
	host := strings.ToLower(strings.TrimSpace(agentHost))
	if err := validateAgentHost(host); err != nil {
		return AnsName{}, err
	}
	return AnsName{version: version, versioned: true, agentHost: host}, nil
}

// NewVersionlessAnsName rejects hosts that would be parsed as versioned names.
func NewVersionlessAnsName(agentHost string) (AnsName, error) {
	host := strings.ToLower(strings.TrimSpace(agentHost))
	if err := validateAgentHost(host); err != nil {
		return AnsName{}, err
	}
	if versionPrefix.MatchString(host) {
		return AnsName{}, NewValidationError("INVALID_AGENT_HOST", "a host with a reserved version prefix requires an explicit version")
	}
	return AnsName{agentHost: host}, nil
}

// ParseAnsName accepts both ANS-2 forms. Only three numeric components
// followed by a dot select the versioned form.
func ParseAnsName(s string) (AnsName, error) {
	if len(s) < len(ansProtocolPrefix) || !strings.EqualFold(s[:len(ansProtocolPrefix)], ansProtocolPrefix) {
		return AnsName{}, NewValidationError("INVALID_ANS_PROTOCOL", "ANS name must start with ans://")
	}
	host := s[len(ansProtocolPrefix):]
	if strings.ContainsAny(host, " \t\r\n") {
		return AnsName{}, NewValidationError("INVALID_AGENT_HOST", "ANS name contains whitespace")
	}
	prefix := versionPrefix.FindStringSubmatch(host)
	if prefix == nil {
		return NewVersionlessAnsName(host)
	}
	version, err := ParseSemVer(prefix[1])
	if err != nil {
		return AnsName{}, err
	}
	return NewAnsName(version, host[len(prefix[0]):])
}

// Version returns the numeric version. Check HasVersion before comparing versions.
func (n AnsName) Version() SimplifiedSemVer { return n.version }

func (n AnsName) HasVersion() bool { return n.versioned }

// VersionString is the bare version for storage and management APIs.
func (n AnsName) VersionString() string {
	if !n.versioned {
		return ""
	}
	return n.version.String()
}

// VersionSegment is the optional prefix shared by the name and TXT records.
func (n AnsName) VersionSegment() string {
	if !n.versioned {
		return ""
	}
	return "v" + n.version.String()
}

// AgentHost returns the FQDN component (lowercase).
func (n AnsName) AgentHost() string { return n.agentHost }

// FQDN is an alias for AgentHost.
func (n AnsName) FQDN() string { return n.agentHost }

func (n AnsName) String() string {
	if !n.versioned {
		return ansProtocolPrefix + n.agentHost
	}
	return ansProtocolPrefix + n.VersionSegment() + "." + n.agentHost
}

func (n AnsName) IsZero() bool { return n.agentHost == "" }

// validateAgentHost validates a hostname per RFC 1123.
func validateAgentHost(host string) error {
	if host == "" {
		return NewValidationError("INVALID_AGENT_HOST", "agent host cannot be empty")
	}

	if len(host) > maxHostnameLength {
		return NewValidationError(
			"AGENT_HOST_TOO_LONG",
			fmt.Sprintf("agent host exceeds %d characters: %d", maxHostnameLength, len(host)),
		)
	}

	// Reject IP literals. An ANS name binds a DNS hostname; an IP
	// (e.g. "169.254.169.254" or an IPv6 literal) is never a valid
	// agent host, and accepting one would let a registrant point the
	// HTTP-01 challenge gate at an internal address. The label checks
	// below would otherwise pass a dotted-quad IPv4 as four numeric
	// "labels".
	if net.ParseIP(host) != nil {
		return NewValidationError(
			"INVALID_AGENT_HOST",
			fmt.Sprintf("agent host must be a DNS hostname, not an IP address: %q", host),
		)
	}

	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return NewValidationError(
			"INVALID_AGENT_HOST",
			fmt.Sprintf("agent host must have at least two labels (e.g., example.com): %q", host),
		)
	}

	for _, label := range labels {
		if len(label) > maxLabelLength {
			return NewValidationError(
				"AGENT_HOST_LABEL_TOO_LONG",
				fmt.Sprintf("label %q exceeds %d characters", label, maxLabelLength),
			)
		}
		if !labelPattern.MatchString(label) {
			return NewValidationError(
				"INVALID_AGENT_HOST",
				fmt.Sprintf("label %q is not a valid DNS label (RFC 1123)", label),
			)
		}
	}

	return nil
}

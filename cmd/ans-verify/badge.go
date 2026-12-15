package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/agentnameservice/ans/internal/domain"
)

// DNS locates registrations. Only the configured TL supplies evidence.
const (
	// badgeOwnerPrefix is prepended to the FQDN to form the owner name
	// of the badge record.
	badgeOwnerPrefix = "_ans-badge."

	// badgeVersionTag is the v= value every ans-badge record carries.
	// A TXT record at the owner name without it is not a badge and is
	// ignored, so an operator may park unrelated TXT data there.
	badgeVersionTag = "ans-badge1"

	// badgeAgentsPath is the path segment the badge url= ends with. The
	// agentId is whatever follows it.
	badgeAgentsPath = "/v1/agents/"

	// defaultResolverPort is appended to a -dns value given as a bare
	// host or address.
	defaultResolverPort = "53"
)

// badge is one parsed `_ans-badge` TXT record: the log that holds the
// registration, and the agent it is filed under.
type badge struct {
	// Owner is the name that was queried, kept for error and log lines.
	Owner string
	// AgentID is the UUID read out of the url= path.
	AgentID string
	// TLBaseURL is reported to the operator. It never selects the trusted log.
	TLBaseURL string
	// Version is the version= value (the v-prefixed ANSName version
	// segment, e.g. "v1.0.0"). Empty when the record omits it.
	Version string
	// Raw is the record as served, for the printed audit line.
	Raw string
}

// txtLookupFunc resolves the TXT records at a name. Injected so the
// badge logic is exercised without a resolver.
type txtLookupFunc func(ctx context.Context, name string) ([]string, error)

// newTXTLookup returns a lookup backed by the Go resolver. An empty
// server uses the system configuration; a "host:port" (or bare host,
// which takes port 53) targets that resolver directly, which is how the
// local `ans-dns` dev server is reached.
func newTXTLookup(server string, timeout time.Duration) txtLookupFunc {
	addr := normalizeResolverAddr(server)
	if addr == "" {
		return net.DefaultResolver.LookupTXT
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, network, addr)
		},
	}
	return func(ctx context.Context, name string) ([]string, error) {
		txts, err := resolver.LookupTXT(ctx, name)
		if err != nil {
			// The Go resolver names the server from the system
			// configuration in its error even when Dial sent the query
			// somewhere else, which reads as though -dns was ignored.
			// Say which resolver actually answered.
			return nil, fmt.Errorf("via %s: %w", addr, err)
		}
		return txts, nil
	}
}

// normalizeResolverAddr gives a bare host or IP the default DNS port.
// An empty input stays empty, meaning "use the system resolver".
func normalizeResolverAddr(server string) string {
	server = strings.TrimSpace(server)
	if server == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		return net.JoinHostPort(server, defaultResolverPort)
	}
	return server
}

type badgeQuery struct {
	FQDN   string
	Exact  domain.AnsName
	LogURL string
}

func (q badgeQuery) lookup(server string, timeout time.Duration) badge {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	b, err := q.resolve(ctx, newTXTLookup(server, timeout))
	if err != nil {
		fatalf("resolve ANS badge for %s: %v", q.FQDN, err)
	}
	fmt.Println("── Step 0: Resolve ANS badge ──")
	fmt.Printf("  ✓ %s TXT: %s\n", b.Owner, b.Raw)
	if !sameBaseURL(q.LogURL, b.TLBaseURL) {
		fmt.Printf("  ⚠ badge names %s, using configured log %s (set with -url)\n", b.TLBaseURL, q.LogURL)
	}
	return b
}

func (q badgeQuery) resolve(ctx context.Context, lookup txtLookupFunc) (badge, error) {
	name := strings.TrimSuffix(strings.TrimSpace(q.FQDN), ".")
	if name == "" {
		return badge{}, errors.New("empty FQDN")
	}
	// Always query an absolute name to bypass resolver search domains.
	owner := badgeOwnerPrefix + name + "."
	txts, err := lookup(ctx, owner)
	if err != nil {
		return badge{}, fmt.Errorf("lookup TXT %s: %w", owner, err)
	}

	type locator struct{ baseURL, id, version string }
	seen := make(map[locator]bool)
	var found []badge
	var malformed []string
	for _, txt := range txts {
		b, err := parseBadgeTXT(txt)
		switch {
		case err == nil:
			if !q.Exact.IsZero() && q.Exact.VersionSegment() != b.Version {
				continue
			}
			key := locator{b.TLBaseURL, b.AgentID, b.Version}
			if seen[key] {
				continue
			}
			seen[key] = true
			b.Owner = owner
			found = append(found, b)
		case looksLikeBadge(txt):
			malformed = append(malformed, err.Error())
		}
	}

	switch {
	case len(found) == 0 && len(malformed) > 0:
		return badge{}, fmt.Errorf("malformed badge record at %s: %s",
			owner, strings.Join(malformed, "; "))
	case len(found) == 0 && !q.Exact.IsZero():
		return badge{}, fmt.Errorf("no badge for %s at %s", q.Exact, owner)
	case len(found) == 0:
		return badge{}, fmt.Errorf(
			"no %q TXT record at %s (%d TXT record(s) present)",
			"v="+badgeVersionTag, owner, len(txts))
	}

	if len(found) == 1 {
		return found[0], nil
	}
	return q.selectBadge(ctx, found)
}

// A previous owner may leave a locator behind after a versionless name
// is reassigned. Only a confirmed revocation rules that locator out.
func (q badgeQuery) selectBadge(ctx context.Context, candidates []badge) (badge, error) {
	var selected badge
	for _, b := range candidates {
		raw, _, err := fetchBinary(ctx, q.LogURL+badgeAgentsPath+b.AgentID)
		if err != nil {
			return badge{}, fmt.Errorf("ambiguous badges for %s, cannot check %s: %w", q.FQDN, b.AgentID, err)
		}
		if _, err := b.bind(q.FQDN, raw); err != nil {
			return badge{}, err
		}
		var entry struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(raw, &entry); err != nil {
			return badge{}, err
		}
		if entry.Status == "REVOKED" {
			continue
		}
		if selected.AgentID != "" {
			return badge{}, fmt.Errorf("ambiguous badges for %s, use -ans-name or -agent", q.FQDN)
		}
		selected = b
	}
	if selected.AgentID == "" {
		return badge{}, fmt.Errorf("all matching badges for %s are revoked", q.FQDN)
	}
	return selected, nil
}

// A badge must match both the assigned name and the registration ID.
// A versionless name can refer to distinct registrations over time.
func (b badge) bind(requested string, payload []byte) (agentIdentity, error) {
	id, ok := extractAgentIdentity(payload)
	if !ok || id.AgentID != b.AgentID {
		return agentIdentity{}, fmt.Errorf("expected registration %s, got %q", b.AgentID, id.AgentID)
	}
	if requested == "" {
		return id, nil
	}
	name, err := domain.ParseAnsName(id.AnsName)
	if err != nil {
		return agentIdentity{}, fmt.Errorf("invalid ANS name for %s: %w", requested, err)
	}
	host := normalizeHost(requested)
	if name.FQDN() != host || (id.Host != "" && normalizeHost(id.Host) != host) {
		return agentIdentity{}, fmt.Errorf("requested host %s conflicts with registration %s (host %q)", host, name, id.Host)
	}
	if name.VersionSegment() != b.Version {
		return agentIdentity{}, fmt.Errorf("badge version %q conflicts with registration %s", b.Version, name)
	}
	return id, nil
}

// looksLikeBadge reports whether a TXT record claims to be an ans-badge
// record. Used to tell a malformed badge, which is an error worth
// reporting, from unrelated TXT data at the same name, which is not.
func looksLikeBadge(txt string) bool {
	return strings.Contains(strings.ToLower(txt), "v="+badgeVersionTag)
}

func parseBadgeTXT(txt string) (badge, error) {
	fields := map[string]string{}
	for _, part := range strings.Split(txt, ";") {
		part = strings.TrimSpace(part)
		eq := strings.IndexByte(part, '=')
		if strings.EqualFold(part, "version") {
			return badge{}, errors.New("missing badge version value")
		}
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(part[:eq]))
		if _, seen := fields[key]; seen && (key == "v" || key == "version" || key == "url") {
			return badge{}, fmt.Errorf("duplicate badge field %q", key)
		}
		fields[key] = strings.TrimSpace(part[eq+1:])
	}
	if !strings.EqualFold(fields["v"], badgeVersionTag) {
		return badge{}, fmt.Errorf("v=%q is not %q", fields["v"], badgeVersionTag)
	}
	if v, present := fields["version"]; present {
		number, prefixed := strings.CutPrefix(v, "v")
		if _, err := domain.ParseSemVer(number); !prefixed || err != nil {
			return badge{}, fmt.Errorf("invalid badge version %q", v)
		}
	}
	raw := fields["url"]
	if raw == "" {
		return badge{}, errors.New("badge record carries no url=")
	}
	baseURL, agentID, err := splitBadgeURL(raw)
	if err != nil {
		return badge{}, err
	}
	return badge{
		AgentID:   agentID,
		TLBaseURL: baseURL,
		Version:   fields["version"],
		Raw:       strings.TrimSpace(txt),
	}, nil
}

// Only a UUID from a TL badge URL can become part of an evidence request.
func splitBadgeURL(raw string) (string, string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", "", fmt.Errorf("url=%q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", fmt.Errorf("url=%q: scheme %q is not http or https", raw, u.Scheme)
	}
	if u.Host == "" {
		return "", "", fmt.Errorf("url=%q has no host", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", "", fmt.Errorf("url=%q carries a query, fragment or userinfo", raw)
	}
	path := strings.TrimRight(u.Path, "/")
	cut := strings.LastIndex(path, badgeAgentsPath)
	if cut < 0 {
		return "", "", fmt.Errorf("url=%q is not a %s<agentId> path", raw, badgeAgentsPath)
	}
	agentID := path[cut+len(badgeAgentsPath):]
	if !agentIDPattern.MatchString(agentID) {
		return "", "", fmt.Errorf("url=%q: %q is not a UUID agentId", raw, agentID)
	}
	base := *u
	base.Path = path[:cut]
	return strings.TrimRight(base.String(), "/"), agentID, nil
}

// sameBaseURL compares two log base URLs for the agree/disagree line the
// FQDN step prints. A trailing slash and the case of scheme and host are
// not differences.
func sameBaseURL(a, b string) bool {
	return strings.EqualFold(strings.TrimRight(a, "/"), strings.TrimRight(b, "/"))
}

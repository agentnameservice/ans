package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/sync/singleflight"

	"github.com/agentnameservice/ans/internal/domain"

	sqlitetl "github.com/agentnameservice/ans/internal/adapter/store/sqlitetl"
	"github.com/agentnameservice/ans/internal/tl/receipt"
)

// ErrStatusTokenNotIssued is returned when a status token is requested
// for an agent in a terminal state (EXPIRED or REVOKED). Matches the
// reference's 410 Gone semantics (swagger.yaml §297) — the handler
// maps this to HTTP 410.
var ErrStatusTokenNotIssued = errors.New("tl: status tokens are not issued for terminal-state agents")

// StatusToken is the wire representation returned to the handler:
// raw COSE_Sign1 bytes + content type. Matches the shape used by
// ReceiptService.Receipt so the handler layer can stream either
// artifact through the same write path.
type StatusToken struct {
	Bytes       []byte
	ContentType string
}

// StatusTokenService generates signed status tokens by reading the
// agent's latest event from the log, extracting the fingerprints
// and metadata hashes, and asking the injected generator to sign.
//
// Mirrors the reference's status-token controller (receipt/status.go
// + controller/receipt/controller.go in the reference) — the token
// payload fields and terminal-state gating match byte-for-byte.
type StatusTokenService struct {
	log       *LogService
	generator receipt.StatusTokenGenerator
	logger    zerolog.Logger
	// cache is nil (every request signs) unless WithStatusTokenReuse is set.
	cache       StatusTokenCache
	reuseWindow time.Duration
	inflight    singleflight.Group
}

// StatusTokenServiceOption configures a StatusTokenService.
type StatusTokenServiceOption func(*StatusTokenService)

// WithStatusTokenReuse reuses signed tokens so that unauthenticated request
// volume cannot drive signing volume. A cached token is served only while
// all of the following hold:
//   - the agent's latest event and computed status are unchanged (they are
//     part of the cache key);
//   - it was signed less than window ago (DefaultStatusTokenReuseWindow
//     when window <= 0);
//   - the current time is before the token's own signed exp. A token is
//     never served at or past its exp, including when exp was shortened by
//     an expiring certificate.
//
// Concurrent misses for the same key share one signature.
func WithStatusTokenReuse(cache StatusTokenCache, window time.Duration) StatusTokenServiceOption {
	return func(s *StatusTokenService) {
		if window <= 0 {
			window = DefaultStatusTokenReuseWindow
		}
		s.cache, s.reuseWindow = cache, window
	}
}

// WithStatusTokenLogger sets the service logger (default: zerolog.Nop()).
func WithStatusTokenLogger(logger zerolog.Logger) StatusTokenServiceOption {
	return func(s *StatusTokenService) {
		s.logger = logger.With().Str("component", "status-token-service").Logger()
	}
}

// NewStatusTokenService constructs a StatusTokenService.
func NewStatusTokenService(log *LogService, generator receipt.StatusTokenGenerator, opts ...StatusTokenServiceOption) *StatusTokenService {
	s := &StatusTokenService{log: log, generator: generator, logger: zerolog.Nop()}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// ForAgent issues a signed status token for the agent's current
// lifecycle state. Pulls the latest event to populate the token's
// identity/cert/metadata fields — so verifiers don't need a
// round-trip to the badge endpoint to fill in those slots.
//
// Returns:
//   - ErrStatusTokenNotIssued (→ 410 Gone) when the agent is in a
//     terminal lifecycle state. The reference uses 410 to tell
//     AHPs/verifiers to stop fetching tokens for this agent.
//   - domain.ErrNotFound (→ 404) when no events exist for agentID.
//   - Other errors propagate unchanged for the handler's 500 path.
func (s *StatusTokenService) ForAgent(ctx context.Context, agentID string) (*StatusToken, error) {
	tok, err := s.issue(ctx, agentID)
	if !errors.Is(err, errStaleStatusToken) {
		return tok, err
	}
	// The token reached its exp (or left the reuse window) between signing
	// and serving, e.g. a cache read or a shared signature that completed at
	// exp. Reload the event and rebuild the claims once.
	s.logger.Debug().Str("agentId", agentID).
		Msg("status token went stale before it was served; rebuilding claims and re-signing once")
	tok, err = s.issue(ctx, agentID)
	if errors.Is(err, errStaleStatusToken) {
		s.logger.Error().Err(err).Str("agentId", agentID).
			Msg("status token still stale after one retry; not serving it")
		return nil, fmt.Errorf("status-token: no token valid at serve time after one retry: %w", err)
	}
	return tok, err
}

// errStaleStatusToken reports that the token in hand may no longer be
// served: the clock reached its signed exp, or it left the reuse window,
// after it was obtained. ForAgent retries once on it.
var errStaleStatusToken = errors.New("status-token: token went stale before it could be served")

// issuedStatusToken is a signed token together with the bounds that decide
// whether it may still be served.
type issuedStatusToken struct {
	token    *StatusToken
	issuedAt time.Time
	// expiresAt is the token's signed exp. It is zero only when a freshly
	// signed token could not be read back; that token is served uncached and
	// is not checked against exp.
	expiresAt time.Time
}

// servableAt reports whether t may be served at now: strictly before its
// signed exp and inside the reuse window.
func (s *StatusTokenService) servableAt(t issuedStatusToken, now time.Time) bool {
	if !t.expiresAt.IsZero() && !now.Before(t.expiresAt) {
		return false
	}
	return now.Sub(t.issuedAt) < s.reuseWindow
}

// issue produces one status token for the agent's latest event. With reuse
// enabled it returns errStaleStatusToken when the token it obtained is no
// longer servable by the time it would be returned.
func (s *StatusTokenService) issue(ctx context.Context, agentID string) (*StatusToken, error) {
	rec, err := s.log.LatestEventByAgent(ctx, agentID)
	if err != nil {
		return nil, err
	}

	wrapper, err := parseEnvelopeWrapper(rec.RawEvent)
	if err != nil {
		return nil, err
	}
	now := s.log.nowFn()
	status := string(currentAgentStatus(rec, wrapper.certExpiresAt(), now, 30*24*time.Hour))
	if isTerminal(status) {
		return nil, ErrStatusTokenNotIssued
	}

	claims, err := buildStatusClaimsAt(rec, status, now)
	if err != nil {
		return nil, fmt.Errorf("status-token: build claims: %w", err)
	}
	// Legacy leaves can carry expiresAt without per-certificate dates.
	if expiry := wrapper.certExpiresAt(); !expiry.IsZero() &&
		(claims.ValidUntil.IsZero() || expiry.Before(claims.ValidUntil)) {
		claims.ValidUntil = expiry
	}
	if s.cache == nil {
		return s.sign(ctx, claims)
	}

	// Cache key: any new event changes LogID; status covers time-driven
	// transitions (e.g. ACTIVE -> DEPRECATED) on the same event.
	key := rec.AgentID + "|" + rec.LogID + "|" + status
	if hit, ok := s.cached(ctx, key); ok {
		return hit.token, nil
	}
	v, err, _ := s.inflight.Do(key, func() (any, error) {
		// This work is shared by every caller waiting on key, so it runs on
		// its own context: one caller cancelling must not fail the others.
		workCtx, cancel := context.WithTimeout(s.log.shutdownCtx, signingTimeout)
		defer cancel()
		if hit, ok := s.cached(workCtx, key); ok { // a concurrent caller just filled it
			return hit, nil
		}
		tok, err := s.sign(workCtx, claims)
		if err != nil {
			return nil, err
		}
		issued := issuedStatusToken{token: tok, issuedAt: now}
		// Cache until the token's own signed EXP. Reading it back (a local
		// verification, only on a fill) keeps the cache from ever outliving
		// the token: EXP has one-second resolution and is computed on the
		// generator's clock.
		p, err := receipt.VerifyStatusToken(tok.Bytes, s.generator.PublicKey())
		if err != nil {
			s.logger.Error().Err(err).Str("agentId", rec.AgentID).
				Msg("signed status token does not read back; serving it without caching")
			return issued, nil
		}
		issued.expiresAt = time.Unix(p.EXP, 0)
		if err := s.cache.Put(workCtx, key, CachedStatusToken{Bytes: tok.Bytes, IssuedAt: now, ExpiresAt: issued.expiresAt}); err != nil {
			s.logger.Warn().Err(err).Str("agentId", rec.AgentID).Msg("status-token cache put failed; token served uncached")
		}
		return issued, nil
	})
	if err != nil {
		return nil, err
	}
	issued, ok := v.(issuedStatusToken)
	if !ok { // NOTE: unreachable; the singleflight func only returns issuedStatusToken
		return nil, errors.New("status-token: unexpected cache value")
	}
	// Each caller checks the clock when it receives the result: a shared
	// signature can complete at or past exp, or reach a caller that started
	// there.
	if !s.servableAt(issued, s.log.nowFn()) {
		return nil, errStaleStatusToken
	}
	return issued.token, nil
}

// cached returns the token stored under key if it may still be served:
// inside the reuse window and strictly before its signed exp, judged by the
// clock after the cache read returns. A cache error is logged and treated
// as a miss (the token is re-signed).
func (s *StatusTokenService) cached(ctx context.Context, key string) (issuedStatusToken, bool) {
	e, ok, err := s.cache.Get(ctx, key)
	if err != nil {
		s.logger.Warn().Err(err).Str("key", key).Msg("status-token cache get failed; re-signing")
		return issuedStatusToken{}, false
	}
	if !ok {
		return issuedStatusToken{}, false
	}
	hit := issuedStatusToken{
		token:     &StatusToken{Bytes: e.Bytes, ContentType: receipt.StatusTokenMediaType},
		issuedAt:  e.IssuedAt,
		expiresAt: e.ExpiresAt,
	}
	if !s.servableAt(hit, s.log.nowFn()) {
		s.logger.Debug().Str("key", key).Msg("cached status token no longer servable; re-signing")
		return issuedStatusToken{}, false
	}
	return hit, true
}

func (s *StatusTokenService) sign(ctx context.Context, claims *receipt.StatusTokenClaims) (*StatusToken, error) {
	bytes, err := s.generator.GenerateStatusToken(ctx, claims)
	if err != nil {
		return nil, fmt.Errorf("status-token: generate: %w", err)
	}
	return &StatusToken{
		Bytes:       bytes,
		ContentType: receipt.StatusTokenMediaType,
	}, nil
}

// isTerminal returns true for statuses that should NOT receive status
// tokens — the reference uses 410 Gone for these. REVOKED and
// EXPIRED are the terminal set; DEPRECATED is not terminal (the
// agent is still reachable, just scheduled for rotation).
func isTerminal(status string) bool {
	return status == "REVOKED" || status == "EXPIRED"
}

// buildStatusClaims extracts the cert fingerprints + metadata hashes
// from the event's attestation block. The attestation shape is the
// one defined in `internal/tl/event/event.go` — identityCerts[],
// serverCerts[], metadataHashes{}, dnsRecordsProvisioned[].
//
// `rec.RawEvent` is the JCS-canonical *outer envelope* bytes
// (`{payload:{logId, producer:{event, keyId, signature}}, schemaVersion,
// signature}`), so attestations live at
// `payload.producer.event.attestations`. Drilling that path manually
// here keeps the function schema-agnostic — it does the same job for
// V1 and V2 envelopes.
func buildStatusClaimsAt(rec *sqlitetl.EventRecord, status string, now time.Time) (*receipt.StatusTokenClaims, error) {
	var env map[string]any
	if err := json.Unmarshal([]byte(rec.RawEvent), &env); err != nil {
		return nil, fmt.Errorf("unmarshal raw_event: %w", err)
	}
	claims := &receipt.StatusTokenClaims{
		AgentID: rec.AgentID,
		ANSName: rec.AnsName,
		Status:  status,
	}
	attest := drillAttestations(env)
	if attest == nil {
		// No attestations yet (e.g., PENDING_VALIDATION events) —
		// valid: the token still asserts identity + status.
		return claims, nil
	}
	// Attestation cert-list shape is schema-dependent:
	//   V2 → `identityCerts[]` / `serverCerts[]` (unified arrays).
	//   V1 → `validIdentityCerts[]` / `validServerCerts[]` (rotation arrays)
	// Prefer V2; fall back to V1.
	var expiry time.Time
	var err error
	claims.ValidIdentityCerts, expiry, err = currentCertFingerprints(certFamily(attest, "identityCerts", "validIdentityCerts", "identityCert"), now)
	if err != nil {
		return nil, err
	}
	claims.ValidUntil = expiry
	claims.ValidServerCerts, expiry, err = currentCertFingerprints(certFamily(attest, "serverCerts", "validServerCerts", "serverCert"), now)
	if err != nil {
		return nil, err
	}
	if !expiry.IsZero() && (claims.ValidUntil.IsZero() || expiry.Before(claims.ValidUntil)) {
		claims.ValidUntil = expiry
	}
	claims.MetadataHashes = extractMetadataHashes(attest["metadataHashes"])
	return claims, nil
}

func certFamily(attest map[string]any, current, legacy, singleton string) any {
	if value, ok := attest[current]; ok {
		return value
	}
	if value, ok := attest[legacy]; ok {
		return value
	}
	if value, ok := attest[singleton]; ok {
		return []any{value}
	}
	return nil
}

// currentCertFingerprints removes expired overlap certificates and returns the
// earliest remaining expiry. A token authorizing several certificates must
// expire before any of those certificates does, even when replacements remain.
func currentCertFingerprints(v any, now time.Time) ([]receipt.CertFingerprint, time.Time, error) {
	arr, ok := v.([]any)
	if !ok {
		return nil, time.Time{}, nil
	}
	type attestedCertificate struct {
		certType string
		expiry   time.Time
	}
	var out []receipt.CertFingerprint
	var earliest time.Time
	seen := make(map[string]attestedCertificate, len(arr))
	for _, el := range arr {
		m, ok := el.(map[string]any)
		if !ok {
			continue
		}
		fp, _ := m["fingerprint"].(string)
		ct, _ := m["type"].(string)
		if fp == "" {
			continue
		}
		var expiry time.Time
		if raw, ok := m["notAfter"]; ok {
			value, _ := raw.(string)
			var err error
			expiry, err = domain.ParseAttestedExpiry(value)
			if err != nil {
				return nil, time.Time{}, fmt.Errorf("invalid certificate notAfter: %w", err)
			}
		}
		if prior, ok := seen[fp]; ok {
			if prior.certType != ct || !prior.expiry.Equal(expiry) {
				return nil, time.Time{}, fmt.Errorf("conflicting attestations for certificate fingerprint %q", fp)
			}
			continue
		}
		// Remember expired entries too; a duplicate cannot restore their authority.
		seen[fp] = attestedCertificate{certType: ct, expiry: expiry}
		if !expiry.IsZero() {
			if !now.Before(expiry) {
				continue
			}
			if earliest.IsZero() || expiry.Before(earliest) {
				earliest = expiry
			}
		}
		out = append(out, receipt.CertFingerprint{Fingerprint: fp, CertType: ct})
	}
	return out, earliest, nil
}

// drillAttestations walks the standard envelope nesting
// (`payload → producer → event → attestations`) and returns the
// attestation map, or nil at any missing step. Each cast guards on
// the JSON-decoded `any` shape so a malformed envelope doesn't panic.
func drillAttestations(env map[string]any) map[string]any {
	payload, ok := env["payload"].(map[string]any)
	if !ok {
		return nil
	}
	producer, ok := payload["producer"].(map[string]any)
	if !ok {
		return nil
	}
	evt, ok := producer["event"].(map[string]any)
	if !ok {
		return nil
	}
	attest, _ := evt["attestations"].(map[string]any)
	return attest
}

// extractMetadataHashes turns {"MCP": "SHA256:..."} into a map.
// Returns nil for missing or non-map values so the CBOR encoder
// omits the field entirely (payload stays small).
func extractMetadataHashes(v any) map[string]string {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok && s != "" {
			out[k] = s
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

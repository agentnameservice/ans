package handler_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/agentnameservice/ans/internal/tl/event"
)

// TestV1VerifyACME_AdvancesStateNoTLEmit exercises the V1 behavior
// where ACME validation advances the domain state to PENDING_DNS but
// writes no TL leaf. V1's TL enum has no intermediate
// DOMAIN_VALIDATION type.
func TestV1VerifyACME_AdvancesStateNoTLEmit(t *testing.T) {
	t.Parallel()
	fx := newHandlerFixture(t)
	agentID, _ := fx.v1RegisterAgent(t, "alice", "agent.example.com", "1.0.0")

	// Snapshot outbox before verify-acme so we can diff afterwards.
	rowsBefore, err := fx.outbox.Ready(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	countBefore := len(rowsBefore)

	rec := fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/verify-acme", nil, fx.asOwner("alice"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
	}

	// State advanced to PENDING_DNS.
	detail := fx.request(t, http.MethodGet, "/v1/agents/"+agentID, nil, fx.asOwner("alice"))
	var d struct {
		AgentStatus string `json:"agentStatus"`
	}
	_ = json.Unmarshal(detail.Body.Bytes(), &d)
	if d.AgentStatus != "PENDING_DNS" {
		t.Errorf("agent status: got %q, want PENDING_DNS", d.AgentStatus)
	}

	// No new outbox rows — V1 verify-acme is a no-op on the TL.
	rowsAfter, err := fx.outbox.Ready(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rowsAfter) != countBefore {
		t.Errorf("V1 verify-acme should not add outbox rows: before=%d after=%d",
			countBefore, len(rowsAfter))
	}
}

// TestV1VerifyDNS_EmitsAgentRegistered is the V1 lifecycle's FIRST
// real TL emit. After DNS verify succeeds, V1 writes an
// AGENT_REGISTERED envelope stamped with schema_version=V3.
func TestV1VerifyDNS_EmitsAgentRegistered(t *testing.T) {
	t.Parallel()
	fx := newHandlerFixture(t)
	agentID, _ := fx.v1RegisterAgent(t, "alice", "agent.example.com", "1.0.0")

	// Walk through verify-acme first — required precondition for
	// verify-dns (PENDING_DNS state).
	ack := fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/verify-acme", nil, fx.asOwner("alice"))
	if ack.Code != http.StatusAccepted {
		t.Fatalf("verify-acme: %d %s", ack.Code, ack.Body)
	}

	rec := fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/verify-dns", nil, fx.asOwner("alice"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("verify-dns status=%d body=%s", rec.Code, rec.Body)
	}
	var resp struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("parse verify-dns: %v", err)
	}
	if resp.Status != "ACTIVE" {
		t.Errorf("status: got %q, want ACTIVE", resp.Status)
	}

	// AGENT_REGISTERED seals INLINE at the verify-dns ACTIVE transition
	// (seal-before-success), stamped schema_version=V3 — never handed to
	// the outbox WORKER. Earlier steps (register + verify-acme) must not
	// have sealed anything, because V1 emits only on terminal
	// transitions. Claim must return nothing: the only outbox row this
	// lifecycle writes is the pre-delivered feed row recorded at
	// activation (sent + logId at insert), which is invisible to Claim.
	var registered int
	for _, s := range fx.sealer.sealed() {
		if s.SchemaVersion != "V3" {
			t.Errorf("V1 agent sealed event schema_version=%q, want V3", s.SchemaVersion)
		}
		if s.EventType == "AGENT_REGISTERED" {
			registered++
		}
	}
	if registered != 1 {
		t.Errorf("V1 lifecycle must seal exactly one AGENT_REGISTERED leaf; got %d", registered)
	}
	rows, err := fx.outbox.Ready(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Errorf("activation seals inline; nothing must be claimable by the worker, got %d rows", len(rows))
	}
}

func TestV1VerifyDNS_EmitsFullAttestations(t *testing.T) {
	t.Parallel()
	fx := newHandlerFixture(t)
	agentID, _ := fx.v1RegisterAgent(t, "alice", "agent.example.com", "1.0.0")
	_ = fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/verify-acme", nil, fx.asOwner("alice"))
	if ack := fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/verify-dns", nil, fx.asOwner("alice")); ack.Code != http.StatusAccepted {
		t.Fatalf("verify-dns: %d %s", ack.Code, ack.Body)
	}

	var innerCanonical []byte
	for _, s := range fx.sealer.sealed() {
		if s.SchemaVersion == "V3" && s.EventType == "AGENT_REGISTERED" {
			innerCanonical = s.InnerCanonical
		}
	}
	if len(innerCanonical) == 0 {
		t.Fatal("no AGENT_REGISTERED sealed event found")
	}
	var inner event.Event
	if err := json.Unmarshal(innerCanonical, &inner); err != nil {
		t.Fatal(err)
	}
	if err := inner.ValidateV3(nil); err != nil {
		t.Fatal(err)
	}
	a := inner.Attestations
	if a.DomainValidation != "ACME-DNS-01" || len(a.IdentityCerts) != 1 || a.IdentityCerts[0].CertType != "X509-OV-CLIENT" {
		t.Fatalf("V1 management produced incomplete V3 evidence: %+v", a)
	}
	names := map[string]bool{}
	for _, r := range a.DNSRecordsProvisioned {
		names[r.Name] = true
	}
	if !names["_ans.agent.example.com"] || !names["_ans-badge.agent.example.com"] {
		t.Fatalf("missing V1 DNS records: %v", names)
	}
}

func TestV1Revoke_EmitsReasonWithoutAttestations(t *testing.T) {
	t.Parallel()
	fx := newHandlerFixture(t)
	agentID, _ := fx.v1RegisterAgent(t, "alice", "agent.example.com", "1.0.0")
	_ = fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/verify-acme", nil, fx.asOwner("alice"))
	_ = fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/verify-dns", nil, fx.asOwner("alice"))

	revBody, _ := json.Marshal(map[string]any{"reason": "KEY_COMPROMISE"})
	rec := fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/revoke",
		bytes.NewReader(revBody), fx.asOwner("alice"))
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d %s", rec.Code, rec.Body)
	}

	rows, err := fx.outbox.Ready(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var payloadJSON []byte
	for _, row := range rows {
		if row.AgentID == agentID && row.EventType == "AGENT_REVOKED" {
			payloadJSON = row.PayloadJSON
		}
	}
	if len(payloadJSON) == 0 {
		t.Fatal("no AGENT_REVOKED outbox row found")
	}
	var payload struct {
		InnerEventCanonical json.RawMessage `json:"innerEventCanonical"`
	}
	_ = json.Unmarshal(payloadJSON, &payload)
	var inner struct {
		EventType            string          `json:"eventType"`
		RevocationReasonCode string          `json:"revocationReasonCode"`
		RevokedAt            string          `json:"revokedAt"`
		Attestations         json.RawMessage `json:"attestations"`
	}
	if err := json.Unmarshal(payload.InnerEventCanonical, &inner); err != nil {
		t.Fatalf("unmarshal inner: %v", err)
	}

	if inner.EventType != "AGENT_REVOKED" {
		t.Errorf("eventType: got %q, want AGENT_REVOKED", inner.EventType)
	}
	if inner.RevocationReasonCode != "KEY_COMPROMISE" {
		t.Errorf("revocationReasonCode: got %q, want KEY_COMPROMISE", inner.RevocationReasonCode)
	}
	if inner.RevokedAt == "" {
		t.Error("revokedAt must be set")
	}
	if len(inner.Attestations) > 0 {
		t.Fatal("V3 revocation must not issue replacement credential evidence")
	}
}

// TestV1Revoke_EmitsAgentRevoked drives the revocation flow and pins
// both the HTTP response shape (AgentRevocationResponse byte-for-byte
// parity) and the outbox emission (AGENT_REVOKED event stamped V3).
func TestV1Revoke_EmitsAgentRevoked(t *testing.T) {
	t.Parallel()
	fx := newHandlerFixture(t)
	agentID, _ := fx.v1RegisterAgent(t, "alice", "agent.example.com", "1.0.0")

	// Agent must be ACTIVE to revoke — drive through the lifecycle.
	_ = fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/verify-acme", nil, fx.asOwner("alice"))
	ack := fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/verify-dns", nil, fx.asOwner("alice"))
	if ack.Code != http.StatusAccepted {
		t.Fatalf("verify-dns: %d %s", ack.Code, ack.Body)
	}

	revBody, _ := json.Marshal(map[string]any{
		"reason":   "KEY_COMPROMISE",
		"comments": "rotating compromised key",
	})
	rec := fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/revoke",
		bytes.NewReader(revBody), fx.asOwner("alice"))
	if rec.Code != http.StatusOK {
		t.Fatalf("revoke status=%d body=%s", rec.Code, rec.Body)
	}

	var resp struct {
		AgentID   string `json:"agentId"`
		Status    string `json:"status"`
		Reason    string `json:"reason"`
		RevokedAt string `json:"revokedAt"`
		Links     []struct {
			Rel  string `json:"rel"`
			Href string `json:"href"`
		} `json:"links"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("parse revoke: %v", err)
	}
	if resp.AgentID != agentID {
		t.Errorf("agentId: got %q want %q", resp.AgentID, agentID)
	}
	if resp.Status != "REVOKED" {
		t.Errorf("status: got %q want REVOKED", resp.Status)
	}
	if resp.Reason != "KEY_COMPROMISE" {
		t.Errorf("reason: got %q", resp.Reason)
	}
	if resp.RevokedAt == "" {
		t.Error("revokedAt missing")
	}
	if len(resp.Links) == 0 || !strings.Contains(resp.Links[0].Href, "/v1/agents/"+agentID) {
		t.Errorf("self link must be on /v1/, got %+v", resp.Links)
	}

	// Outbox: AGENT_REVOKED V1 envelope present.
	rows, err := fx.outbox.Ready(context.Background(), 100)
	if err != nil {
		t.Fatal(err)
	}
	var foundRevoked bool
	for _, row := range rows {
		if row.AgentID != agentID {
			continue
		}
		if row.EventType == "AGENT_REVOKED" {
			foundRevoked = true
			if row.SchemaVersion != "V3" {
				t.Errorf("revoked row schema_version=%q, want V3", row.SchemaVersion)
			}
		}
	}
	if !foundRevoked {
		t.Error("outbox missing AGENT_REVOKED row after V1 revoke")
	}
}

// TestV1Revoke_MissingReason_422 confirms the handler enforces the
// required `reason` field per reference spec.
func TestV1Revoke_MissingReason_422(t *testing.T) {
	t.Parallel()
	fx := newHandlerFixture(t)
	agentID, _ := fx.v1RegisterAgent(t, "alice", "agent.example.com", "1.0.0")

	rec := fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/revoke",
		bytes.NewReader([]byte(`{}`)), fx.asOwner("alice"))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("want 422, got %d body=%s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "MISSING_REASON") {
		t.Errorf("expected MISSING_REASON code, got %s", rec.Body)
	}
}

func TestV1Revoke_CommentsTooLong_422(t *testing.T) {
	t.Parallel()
	fx := newHandlerFixture(t)
	agentID, _ := fx.v1RegisterAgent(t, "alice", "agent.example.com", "1.0.0")
	revBody, _ := json.Marshal(map[string]any{
		"reason":   "KEY_COMPROMISE",
		"comments": strings.Repeat("a", 201),
	})
	rec := fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/revoke",
		bytes.NewReader(revBody), fx.asOwner("alice"))
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("want 422, got %d body=%s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "COMMENTS_TOO_LONG") {
		t.Errorf("expected COMMENTS_TOO_LONG code, got %s", rec.Body)
	}
}

// TestV1Revoke_NotOwned_403 confirms WriteOwnership 403 on
// not-owned revoke attempts (as opposed to read routes which 404).
func TestV1Revoke_NotOwned_403(t *testing.T) {
	t.Parallel()
	fx := newHandlerFixture(t)
	agentID, _ := fx.v1RegisterAgent(t, "alice", "agent.example.com", "1.0.0")

	revBody, _ := json.Marshal(map[string]string{"reason": "KEY_COMPROMISE"})
	rec := fx.request(t, http.MethodPost, "/v1/agents/"+agentID+"/revoke",
		bytes.NewReader(revBody), fx.asOwner("bob"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("want 403, got %d body=%s", rec.Code, rec.Body)
	}
}

func assertV1RenewalLane(t *testing.T, fx *handlerFixture) {
	t.Helper()
	rows, err := fx.outbox.Ready(t.Context(), 100)
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected one renewal event: %v %v", rows, err)
	}
	if rows[0].SchemaVersion != "V3" || rows[0].EventType != "AGENT_RENEWED" {
		t.Fatalf("V1 handler used wrong lane: %+v", rows[0])
	}
}

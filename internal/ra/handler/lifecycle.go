package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog"

	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/port"
	"github.com/agentnameservice/ans/internal/ra/service"
)

// LifecycleHandler groups the non-register routes: list/detail/certs
// (reads) and verify-acme/verify-dns/revoke (writes). All agent-scoped
// routes assume the ownership middleware has already run.
type LifecycleHandler struct {
	responder
	svc *service.RegistrationService
	// identities, when set, decorates agent detail responses with the
	// computed identities[] view (design §5.4) — the verified
	// identities currently linked to the agent. Optional so the
	// agent surface has zero hard dependency on the identity feature.
	identities *service.IdentityService
}

// NewLifecycleHandler constructs a LifecycleHandler.
func NewLifecycleHandler(svc *service.RegistrationService, logger zerolog.Logger) *LifecycleHandler {
	return &LifecycleHandler{responder: newResponder(logger), svc: svc}
}

// WithIdentityViews attaches the identity service used to compute the
// additive identities[] field on agent detail responses.
func (h *LifecycleHandler) WithIdentityViews(identities *service.IdentityService) *LifecycleHandler {
	h.identities = identities
	return h
}

// ----- GET /v2/ans/agents -----

// List handles GET /v2/ans/agents. Ownership-scoped to the caller;
// default status filter is [ACTIVE] per spec.
func (h *LifecycleHandler) List(w http.ResponseWriter, r *http.Request) {
	id, ok := identityFromRequest(r)
	if !ok {
		h.writeError(w, domain.NewUnauthorizedError("NO_IDENTITY", "authentication required"))
		return
	}

	q := r.URL.Query()
	filter := port.ListFilter{
		AgentHost: q.Get("agentHost"),
		Cursor:    q.Get("cursor"),
	}

	// Status filter: multiple values allowed; `ALL` = no filter.
	// Default is ACTIVE (spec §AgentLifecycleStatusFilter).
	if statuses, ok := q["status"]; ok && len(statuses) > 0 {
		for _, s := range statuses {
			if s == "ALL" {
				filter.Statuses = nil
				break
			}
			switch domain.RegistrationStatus(s) {
			case domain.StatusPendingDNS, domain.StatusActive, domain.StatusDeprecated, domain.StatusRevoked:
				filter.Statuses = append(filter.Statuses, domain.RegistrationStatus(s))
			default:
				WriteError(w, domain.NewValidationError("INVALID_STATUS",
					"status must be one of PENDING_DNS, ACTIVE, DEPRECATED, REVOKED, ALL"))
				return
			}
		}
	} else {
		filter.Statuses = []domain.RegistrationStatus{domain.StatusActive}
	}

	// Limit: 1..100, default 20.
	if lv := q.Get("limit"); lv != "" {
		n, err := strconv.Atoi(lv)
		if err != nil || n < 1 || n > 100 {
			h.writeError(w, domain.NewValidationError(
				"INVALID_LIMIT", "limit must be between 1 and 100",
			))
			return
		}
		filter.Limit = n
	} else {
		filter.Limit = 20
	}

	res, err := h.svc.List(r.Context(), id.Subject, filter)
	if err != nil {
		h.writeError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, mapListResponse(res))
}

// ----- GET /v2/ans/agents/{agentId} -----

// Detail handles GET /v2/ans/agents/{agentId}. Ownership verified by
// middleware; the agent is attached to the context but we re-fetch
// (incl. endpoints) through the service so the response carries
// every field the V2 AgentDetails schema requires.
func (h *LifecycleHandler) Detail(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	res, err := h.svc.GetByAgentID(r.Context(), agentID)
	if err != nil {
		h.writeError(w, err)
		return
	}
	details := mapAgentDetails(res, r, h.svc)
	details.DomainValidation = res.DomainValidation
	if h.identities != nil {
		linked, lerr := h.identities.LinkedIdentitiesForAgent(r.Context(), agentID)
		if lerr != nil {
			WriteError(w, lerr)
			return
		}
		details.Identities = mapLinkedIdentities(linked)
	}
	WriteJSON(w, http.StatusOK, details)
}

// ----- GET /v2/ans/agents/{agentId}/certificates/identity -----

// GetIdentityCerts handles GET .../certificates/identity.
func (h *LifecycleHandler) GetIdentityCerts(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	certs, err := h.svc.IdentityCertificates(r.Context(), agentID)
	if err != nil {
		h.writeError(w, err)
		return
	}
	out := make([]certificateResponse, 0, len(certs))
	for _, c := range certs {
		out = append(out, mapCertificate(c))
	}
	WriteJSON(w, http.StatusOK, out)
}

// ----- GET /v2/ans/agents/{agentId}/certificates/server -----

// GetServerCerts handles GET .../certificates/server. Returns every
// server certificate (BYOC + CA-issued once Stage 5c's server CSR
// flow lands). Matches the reference RA's
// `CertificateOperationsHandler.getAgentServerCertificateByAgentId`.
func (h *LifecycleHandler) GetServerCerts(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	certs, err := h.svc.ServerCertificates(r.Context(), agentID)
	if err != nil {
		h.writeError(w, err)
		return
	}
	out := make([]certificateResponse, 0, len(certs))
	for _, c := range certs {
		out = append(out, mapCertificate(c))
	}
	WriteJSON(w, http.StatusOK, out)
}

// ----- POST /v2/ans/agents/{agentId}/certificates/identity -----

// SubmitIdentityCertificate accepts one private issuance request or one imported leaf.
func (h *LifecycleHandler) SubmitIdentityCertificate(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
	var req struct {
		CSR   string `json:"csrPEM"`
		Leaf  string `json:"identityCertificatePEM"`
		Chain string `json:"identityCertificateChainPEM"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, domain.NewValidationError("BAD_JSON", "invalid JSON body: "+err.Error()))
		return
	}
	if (req.CSR == "") == (req.Leaf == "") || req.Leaf == "" && req.Chain != "" {
		h.writeError(w, domain.NewValidationError("INVALID_IDENTITY_CERT_INPUT", "supply exactly one of csrPEM or identityCertificatePEM and a chain only with a leaf"))
		return
	}
	if req.Leaf != "" {
		fp, err := h.svc.ImportIdentityCertificate(r.Context(), agentID, req.Leaf, req.Chain)
		if err != nil {
			h.writeError(w, err)
			return
		}
		WriteJSON(w, http.StatusAccepted, map[string]string{"fingerprint": fp})
		return
	}
	id, err := h.svc.SubmitIdentityCSR(r.Context(), agentID, req.CSR)
	if err != nil {
		h.writeError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, csrSubmissionResponse{CsrID: id, Message: "Identity CSR accepted for processing"})
}

func (h *LifecycleHandler) SubmitServerCSR(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
	var req csrSubmissionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, domain.NewValidationError("BAD_JSON", "invalid JSON body: "+err.Error()))
		return
	}
	if req.CsrPEM == "" {
		h.writeError(w, domain.NewValidationError("MISSING_CSR_PEM", "csrPEM is required"))
		return
	}
	id, err := h.svc.SubmitServerCSR(r.Context(), chi.URLParam(r, "agentId"), req.CsrPEM)
	if err != nil {
		h.writeError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, csrSubmissionResponse{CsrID: id, Message: "Server CSR accepted for processing"})
}

func (h *LifecycleHandler) RetireCertificate(role domain.CertificateType) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := h.svc.RetireCertificate(r.Context(), chi.URLParam(r, "agentId"), role, chi.URLParam(r, "fingerprint"))
		if err != nil {
			h.writeError(w, err)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}
}

// ----- GET /v2/ans/agents/{agentId}/csrs/{csrId}/status -----

// GetCSRStatus handles GET .../csrs/{csrId}/status. Returns the
// V2 `CsrStatusResponse` with {csrId, type, status, submittedAt,
// updatedAt, failureReason}. 404 if the CSR doesn't exist or isn't
// scoped to this agent — matching the reference's ownership check.
func (h *LifecycleHandler) GetCSRStatus(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	csrID := chi.URLParam(r, "csrId")
	csr, err := h.svc.GetCSRStatus(r.Context(), agentID, csrID)
	if err != nil {
		h.writeError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, mapCSRStatus(csr))
}

// ----- POST /v2/ans/agents/{agentId}/certificates/server/renewal -----

// SubmitServerCertRenewal handles POST .../certificates/server/renewal.
// Body is a `ServerCertificateRenewalRequest` with exactly one of
// serverCsrPEM / serverCertificatePEM. Returns 202 on success with
// `RenewalSubmissionResponse`. Matches reference
// `CertificateRenewalOperationsHandler.submitServerCertificateRenewal`.
func (h *LifecycleHandler) SubmitServerCertRenewal(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	r.Body = http.MaxBytesReader(w, r.Body, 256*1024) // CSR+chain can be several KB
	var req serverCertRenewalRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, domain.NewValidationError("BAD_JSON", "invalid JSON body: "+err.Error()))
		return
	}
	res, err := h.svc.SubmitServerCertRenewal(r.Context(), agentID, service.SubmitRenewalInput{
		ServerCsrPEM:              req.ServerCsrPEM,
		ServerCertificatePEM:      req.ServerCertificatePEM,
		ServerCertificateChainPEM: req.ServerCertificateChainPEM,
	})
	if err != nil {
		h.writeError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, mapRenewalSubmission(agentID, res))
}

// ----- GET /v2/ans/agents/{agentId}/certificates/server/renewal -----

// GetServerCertRenewal handles GET .../certificates/server/renewal.
// Returns 200 with `RenewalStatusResponse` or 404 if no renewal
// exists. Status is derived from the renewal's fields via
// determineRenewalStatus — matching the reference RA's handler.
func (h *LifecycleHandler) GetServerCertRenewal(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	ren, err := h.svc.GetServerCertRenewal(r.Context(), agentID)
	if err != nil {
		h.writeError(w, err)
		return
	}
	WriteJSON(w, http.StatusOK, mapRenewalStatus(agentID, ren))
}

// ----- DELETE /v2/ans/agents/{agentId}/certificates/server/renewal -----

// CancelServerCertRenewal handles DELETE .../certificates/server/renewal.
// Returns 204 on success, 404 if no renewal exists, 422 if the
// renewal already completed. Matches the reference RA's handler.
func (h *LifecycleHandler) CancelServerCertRenewal(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	if err := h.svc.CancelServerCertRenewal(r.Context(), agentID); err != nil {
		h.writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ----- POST /v2/ans/agents/{agentId}/certificates/server/renewal/verify-acme -----

// VerifyRenewalACME handles POST .../certificates/server/renewal/verify-acme.
// For BYOC renewals verification completes synchronously and we
// return 200; for CSR renewals the issuance is async and we return
// 202 — matching the reference RA's handler.
func (h *LifecycleHandler) VerifyRenewalACME(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	res, err := h.svc.VerifyRenewalACME(r.Context(), agentID)
	if err != nil {
		h.writeError(w, err)
		return
	}
	status := http.StatusAccepted
	if res.Sync {
		status = http.StatusOK
	}
	WriteJSON(w, status, mapRenewalVerification(agentID, res))
}

// StartDomainValidation provides a challenge without starting an issuance order.
func (h *LifecycleHandler) StartDomainValidation(w http.ResponseWriter, r *http.Request) {
	id, ok := identityFromRequest(r)
	if !ok {
		h.writeError(w, domain.NewUnauthorizedError("NO_IDENTITY", "authentication required"))
		return
	}
	var req struct {
		Domain string               `json:"domain"`
		Method domain.ChallengeType `json:"method"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil && err != io.EOF {
		h.writeError(w, domain.NewValidationError("BAD_JSON", "invalid domain validation request"))
		return
	}
	v, err := h.svc.StartDomainValidation(r.Context(), id.Subject, chi.URLParam(r, "agentId"), req.Domain, req.Method)
	if err != nil {
		h.writeError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, struct {
		ValidationID string       `json:"validationId"`
		Domain       string       `json:"domain"`
		Challenge    challengeDTO `json:"challenge"`
	}{v.ID, v.Domain, mapChallenge(v.Challenge, v.Domain, v.ExpiresAt)})
}

// VerifyACME completes either a standalone challenge or the registration order.
func (h *LifecycleHandler) VerifyACME(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	var req struct {
		ValidationID string `json:"validationId"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != io.EOF {
		if err != nil || req.ValidationID == "" {
			h.writeError(w, domain.NewValidationError("INVALID_VALIDATION", "expected a validationId or no body"))
			return
		}
		id, ok := identityFromRequest(r)
		if !ok {
			h.writeError(w, domain.NewUnauthorizedError("NO_IDENTITY", "authentication required"))
			return
		}
		proof, err := h.svc.CompleteDomainValidation(r.Context(), id.Subject, agentID, req.ValidationID)
		if err != nil {
			h.writeError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, proof)
		return
	}
	res, err := h.svc.VerifyACME(r.Context(), agentID)
	if err != nil {
		h.writeError(w, err)
		return
	}
	WriteJSON(w, http.StatusAccepted, agentStatus{
		Status:         string(res.Registration.Status),
		Phase:          phaseFor(res.Registration),
		CompletedSteps: completedStepsFor(res.Registration),
		PendingSteps:   pendingStepsFor(res.Registration),
		CreatedAt:      res.Registration.Details.RegistrationTimestamp.Format("2006-01-02T15:04:05Z07:00"),
		UpdatedAt:      res.Now.Format("2006-01-02T15:04:05Z07:00"),
		ExpiresAt:      rfc3339Zero(res.Registration.CertOrder.ExpiresAt),
	})
}

// ----- POST /v2/ans/agents/{agentId}/verify-dns -----

// VerifyDNS handles POST .../verify-dns.
func (h *LifecycleHandler) VerifyDNS(w http.ResponseWriter, r *http.Request) {
	agentID := chi.URLParam(r, "agentId")
	res, err := h.svc.VerifyDNS(r.Context(), agentID)
	if err != nil {
		h.writeError(w, err)
		return
	}

	// DNS mismatches come back as a non-empty list on a happy-path
	// return; translate to 422 DnsVerificationError.
	if len(res.DNSMismatches) > 0 {
		WriteJSON(w, http.StatusUnprocessableEntity, dnsVerificationError{
			Status:           "ERROR",
			MissingRecords:   dnsMissingFrom(res.DNSMismatches),
			IncorrectRecords: dnsIncorrectFrom(res.DNSMismatches),
		})
		return
	}

	WriteJSON(w, http.StatusAccepted, agentStatus{
		Status:         string(res.Registration.Status),
		Phase:          phaseFor(res.Registration),
		CompletedSteps: completedStepsFor(res.Registration),
		PendingSteps:   pendingStepsFor(res.Registration),
		CreatedAt:      res.Registration.Details.RegistrationTimestamp.Format("2006-01-02T15:04:05Z07:00"),
		UpdatedAt:      res.Now.Format("2006-01-02T15:04:05Z07:00"),
		ExpiresAt:      rfc3339Zero(res.Registration.CertOrder.ExpiresAt),
	})
}

// ----- POST /v2/ans/agents/{agentId}/revoke -----

// Revoke handles POST .../revoke.
func (h *LifecycleHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16) // 64 KiB

	var req revocationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.writeError(w, domain.NewValidationError("BAD_JSON", "invalid request body: "+err.Error()))
		return
	}

	if req.Reason == "" {
		h.writeError(w, domain.NewValidationError("MISSING_REASON", "reason is required"))
		return
	}

	if len(req.Comments) > maxCommentsLength {
		WriteError(w, domain.NewValidationError("COMMENTS_TOO_LONG",
			fmt.Sprintf("comments exceeds %d characters", maxCommentsLength)))
		return
	}

	agentID := chi.URLParam(r, "agentId")
	res, err := h.svc.Revoke(r.Context(), agentID, service.RevokeInput{
		Reason:   domain.RevocationReason(req.Reason),
		Comments: req.Comments,
	})
	if err != nil {
		h.writeError(w, err)
		return
	}

	resp := revocationResponse{
		AgentID:   res.Registration.AgentID,
		AnsName:   res.Registration.AnsName.String(),
		Status:    string(res.Registration.Status),
		RevokedAt: res.RevokedAt.Format("2006-01-02T15:04:05Z07:00"),
		Reason:    req.Reason,
		Links: []linkDTO{
			{Rel: "self", Href: agentURL(r, res.Registration.AgentID)},
		},
	}
	for _, dr := range res.DNSRecordsToRemove {
		resp.DNSRecordsToRemove = append(resp.DNSRecordsToRemove, dnsRecordDTO{
			Name:     dr.Name,
			Type:     string(dr.Type),
			Value:    dr.Value,
			Purpose:  string(dr.Purpose),
			Required: dr.Required,
			TTL:      dr.TTL,
		})
	}
	WriteJSON(w, http.StatusOK, resp)
}

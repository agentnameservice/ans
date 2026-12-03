package handler

// Direct unit tests for the problem-mapper helpers in handler.go.
// statusForCause and titleForCause both contain a five-case switch
// that the integration tests hit only on the validation branch
// (the others require the service layer to surface the matching
// domain.Err* sentinel). Pinning every case here lets a future
// refactor reorder the switch without dropping a status code.

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"github.com/agentnameservice/ans/internal/domain"
)

func TestStatusForCause_AllArms(t *testing.T) {
	cases := map[error]int{
		domain.ErrValidation:        http.StatusUnprocessableEntity,
		domain.ErrNotFound:          http.StatusNotFound,
		domain.ErrConflict:          http.StatusConflict,
		domain.ErrInvalidState:      http.StatusConflict,
		domain.ErrUnauthorized:      http.StatusForbidden,
		errors.New("anything else"): http.StatusInternalServerError,
	}
	for cause, want := range cases {
		if got := statusForCause(cause); got != want {
			t.Errorf("statusForCause(%v): got %d want %d", cause, got, want)
		}
	}
}

func TestTitleForCause_AllArms(t *testing.T) {
	cases := map[error]string{
		domain.ErrValidation:   "Validation Failed",
		domain.ErrNotFound:     "Not Found",
		domain.ErrConflict:     "Conflict",
		domain.ErrInvalidState: "Invalid State",
		domain.ErrUnauthorized: "Forbidden",
		errors.New("anything"): "Internal Server Error",
	}
	for cause, want := range cases {
		if got := titleForCause(cause); got != want {
			t.Errorf("titleForCause(%v): got %q want %q", cause, got, want)
		}
	}
}

// TestMapError_GenericDetailForNonDomainError covers the second arm
// of mapError: an unwrapped error that doesn't match the domain.Error
// type returns a generic Internal Server Error problem.
func TestMapError_GenericDetailForNonDomainError(t *testing.T) {
	p := mapError(errors.New("rogue error"))
	if p.Status != http.StatusInternalServerError {
		t.Errorf("status: got %d want %d", p.Status, http.StatusInternalServerError)
	}
	if p.Title != "Internal Server Error" {
		t.Errorf("title: got %q", p.Title)
	}
	if p.Detail != genericInternalDetail {
		t.Errorf("detail: got %q want %q", p.Detail, genericInternalDetail)
	}
}

// TestResponder_WriteError checks that a 5xx carries only the generic
// detail and that its cause is logged, while domain errors are not.
func TestResponder_WriteError(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantCode   int
		wantDetail string
		wantLog    bool
	}{
		{
			name:       "domain validation error: 422, not logged",
			err:        domain.NewValidationError("BAD", "bad input"),
			wantCode:   http.StatusUnprocessableEntity,
			wantDetail: "bad input",
		},
		{
			name:       "domain not-found: 404, not logged",
			err:        domain.NewNotFoundError("NF", "missing"),
			wantCode:   http.StatusNotFound,
			wantDetail: "missing",
		},
		{
			name:       "unexpected error: 500, generic detail, cause logged",
			err:        errors.New("status-token: sign: keymanager: ans-tl-attestation: kms sign: AccessDeniedException"),
			wantCode:   http.StatusInternalServerError,
			wantDetail: genericInternalDetail,
			wantLog:    true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			rec := httptest.NewRecorder()
			newResponder(zerolog.New(&logs)).writeError(rec, tc.err)

			if rec.Code != tc.wantCode {
				t.Errorf("status = %d, want %d", rec.Code, tc.wantCode)
			}
			var p problem
			if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
				t.Fatal(err)
			}
			if p.Detail != tc.wantDetail {
				t.Errorf("detail = %q, want %q", p.Detail, tc.wantDetail)
			}
			if got := logs.Len() > 0; got != tc.wantLog {
				t.Errorf("logged = %v, want %v (log: %q)", got, tc.wantLog, logs.String())
			}
			if tc.wantLog && !strings.Contains(logs.String(), tc.err.Error()) {
				t.Errorf("log missing cause %q: %q", tc.err, logs.String())
			}
		})
	}
}

// TestHandlers_WithLogger checks that both handler groups log through
// the logger they are given.
func TestHandlers_WithLogger(t *testing.T) {
	var logs bytes.Buffer
	logger := zerolog.New(&logs)
	for _, re := range []responder{
		NewHandlers(nil, nil, nil, nil, nil, nil, nil, nil).WithLogger(logger).responder,
		NewAdminHandlers(nil).WithLogger(logger).responder,
	} {
		logs.Reset()
		re.writeError(httptest.NewRecorder(), errors.New("boom"))
		if !strings.Contains(logs.String(), `"component":"tl-handler"`) {
			t.Errorf("log = %q, want the tl-handler component", logs.String())
		}
	}
}

// TestMapError_DomainErrorWiresThroughTitleStatus covers the first
// arm of mapError: a domain.Error wrapped error gets its title and
// status from the cause-mapping helpers, and its Code passes through.
func TestMapError_DomainErrorWiresThroughTitleStatus(t *testing.T) {
	in := domain.NewNotFoundError("AGENT_MISSING", "no such agent")
	p := mapError(in)
	if p.Status != http.StatusNotFound {
		t.Errorf("status: got %d want 404", p.Status)
	}
	if p.Title != "Not Found" {
		t.Errorf("title: got %q want Not Found", p.Title)
	}
	if p.Code != "AGENT_MISSING" {
		t.Errorf("code: got %q want AGENT_MISSING", p.Code)
	}
	if p.Detail != "no such agent" {
		t.Errorf("detail: got %q", p.Detail)
	}
}

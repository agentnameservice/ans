package service

import (
	"context"
	"errors"

	sqlitetl "github.com/agentnameservice/ans/internal/adapter/store/sqlitetl"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/tl/event"
)

func agentEventTransitionAllowed(previous, incoming string) bool {
	switch event.Type(previous) {
	case event.TypeAgentRegistered, event.TypeAgentRenewed, event.TypeAgentUpdated, event.TypeAgentDeprecated:
	default:
		return false
	}
	switch event.Type(incoming) {
	case event.TypeAgentRenewed, event.TypeAgentRevoked, event.TypeAgentUpdated:
		return true
	case event.TypeAgentDeprecated:
		return previous != string(event.TypeAgentDeprecated)
	default:
		return false
	}
}

// currentEvidence is shared by the badge and status token. Receipts and the
// audit trail continue to refer to actual leaves, including skipped renewals.
func (s *LogService) currentEvidence(ctx context.Context, id string) (*sqlitetl.EventRecord, error) {
	unlock, err := s.lockIndexedRead(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()
	rec, err := s.events.GetLatestByAgentID(ctx, id, 0)
	if err != nil {
		return nil, err
	}
	selected, _, err := s.eligibleSnapshot(ctx, rec)
	return selected, err
}

func (s *LogService) eligibleSnapshot(ctx context.Context, rec *sqlitetl.EventRecord) (*sqlitetl.EventRecord, *event.Attestations, error) {
	deprecated := rec.Deprecated
	for {
		if rec.EventType == string(event.TypeAgentRevoked) {
			return rec, nil, nil
		}
		raw, err := innerEventBytes([]byte(rec.RawEvent))
		if err != nil {
			return nil, nil, err
		}
		ev, err := event.DecodeAgentEvent(rec.SchemaVersion, raw)
		eligible := err == nil
		switch {
		case rec.SchemaVersion == event.SchemaVersionV3:
			// The log already checked the complete snapshot against its
			// predecessor, including retirements without a proof method.
		case rec.EventType == string(event.TypeAgentRenewed):
			eligible = eligible && ev.ValidateSnapshot(rec.SchemaVersion, nil) == nil &&
				(!rec.LegacyIdentity || len(ev.Attestations.IdentityCerts) > 0)
		case rec.EventType == string(event.TypeAgentDeprecated):
			eligible = eligible && ev.Attestations != nil && len(ev.Attestations.ServerCerts) > 0
		}
		if eligible {
			rec.Deprecated = deprecated
			return rec, ev.Attestations, nil
		}
		if rec.LeafIndex == 0 {
			break
		}
		rec, err = s.events.GetLatestByAgentID(ctx, rec.AgentID, rec.LeafIndex)
		if errors.Is(err, domain.ErrNotFound) {
			break
		}
		if err != nil {
			return nil, nil, err
		}
	}
	return nil, nil, domain.NewNotFoundError("NO_ELIGIBLE_SNAPSHOT", "no eligible certificate snapshot")
}

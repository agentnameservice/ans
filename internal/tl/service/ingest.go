package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/transparency-dev/tessera/api/layout"
	"github.com/transparency-dev/tessera/client"

	sqlitetl "github.com/agentnameservice/ans/internal/adapter/store/sqlitetl"
	anscrypto "github.com/agentnameservice/ans/internal/crypto"
	"github.com/agentnameservice/ans/internal/domain"
	"github.com/agentnameservice/ans/internal/tl/event"
	identityevent "github.com/agentnameservice/ans/internal/tl/event/identity"
	eventv1 "github.com/agentnameservice/ans/internal/tl/event/v1"
)

// RecoverIndex restores committed leaves before the executable serves reads or
// accepts writes. Append also runs recovery after any uncertain write failure.
const indexLockWeight int64 = 1 << 20

func (s *LogService) RecoverIndex(ctx context.Context) error {
	select {
	case s.writerGate <- struct{}{}:
		defer func() { <-s.writerGate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := s.indexGate.Acquire(ctx, indexLockWeight); err != nil {
		return err
	}
	defer s.indexGate.Release(indexLockWeight)
	s.indexReady = false
	if err := s.recoverIndex(ctx); err != nil {
		return err
	}
	s.indexReady = true
	return nil
}

// Healthy readers share the index fence. A failed/uncertain mirror is repaired
// only under exclusive ownership; no lock upgrade is attempted while reading.
func (s *LogService) lockIndexedRead(ctx context.Context) (func(), error) {
	for {
		if err := s.indexGate.Acquire(ctx, 1); err != nil {
			return nil, err
		}
		if s.indexReady {
			return func() { s.indexGate.Release(1) }, nil
		}
		s.indexGate.Release(1)
		if err := s.RecoverIndex(ctx); err != nil {
			return nil, fmt.Errorf("recover index before read: %w", err)
		}
	}
}

func (s *LogService) duplicateResult(ctx context.Context, rec *sqlitetl.EventRecord) (*AppendResult, error) {
	hash, err := rec.LeafHashBytes()
	if err != nil {
		return nil, err
	}
	return &AppendResult{
		LogID: rec.LogID, LeafIndex: rec.LeafIndex, LeafHash: hash,
		Duplicate: true, TreeSize: s.currentTreeSize(ctx, rec.LeafIndex),
	}, nil
}

// Admission runs under the writer gate after authenticated retry detection.
func (s *LogService) checkAgentState(ctx context.Context, env event.Signable, canonical []byte) error {
	if _, ok := env.(*identityevent.Envelope); ok {
		return nil
	}
	incoming, err := event.DecodeAgentEvent(env.Version(), canonical)
	if err != nil {
		return domain.NewValidationError("INVALID_EVENT", err.Error())
	}
	name, err := domain.ParseAnsName(env.AnsName())
	if err != nil || name.String() != env.AnsName() || incoming.Agent == nil ||
		name.FQDN() != strings.TrimSuffix(strings.ToLower(env.AgentFQDN()), ".") ||
		name.VersionString() != incoming.Agent.Version {
		return domain.NewValidationError("INVALID_EVENT", "agent host and version must match the canonical ANS name")
	}
	v3 := env.Version() == event.SchemaVersionV3
	if !v3 && (!name.HasVersion() || incoming.EventType == event.TypeAgentUpdated) {
		return domain.NewValidationError("INVALID_EVENT", "this registration requires V3")
	}
	if v3 && !name.HasVersion() {
		var raw struct {
			Agent struct {
				Version json.RawMessage `json:"version"`
			} `json:"agent"`
		}
		if err := json.Unmarshal(canonical, &raw); err != nil || raw.Agent.Version != nil {
			return domain.NewValidationError("INVALID_EVENT", "versionless registrations omit agent.version")
		}
	}

	previous, err := s.priorEvidence(ctx, incoming, name, v3)
	if err != nil {
		return err
	}
	if v3 {
		err = incoming.ValidateV3(previous)
	} else if incoming.EventType == event.TypeAgentRenewed {
		err = incoming.ValidateSnapshot(env.Version(), previous)
	}
	if err != nil {
		// Under the writer gate, the verified event is absent from the
		// recovered index and has failed admission before append.
		rejection := domain.NewValidationError("INVALID_EVENT", err.Error())
		rejection.Details = map[string]string{"unsealedEventHash": sqlitetl.ComputeEventHash(canonical)}
		return rejection
	}
	return nil
}

func (s *LogService) priorEvidence(ctx context.Context, incoming *event.Event, name domain.AnsName, v3 bool) (*event.Attestations, error) {
	rec, err := s.events.LatestAgentState(ctx, incoming.AnsName, incoming.AnsID)
	switch {
	case errors.Is(err, domain.ErrNotFound):
		if incoming.EventType != event.TypeAgentRegistered && (v3 || incoming.EventType == event.TypeAgentRenewed) {
			return nil, domain.NewConflictError("AGENT_STATE_CONFLICT", "registration has no activation")
		}
	case err != nil:
		return nil, err
	case rec.AgentID != incoming.AnsID:
		if name.HasVersion() || rec.EventType != string(event.TypeAgentRevoked) || incoming.EventType != event.TypeAgentRegistered {
			return nil, domain.NewConflictError("AGENT_STATE_CONFLICT", "ANS name belongs to another registration")
		}
	default:
		if err := checkTransition(rec, incoming, v3); err != nil {
			return nil, err
		}
		if incoming.EventType != event.TypeAgentRevoked {
			_, previous, err := s.eligibleSnapshot(ctx, rec)
			return previous, err
		}
	}
	return nil, nil //nolint:nilnil // First activation and terminal revocation require no preceding evidence.
}

func checkTransition(rec *sqlitetl.EventRecord, incoming *event.Event, v3 bool) error {
	if rec.AnsName != incoming.AnsName || !strings.EqualFold(strings.TrimSuffix(rec.AgentFQDN, "."), strings.TrimSuffix(incoming.Agent.Host, ".")) {
		return domain.NewConflictError("AGENT_STATE_CONFLICT", "an assigned registration cannot change its name or host")
	}
	if rec.SchemaVersion == event.SchemaVersionV3 && !v3 {
		return domain.NewConflictError("AGENT_STATE_CONFLICT", "registration already uses V3")
	}
	if !agentEventTransitionAllowed(rec.EventType, string(incoming.EventType)) ||
		(rec.Deprecated && incoming.EventType == event.TypeAgentDeprecated) {
		return domain.NewConflictError("AGENT_STATE_CONFLICT", "event duplicates or reverses an existing lifecycle state")
	}
	raw, err := innerEventBytes([]byte(rec.RawEvent))
	if err != nil {
		return err
	}
	var prior struct {
		RaID      string    `json:"raId"`
		Timestamp time.Time `json:"timestamp"`
	}
	if err := json.Unmarshal(raw, &prior); err != nil {
		return err
	}
	// V3 identifies an enrolled RA instance per event, not per stream.
	if !v3 && incoming.RaID != prior.RaID {
		return domain.NewConflictError("AGENT_STATE_CONFLICT", "legacy agent lifecycle belongs to a different producer")
	}
	at, err := time.Parse(time.RFC3339, incoming.Timestamp)
	if err != nil {
		return domain.NewValidationError("INVALID_EVENT", "invalid timestamp")
	}
	if incoming.EventType != event.TypeAgentRevoked && at.Before(prior.Timestamp) {
		return domain.NewConflictError("STALE_AGENT_EVENT", "event predates the current agent state")
	}
	return nil
}

func innerEventBytes(raw []byte) ([]byte, error) {
	var wrapper struct {
		Payload struct {
			Producer struct {
				Event json.RawMessage `json:"event"`
			} `json:"producer"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &wrapper); err != nil {
		return nil, err
	}
	return anscrypto.Canonicalize(wrapper.Payload.Producer.Event)
}

// recoverIndex repairs committed Tessera leaves missing from SQLite before
// accepting more writes. It includes unpublished but integrated leaves, so a
// restart or failed mirror INSERT cannot turn a retry into another append.
// It never regenerates a log ID, timestamp, signature, or canonical leaf.
func (s *LogService) recoverIndex(ctx context.Context) error {
	start := time.Now()
	s.logger.Info().Msg("recovering event index")
	restored, err := s.restoreMissingLeaves(ctx)
	if err != nil {
		s.logger.Error().Err(err).Uint64("restoredLeaves", restored).Dur("duration", time.Since(start)).Msg("event index recovery failed")
	} else {
		s.logger.Info().Uint64("restoredLeaves", restored).Dur("duration", time.Since(start)).Msg("event index recovered")
	}
	return err
}

// restoreMissingLeaves reports partial progress if recovery fails, without
// changing any stored leaf bytes or signing new evidence.
func (s *LogService) restoreMissingLeaves(ctx context.Context) (uint64, error) {
	var restored uint64
	next, err := s.events.FirstUnindexedLeaf(ctx)
	if err != nil {
		return restored, err
	}
	reader := s.log.Reader()
	size, err := reader.IntegratedSize(ctx)
	if err != nil {
		return restored, err
	}
	indexedSize, err := s.events.IndexedSize(ctx)
	if err != nil {
		return restored, err
	}
	s.logger.Info().Uint64("firstUnindexedLeaf", next).Uint64("indexedSize", indexedSize).Uint64("logSize", size).Msg("event index recovery bounds")
	if indexedSize > size {
		return restored, fmt.Errorf("index extends beyond the integrated log: index=%d log=%d", indexedSize, size)
	}
	for next < size {
		bundle, err := client.GetEntryBundle(ctx, reader.ReadEntryBundle, next/layout.EntryBundleWidth, size)
		if err != nil {
			return restored, err
		}
		offset := next % layout.EntryBundleWidth
		if offset >= uint64(len(bundle.Entries)) {
			return restored, fmt.Errorf("entry bundle does not contain leaf %d", next)
		}
		count := min(uint64(len(bundle.Entries))-offset, size-next)
		hashes, err := client.FetchLeafHashes(ctx, reader.ReadTile, next, count, size)
		if err != nil {
			return restored, err
		}
		hashOffset := uint64(0)
		for offset < uint64(len(bundle.Entries)) && next < size {
			if err := s.restoreIndexedLeaf(ctx, next, bundle.Entries[offset], hashes[hashOffset]); err != nil {
				return restored, fmt.Errorf("restore leaf %d: %w", next, err)
			}
			restored++
			next++
			offset++
			hashOffset++
		}
	}
	return restored, nil
}

func (s *LogService) restoreIndexedLeaf(ctx context.Context, index uint64, raw, tileHash []byte) error {
	hash := sha256.Sum256(append([]byte{0}, raw...))
	if !bytes.Equal(hash[:], tileHash) {
		return errors.New("entry bytes disagree with the Merkle tile")
	}
	if existing, err := s.events.GetEventByLeafIndex(ctx, index); err == nil {
		if existing.RawEvent != string(raw) {
			return errors.New("indexed bytes disagree with Tessera")
		}
		return nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	env, err := decodeStoredEnvelope(raw)
	if err != nil {
		return err
	}
	canonical, err := env.LeafBytes()
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, canonical) {
		return errors.New("stored leaf is not canonical")
	}
	inner, err := innerEventBytes(raw)
	if err != nil {
		return err
	}
	_, err = s.events.StoreEvent(ctx, index, hash, sqlitetl.ComputeEventHash(inner), env, raw)
	return err
}

func decodeStoredEnvelope(raw []byte) (event.Signable, error) {
	var header struct {
		SchemaVersion string `json:"schemaVersion"`
		Payload       struct {
			Producer struct {
				Event struct {
					EventType string `json:"eventType"`
				} `json:"event"`
			} `json:"producer"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &header); err != nil {
		return nil, err
	}
	var env event.Signable
	switch {
	case strings.HasPrefix(header.Payload.Producer.Event.EventType, "IDENTITY_"):
		env = &identityevent.Envelope{}
	case header.SchemaVersion == event.SchemaVersion || header.SchemaVersion == event.SchemaVersionV3:
		env = &event.Envelope{}
	case header.SchemaVersion == eventv1.SchemaVersion:
		env = &eventv1.Envelope{}
	default:
		return nil, fmt.Errorf("unsupported stored schema %q", header.SchemaVersion)
	}
	if err := json.Unmarshal(raw, env); err != nil {
		return nil, err
	}
	if e, ok := env.(*event.Envelope); ok && e.SchemaVersion == event.SchemaVersionV3 && e.Payload != nil && e.Payload.Producer != nil {
		inner, err := innerEventBytes(raw)
		if err != nil {
			return nil, err
		}
		e.Payload.Producer.SignedEvent = inner
	}
	if err := env.Validate(); err != nil {
		return nil, err
	}
	return env, nil
}

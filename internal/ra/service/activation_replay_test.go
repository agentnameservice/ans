package service_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/agentnameservice/ans/internal/domain"
)

type lostActivationAcknowledgement struct {
	bodies     [][]byte
	signatures []string
}

func (s *lostActivationAcknowledgement) SealAgentEvent(_ context.Context, _ string, body []byte, signature string) (string, error) {
	s.bodies = append(s.bodies, append([]byte(nil), body...))
	s.signatures = append(s.signatures, signature)
	if len(s.bodies) == 1 {
		return "", errors.New("acknowledgement lost after TL append")
	}
	return "original-log-id", nil
}

func TestActivationRetryReplaysPreparedSignatureAndBytes(t *testing.T) {
	fx := newRegFixture(t)
	sealer := &lostActivationAcknowledgement{}
	now := time.Now()
	svc := fx.svc.WithAgentSealer(sealer).WithClock(func() time.Time { return now })
	if _, err := svc.RegisterAgent(t.Context(), fx.req); err != nil {
		t.Fatal(err)
	}
	id := anyAgentID(t, fx, fx.req.AnsName)
	if _, err := svc.VerifyACME(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.VerifyDNS(t.Context(), id); err == nil {
		t.Fatal("lost acknowledgement activated agent")
	}
	reg, err := fx.agents.FindByAgentID(t.Context(), id)
	if err != nil || reg.Status != domain.StatusPendingDNS {
		t.Fatalf("activation did not remain pending: %v %v", reg, err)
	}
	now = now.Add(31 * 24 * time.Hour)
	if _, err := svc.VerifyDNS(t.Context(), id); err != nil {
		t.Fatal(err)
	}
	if len(sealer.bodies) != 2 || !bytes.Equal(sealer.bodies[0], sealer.bodies[1]) || sealer.signatures[0] != sealer.signatures[1] {
		t.Fatal("activation retry regenerated signed evidence")
	}
}

func TestAdoptionReplaysLegacyActivationOnOriginalRoute(t *testing.T) {
	for _, lane := range []string{"V1", "V2"} {
		t.Run(lane, func(t *testing.T) {
			fx := newRegFixture(t)
			id := driveToPendingDNS(t, fx)
			ctx := t.Context()
			raw := []byte(`{"ansId":"` + id + `","ansName":"` + fx.req.AnsName.String() + `","eventType":"AGENT_REGISTERED"}`)
			signed, err := json.Marshal(map[string]any{"innerEventCanonical": json.RawMessage(raw), "producerSignature": "original-signature"})
			require.NoError(t, err)
			_, _, err = fx.outboxStore.PrepareActivationSeal(ctx, id, lane, signed)
			require.NoError(t, err)
			invalidateProofs(t, fx)
			_, err = fx.svc.VerifyDNS(ctx, id)
			require.NoError(t, err)
			sealed := fx.sealer.sealed()
			require.Len(t, sealed, 1)
			require.Equal(t, lane, sealed[0].SchemaVersion)
			require.Equal(t, raw, sealed[0].InnerCanonical)
			require.Equal(t, "original-signature", sealed[0].ProducerSig)
		})
	}
}

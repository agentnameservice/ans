package identity

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
)

// validEvent returns a minimal valid event of the given type.
func validEvent(t Type) *Event {
	ev := &Event{
		EventType:  t,
		IdentityID: "01HXKQ00000000000000000000",
		Kind:       "did:web",
		Value:      "did:web:identity.acme-corp.com",
		Timestamp:  "2026-06-10T15:04:05Z",
	}
	switch {
	case t.isProof():
		ev.ProviderID = "PID-8294"
		ev.ProofMethod = "did-web-sig"
		ev.VerifiedAt = "2026-06-10T15:04:05Z"
		ev.Keys = []ProvenKey{{
			VerificationMethod: json.RawMessage(`{"id":"did:web:identity.acme-corp.com#key-1","type":"JsonWebKey2020","controller":"did:web:identity.acme-corp.com","publicKeyJwk":{"kty":"OKP","crv":"Ed25519","x":"abc"}}`),
			SignedProof:        "eyJhbGciOiJFZERTQSJ9.payload.sig",
		}}
	case t.isLink():
		ev.AnsIDs = []string{"550e8400-e29b-41d4-a716-446655440000"}
	case t == TypeIdentityRevoked:
		ev.RevokedAt = "2026-06-10T16:00:00Z"
	}
	return ev
}

func TestTypeIsValid(t *testing.T) {
	for _, tt := range []Type{
		TypeIdentityVerified, TypeIdentityUpdated, TypeIdentityRevoked,
		TypeIdentityLinked, TypeIdentityUnlinked,
	} {
		if !tt.IsValid() {
			t.Errorf("%s should be valid", tt)
		}
	}
	for _, tt := range []Type{"", "AGENT_REGISTERED", "IDENTITY_ADDED", "identity_verified"} {
		if tt.IsValid() {
			t.Errorf("%s should be invalid", tt)
		}
	}
}

func TestEventValidate_AllTypesHappyPath(t *testing.T) {
	for _, tt := range []Type{
		TypeIdentityVerified, TypeIdentityUpdated, TypeIdentityRevoked,
		TypeIdentityLinked, TypeIdentityUnlinked,
	} {
		if err := validEvent(tt).Validate(); err != nil {
			t.Errorf("%s: unexpected validation error: %v", tt, err)
		}
	}
}

func TestEventValidate_RequiredFieldMatrix(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Event)
		base    Type
		wantSub string
	}{
		{"nil event", nil, TypeIdentityVerified, "producer.event required"},
		{"bad type", func(e *Event) { e.EventType = "AGENT_REGISTERED" }, TypeIdentityVerified, "invalid eventType"},
		{"missing identityId", func(e *Event) { e.IdentityID = "" }, TypeIdentityVerified, "identityId required"},
		{"missing kind", func(e *Event) { e.Kind = "" }, TypeIdentityVerified, "kind required"},
		{"missing value", func(e *Event) { e.Value = "" }, TypeIdentityVerified, "value required"},
		{"missing timestamp", func(e *Event) { e.Timestamp = "" }, TypeIdentityVerified, "timestamp required"},
		{"bad timestamp", func(e *Event) { e.Timestamp = "yesterday" }, TypeIdentityVerified, "RFC3339"},
		{"verified without keys", func(e *Event) { e.Keys = nil }, TypeIdentityVerified, "requires non-empty keys"},
		{"updated without keys", func(e *Event) { e.Keys = nil }, TypeIdentityUpdated, "requires non-empty keys"},
		{"key missing verificationMethod", func(e *Event) { e.Keys[0].VerificationMethod = nil }, TypeIdentityVerified, "verificationMethod required"},
		{"verificationMethod without id", func(e *Event) { e.Keys[0].VerificationMethod = json.RawMessage(`{"type":"JsonWebKey2020"}`) }, TypeIdentityVerified, "must be an object with an id"},
		{"key missing signedProof", func(e *Event) { e.Keys[0].SignedProof = "" }, TypeIdentityVerified, "signedProof required"},
		{"verified without verifiedAt", func(e *Event) { e.VerifiedAt = "" }, TypeIdentityVerified, "requires verifiedAt"},
		{"verified without providerId", func(e *Event) { e.ProviderID = "" }, TypeIdentityVerified, "requires providerId"},
		{"revoked without revokedAt", func(e *Event) { e.RevokedAt = "" }, TypeIdentityRevoked, "requires revokedAt"},
		{"linked without ansIds", func(e *Event) { e.AnsIDs = nil }, TypeIdentityLinked, "requires non-empty ansIds"},
		{"unlinked without ansIds", func(e *Event) { e.AnsIDs = nil }, TypeIdentityUnlinked, "requires non-empty ansIds"},
		{"linked with empty ansId entry", func(e *Event) { e.AnsIDs = []string{"a", ""} }, TypeIdentityLinked, "ansIds[1] is empty"},
		{"proof with ansIds", func(e *Event) { e.AnsIDs = []string{"a"} }, TypeIdentityVerified, "ansIds forbidden"},
		{"revoked with ansIds", func(e *Event) { e.AnsIDs = []string{"a"} }, TypeIdentityRevoked, "ansIds forbidden"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ev *Event
			if tc.mutate != nil {
				ev = validEvent(tc.base)
				tc.mutate(ev)
			}
			err := ev.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

const ensMethod = `{"id":"ens:acme-corp.eth#owner","type":"EcdsaSecp256k1RecoveryMethod2020","controller":"ens:acme-corp.eth","blockchainAccountId":"eip155:1:0x6370eF2f4Db3611D657b90667De398a2Cc2a370C"}`

// ensEvent returns a minimal valid ens proof event: exactly one
// account-based key carrying proofEncoding and signingInput.
func ensEvent() *Event {
	ev := validEvent(TypeIdentityVerified)
	ev.Kind = "ens"
	ev.Value = "acme-corp.eth"
	ev.ProofMethod = "ens-account-sig"
	ev.Keys = []ProvenKey{{
		VerificationMethod: json.RawMessage(ensMethod),
		SignedProof:        "0xabcd",
		ProofEncoding:      "eip191",
		SigningInput:       "eyJpZGVudGlmaWVyIjoiYWNtZS1jb3JwLmV0aCJ9",
	}}
	return ev
}

// ensWith returns the valid ens event after mutate.
func ensWith(mutate func(*Event)) func() *Event {
	return func() *Event {
		e := ensEvent()
		mutate(e)
		return e
	}
}

// ensMethodWith returns the valid ens event with its verification
// method replaced.
func ensMethodWith(vm string) func() *Event {
	return ensWith(func(e *Event) { e.Keys[0].VerificationMethod = json.RawMessage(vm) })
}

func TestEventValidate_KeyShapeFollowsKind(t *testing.T) {
	for _, tc := range []struct {
		name string
		ev   func() *Event
	}{
		{"ens proof", ensEvent},
		{"ens rotation", ensWith(func(e *Event) { e.EventType = TypeIdentityUpdated; e.PreviousValue = "old-corp.eth" })},
		// An empty contract-account signature seals as "0x".
		{"ens with an empty (0x) signature", ensWith(func(e *Event) { e.Keys[0].SignedProof = "0x" })},
		{"ens eip712", ensWith(func(e *Event) { e.Keys[0].ProofEncoding = "eip712" })},
		// The schema does not require proofMethod; when absent nothing is checked.
		{"ens without proofMethod", ensWith(func(e *Event) { e.ProofMethod = "" })},
		{"ens revocation", func() *Event {
			e := validEvent(TypeIdentityRevoked)
			e.Kind, e.Value = "ens", "acme-corp.eth"
			return e
		}},
		{"ens link", func() *Event {
			e := validEvent(TypeIdentityLinked)
			e.Kind, e.Value = "ens", "acme-corp.eth"
			return e
		}},
		// A key on a non-proof ens event is held to the same key shape.
		{"ens link carrying a well-formed key", ensWith(func(e *Event) {
			e.EventType = TypeIdentityLinked
			e.AnsIDs = []string{"550e8400-e29b-41d4-a716-446655440000"}
		})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.ev().Validate(); err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
		})
	}

	for _, tc := range []struct {
		name    string
		ev      func() *Event
		wantSub string
	}{
		{"ens without proofEncoding", ensWith(func(e *Event) { e.Keys[0].ProofEncoding = "" }), "proofEncoding must be"},
		{"ens with an unknown proofEncoding", ensWith(func(e *Event) { e.Keys[0].ProofEncoding = "eip1271" }), "proofEncoding must be"},
		{"ens without signingInput", ensWith(func(e *Event) { e.Keys[0].SigningInput = "" }), "signingInput must be unpadded base64url"},
		{"ens with two keys", ensWith(func(e *Event) { e.Keys = append(e.Keys, e.Keys[0]) }), "seals exactly one key"},
		{"ens link with two keys", ensWith(func(e *Event) {
			e.EventType = TypeIdentityLinked
			e.AnsIDs = []string{"550e8400-e29b-41d4-a716-446655440000"}
			e.Keys = append(e.Keys, e.Keys[0])
		}), "at most one key"},
		{"ens link carrying a malformed key", ensWith(func(e *Event) {
			e.EventType = TypeIdentityLinked
			e.AnsIDs = []string{"550e8400-e29b-41d4-a716-446655440000"}
			e.Keys[0].ProofEncoding = "foo"
		}), "proofEncoding must be"},
		{"ens link carrying a non-object method", ensWith(func(e *Event) {
			e.EventType = TypeIdentityLinked
			e.AnsIDs = []string{"550e8400-e29b-41d4-a716-446655440000"}
			e.Keys[0].VerificationMethod = json.RawMessage(`"ens:acme-corp.eth#owner"`)
		}), "verificationMethod must be an object"},
		{"ens link carrying a method without id", ensWith(func(e *Event) {
			e.EventType = TypeIdentityLinked
			e.AnsIDs = []string{"550e8400-e29b-41d4-a716-446655440000"}
			e.Keys[0].VerificationMethod = json.RawMessage(`{"type":"EcdsaSecp256k1RecoveryMethod2020"}`)
		}), "verificationMethod.id must be a non-empty string"},
		{"ens with another kind's proofMethod", ensWith(func(e *Event) { e.ProofMethod = "did-web-sig" }), `proofMethod must be "ens-account-sig"`},
		{"ens revocation with another kind's proofMethod", func() *Event {
			e := validEvent(TypeIdentityRevoked)
			e.Kind, e.Value, e.ProofMethod = "ens", "acme-corp.eth", "lei-vlei-acdc"
			return e
		}, `proofMethod must be "ens-account-sig"`},

		// The verification method is exactly the four account members.
		{"ens method not an object", ensMethodWith(`"ens:acme-corp.eth#owner"`), "must be an object with an id"},
		{"ens method with only an id", ensMethodWith(`{"id":"ens:acme-corp.eth#owner"}`), "verificationMethod.controller must be a non-empty string"},
		{"ens method without type", ensMethodWith(`{"id":"a","controller":"b","blockchainAccountId":"eip155:1:0x6370eF2f4Db3611D657b90667De398a2Cc2a370C"}`), "verificationMethod.type must be a non-empty string"},
		{"ens method with a JWS type", ensMethodWith(`{"id":"a","type":"JsonWebKey2020","controller":"b","blockchainAccountId":"eip155:1:0x6370eF2f4Db3611D657b90667De398a2Cc2a370C"}`), "verificationMethod.type must be"},
		{"ens method with an empty controller", ensMethodWith(`{"id":"a","type":"EcdsaSecp256k1RecoveryMethod2020","controller":"","blockchainAccountId":"eip155:1:0x6370eF2f4Db3611D657b90667De398a2Cc2a370C"}`), "verificationMethod.controller must be a non-empty string"},
		{"ens method with a non-string controller", ensMethodWith(`{"id":"a","type":"EcdsaSecp256k1RecoveryMethod2020","controller":7,"blockchainAccountId":"eip155:1:0x6370eF2f4Db3611D657b90667De398a2Cc2a370C"}`), "verificationMethod.controller must be a non-empty string"},
		{"ens method without an account", ensMethodWith(`{"id":"a","type":"EcdsaSecp256k1RecoveryMethod2020","controller":"b"}`), "verificationMethod.blockchainAccountId must be a non-empty string"},
		{"ens method with a null account", ensMethodWith(`{"id":"a","type":"EcdsaSecp256k1RecoveryMethod2020","controller":"b","blockchainAccountId":null}`), "verificationMethod.blockchainAccountId must be a non-empty string"},
		{"ens account on chain 0", ensMethodWith(`{"id":"a","type":"EcdsaSecp256k1RecoveryMethod2020","controller":"b","blockchainAccountId":"eip155:0:0x6370eF2f4Db3611D657b90667De398a2Cc2a370C"}`), "CAIP-10 eip155 account"},
		{"ens account with a short address", ensMethodWith(`{"id":"a","type":"EcdsaSecp256k1RecoveryMethod2020","controller":"b","blockchainAccountId":"eip155:1:0x6370eF2f"}`), "CAIP-10 eip155 account"},
		{"ens account in another namespace", ensMethodWith(`{"id":"a","type":"EcdsaSecp256k1RecoveryMethod2020","controller":"b","blockchainAccountId":"solana:1:0x6370eF2f4Db3611D657b90667De398a2Cc2a370C"}`), "CAIP-10 eip155 account"},
		{"ens account with a trailing newline", ensMethodWith(`{"id":"a","type":"EcdsaSecp256k1RecoveryMethod2020","controller":"b","blockchainAccountId":"eip155:1:0x6370eF2f4Db3611D657b90667De398a2Cc2a370C\n"}`), "CAIP-10 eip155 account"},
		{"ens method with key material", ensMethodWith(`{"id":"a","type":"EcdsaSecp256k1RecoveryMethod2020","controller":"b","blockchainAccountId":"eip155:1:0x6370eF2f4Db3611D657b90667De398a2Cc2a370C","publicKeyJwk":{"kty":"EC"}}`), "members other than"},

		// signedProof is lowercase 0x-hex of whole bytes.
		{"ens signedProof without 0x", ensWith(func(e *Event) { e.Keys[0].SignedProof = "abcd" }), "signedProof must be lowercase 0x-hex"},
		{"ens signedProof uppercase", ensWith(func(e *Event) { e.Keys[0].SignedProof = "0xABCD" }), "signedProof must be lowercase 0x-hex"},
		{"ens signedProof odd length", ensWith(func(e *Event) { e.Keys[0].SignedProof = "0xabc" }), "signedProof must be lowercase 0x-hex"},
		{"ens signedProof a JWS", ensWith(func(e *Event) { e.Keys[0].SignedProof = "eyJhbGciOiJFZERTQSJ9.payload.sig" }), "signedProof must be lowercase 0x-hex"},
		{"ens signedProof with a trailing newline", ensWith(func(e *Event) { e.Keys[0].SignedProof = "0xabcd\n" }), "signedProof must be lowercase 0x-hex"},

		// signingInput is lexically unpadded base64url.
		{"ens signingInput padded", ensWith(func(e *Event) { e.Keys[0].SigningInput += "=" }), "signingInput must be unpadded base64url"},
		{"ens signingInput with a trailing newline", ensWith(func(e *Event) { e.Keys[0].SigningInput += "\n" }), "signingInput must be unpadded base64url"},
		{"ens signingInput standard alphabet", ensWith(func(e *Event) { e.Keys[0].SigningInput = "ab+/" }), "signingInput must be unpadded base64url"},

		{"did:web with proofEncoding", func() *Event {
			e := validEvent(TypeIdentityVerified)
			e.Keys[0].ProofEncoding = "eip191"
			return e
		}, "proofEncoding is only sealed for ens"},
		{"did:web with signingInput", func() *Event {
			e := validEvent(TypeIdentityUpdated)
			e.Keys[0].SigningInput = "abc"
			return e
		}, "signingInput is only sealed for ens"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.ev().Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

// TestEventValidate_OtherKindsUnchanged pins that the ens checks do not
// reach other kinds: a non-ens event may still carry any proofMethod, a
// non-proof key, and a verification method of any shape.
func TestEventValidate_OtherKindsUnchanged(t *testing.T) {
	lei := validEvent(TypeIdentityVerified)
	lei.Kind, lei.Value, lei.ProofMethod = "lei", "5493001KJTIIGC8Y1R12", "lei-vlei-acdc"
	lei.Keys = []ProvenKey{{
		VerificationMethod: json.RawMessage(`{"id":"EAbc","type":"vLEI-KERI-AID","thumbprint":"dGh1bWI"}`),
		SignedProof:        "0BAbc",
	}}
	if err := lei.Validate(); err != nil {
		t.Fatalf("lei proof event: %v", err)
	}

	link := validEvent(TypeIdentityLinked)
	link.ProofMethod = "ens-account-sig"
	link.Keys = []ProvenKey{{VerificationMethod: json.RawMessage(`{}`), ProofEncoding: "foo"}}
	if err := link.Validate(); err != nil {
		t.Fatalf("did:web link event: %v", err)
	}
}

func TestEnvelopeValidate(t *testing.T) {
	mk := func() *Envelope {
		return BuildEnvelope("log-1", validEvent(TypeIdentityVerified), "key-1", "sig-1")
	}

	if err := mk().Validate(); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(*Envelope)
		env     *Envelope
		wantSub string
	}{
		{name: "nil envelope", env: nil, wantSub: "nil envelope"},
		{name: "wrong schema", mutate: func(e *Envelope) { e.SchemaVersion = "V1" }, wantSub: "schemaVersion"},
		{name: "missing payload", mutate: func(e *Envelope) { e.Payload = nil }, wantSub: "payload required"},
		{name: "missing logId", mutate: func(e *Envelope) { e.Payload.LogID = "" }, wantSub: "logId required"},
		{name: "missing producer", mutate: func(e *Envelope) { e.Payload.Producer = nil }, wantSub: "producer required"},
		{name: "missing keyId", mutate: func(e *Envelope) { e.Payload.Producer.KeyID = "" }, wantSub: "keyId required"},
		{name: "missing signature", mutate: func(e *Envelope) { e.Payload.Producer.Signature = "" }, wantSub: "signature required"},
		{name: "invalid inner", mutate: func(e *Envelope) { e.Payload.Producer.Event.IdentityID = "" }, wantSub: "identityId required"},
		{name: "nil inner", mutate: func(e *Envelope) { e.Payload.Producer.Event = nil }, wantSub: "producer.event required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := tc.env
			if tc.mutate != nil {
				env = mk()
				tc.mutate(env)
			}
			err := env.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got %v", tc.wantSub, err)
			}
		})
	}
}

func TestSigningLifecycle(t *testing.T) {
	env := BuildEnvelope("log-1", validEvent(TypeIdentityVerified), "key-1", "sig-1")

	// LeafBytes before signing is a misuse.
	if _, err := env.LeafBytes(); err == nil {
		t.Fatal("LeafBytes on unsigned envelope should error")
	}

	signingInput, err := env.SigningInput()
	if err != nil {
		t.Fatalf("SigningInput: %v", err)
	}
	// The omitempty on the outer Signature is load-bearing: the
	// signing input must have no TOP-LEVEL "signature" key (the
	// producer's signature under payload.producer is sealed content
	// and legitimately present).
	var top map[string]json.RawMessage
	if err := json.Unmarshal(signingInput, &top); err != nil {
		t.Fatalf("signing input not JSON: %v", err)
	}
	if _, ok := top["signature"]; ok {
		t.Fatal("signing input must not contain the top-level signature key")
	}

	env.Signature = "tl-attestation-jws"

	// SigningInput after signing is a misuse.
	if _, err := env.SigningInput(); err == nil {
		t.Fatal("SigningInput on signed envelope should error")
	}

	leaf, err := env.LeafBytes()
	if err != nil {
		t.Fatalf("LeafBytes: %v", err)
	}
	if !strings.Contains(string(leaf), `"signature":"tl-attestation-jws"`) {
		t.Fatal("leaf bytes must contain the outer signature")
	}

	// LeafHash = SHA-256(0x00 || leaf) per RFC 6962 §2.1.
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(leaf)
	var want [32]byte
	copy(want[:], h.Sum(nil))
	got, err := env.LeafHash()
	if err != nil {
		t.Fatalf("LeafHash: %v", err)
	}
	if got != want {
		t.Fatal("leaf hash mismatch with independent RFC 6962 computation")
	}
}

func TestLeafHashOnUnsignedEnvelope(t *testing.T) {
	env := BuildEnvelope("log-1", validEvent(TypeIdentityVerified), "key-1", "sig-1")
	if _, err := env.LeafHash(); err == nil {
		t.Fatal("LeafHash on unsigned envelope should error")
	}
}

func TestCanonicalizeEventDeterministic(t *testing.T) {
	ev := validEvent(TypeIdentityLinked)
	a, err := CanonicalizeEvent(ev)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	b, err := CanonicalizeEvent(ev)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	if string(a) != string(b) {
		t.Fatal("canonicalization must be deterministic")
	}
	// JCS sorts keys: ansIds before eventType before identityId.
	s := string(a)
	if strings.Index(s, `"ansIds"`) >= strings.Index(s, `"eventType"`) ||
		strings.Index(s, `"eventType"`) >= strings.Index(s, `"identityId"`) {
		t.Fatalf("canonical bytes not JCS-sorted: %s", s)
	}
}

func TestViewAccessors(t *testing.T) {
	ev := validEvent(TypeIdentityLinked)
	env := BuildEnvelope("log-9", ev, "key-9", "psig-9")

	if env.Version() != "V2" {
		t.Errorf("Version = %q", env.Version())
	}
	if env.LogID() != "log-9" {
		t.Errorf("LogID = %q", env.LogID())
	}
	if env.AgentID() != "" || env.AnsName() != "" || env.AgentFQDN() != "" {
		t.Error("agent-side accessors must be empty on identity envelopes")
	}
	if env.EventType() != "IDENTITY_LINKED" {
		t.Errorf("EventType = %q", env.EventType())
	}
	if env.Timestamp() != ev.Timestamp {
		t.Errorf("Timestamp = %q", env.Timestamp())
	}
	if env.ProducerKeyID() != "key-9" || env.ProducerSignature() != "psig-9" {
		t.Error("producer accessors mismatch")
	}
	if env.IdentityID() != ev.IdentityID {
		t.Errorf("IdentityID = %q", env.IdentityID())
	}
	if got := env.LinkedAgentIDs(); len(got) != 1 || got[0] != ev.AnsIDs[0] {
		t.Errorf("LinkedAgentIDs = %v", got)
	}
}

func TestViewAccessorsOnEmptyEnvelope(t *testing.T) {
	var nilEnv *Envelope
	if nilEnv.innerEvent() != nil {
		t.Fatal("nil envelope must have nil inner event")
	}
	empty := &Envelope{}
	if empty.LogID() != "" || empty.EventType() != "" || empty.Timestamp() != "" ||
		empty.ProducerKeyID() != "" || empty.ProducerSignature() != "" ||
		empty.IdentityID() != "" || empty.LinkedAgentIDs() != nil {
		t.Fatal("accessors on empty envelope must return zero values")
	}
}

func TestJSONRoundTrip(t *testing.T) {
	env := BuildEnvelope("log-1", validEvent(TypeIdentityVerified), "key-1", "sig-1")
	env.Signature = "outer"
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var back Envelope
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := back.Validate(); err != nil {
		t.Fatalf("round-tripped envelope invalid: %v", err)
	}
	if back.IdentityID() != env.IdentityID() {
		t.Fatal("identityId lost in round trip")
	}
	if len(back.Payload.Producer.Event.Keys) != 1 {
		t.Fatal("keys lost in round trip")
	}
}

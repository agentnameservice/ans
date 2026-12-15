package event

// View exposes the envelope fields needed to store and index signed events.
type View interface {
	// Version is the schemaVersion label stored with each event.
	Version() string

	// LogID returns the TL-assigned logId (UUIDv7) attached at ingest.
	LogID() string

	AgentID() string
	AnsName() string
	AgentFQDN() string
	EventType() string
	Timestamp() string

	// ProducerKeyID / ProducerSignature expose the detached JWS the
	// producer signed over the inner event — used by the TL's
	// ingest-time verifier and echoed into the TransparencyLog
	// response for client-side validation.
	ProducerKeyID() string
	ProducerSignature() string
}

// Signable adds the operations used to validate and seal a Merkle leaf.
// The caller validates the event and signs the envelope before hashing it.
type Signable interface {
	View

	// Validate checks structural invariants (schemaVersion tag,
	// inner event present, required fields populated). Does NOT
	// verify the producer signature; that's a separate concern.
	Validate() error

	// SigningInput returns the JCS-canonical bytes of the envelope
	// while its outer Signature is still empty. These are the bytes
	// the TL's attestation signer signs. Errors if the envelope is
	// already signed (a misuse guard — signing twice would invalidate
	// the prior signature's domain).
	SigningInput() ([]byte, error)

	// LeafBytes returns the JCS-canonical bytes of the *fully
	// signed* envelope — the bytes Tessera stores as a leaf. Errors
	// if the outer Signature is still empty.
	LeafBytes() ([]byte, error)

	// LeafHash returns the RFC 6962 §2.1 leaf hash
	// (SHA-256(0x00 || LeafBytes())). Version-agnostic — Tessera
	// doesn't care which inner event shape was wrapped.
	LeafHash() ([32]byte, error)
}

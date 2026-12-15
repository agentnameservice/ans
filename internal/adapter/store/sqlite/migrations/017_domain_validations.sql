-- A legacy order's challenge method alone cannot establish a reuse window.
CREATE TABLE domain_validations (
    validation_id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    agent_id TEXT NOT NULL REFERENCES agent_registrations(agent_id),
    domain TEXT NOT NULL,
    method TEXT NOT NULL CHECK (method IN ('DNS_01', 'HTTP_01')),
    token TEXT NOT NULL,
    expires_at_ms INTEGER NOT NULL,
    validated_at_ms INTEGER,
    reusable_until_ms INTEGER,
    invalidated_at_ms INTEGER,
    CHECK ((validated_at_ms IS NULL) = (reusable_until_ms IS NULL)),
    CHECK (reusable_until_ms > validated_at_ms AND reusable_until_ms <= validated_at_ms + 2592000000)
);
CREATE INDEX idx_owner_proofs ON domain_validations(owner_id, domain, validated_at_ms DESC)
    WHERE validated_at_ms IS NOT NULL;

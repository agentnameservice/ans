-- The assigned name remains part of a registration's history. Only the
-- current reservation must be unique. Existing names remain reserved.
CREATE TABLE registrations_v3 (
    id                            INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id                      TEXT NOT NULL UNIQUE,
    owner_id                      TEXT NOT NULL,
    ans_name                      TEXT NOT NULL,
    agent_host                    TEXT NOT NULL,
    version                       TEXT NOT NULL,
    status                        TEXT NOT NULL,
    display_name                  TEXT NOT NULL DEFAULT '',
    description                   TEXT NOT NULL DEFAULT '',
    registration_timestamp_ms     INTEGER NOT NULL,
    last_renewal_timestamp_ms      INTEGER,
    supersedes_registration_id    INTEGER,
    created_at_ms                 INTEGER NOT NULL,
    updated_at_ms                 INTEGER NOT NULL,
    acme_dns01_token              TEXT,
    acme_challenge_expires_at_ms  INTEGER,
    cert_order_ref                TEXT,
    cert_order_state              TEXT,
    cert_order_challenges         TEXT CHECK (cert_order_challenges IS NULL OR json_valid(cert_order_challenges)),
    discovery_profiles            TEXT CHECK (discovery_profiles IS NULL OR json_valid(discovery_profiles)),
    cert_order_verified_challenge TEXT,
    name_released                 INTEGER NOT NULL DEFAULT 0
        CHECK (name_released = 0 OR (name_released = 1 AND version = '' AND status IN ('REVOKED', 'EXPIRED', 'FAILED')))
);

INSERT INTO registrations_v3 (
    id, agent_id, owner_id, ans_name, agent_host, version, status, display_name, description,
    registration_timestamp_ms, last_renewal_timestamp_ms, supersedes_registration_id,
    created_at_ms, updated_at_ms, acme_dns01_token, acme_challenge_expires_at_ms,
    cert_order_ref, cert_order_state, cert_order_challenges, discovery_profiles, cert_order_verified_challenge
)
SELECT id, agent_id, owner_id, ans_name, agent_host, version, status, display_name, description,
       registration_timestamp_ms, last_renewal_timestamp_ms, supersedes_registration_id,
       created_at_ms, updated_at_ms, acme_dns01_token, acme_challenge_expires_at_ms,
       cert_order_ref, cert_order_state, cert_order_challenges, discovery_profiles, cert_order_verified_challenge
FROM agent_registrations;

-- Cursor IDs must not be reused even if the highest registration was deleted.
UPDATE sqlite_sequence SET seq = (SELECT seq FROM sqlite_sequence WHERE name = 'agent_registrations')
WHERE name = 'registrations_v3' AND seq < (SELECT seq FROM sqlite_sequence WHERE name = 'agent_registrations');
DROP TABLE agent_registrations;
ALTER TABLE registrations_v3 RENAME TO agent_registrations;
CREATE UNIQUE INDEX idx_agent_reserved_name ON agent_registrations(ans_name) WHERE name_released = 0;
CREATE INDEX idx_agent_registrations_owner ON agent_registrations(owner_id, id DESC);
CREATE INDEX idx_agent_registrations_host ON agent_registrations(agent_host);
CREATE INDEX idx_agent_registrations_status ON agent_registrations(status);

-- Preserve the submitted version, payload, signature, claim, backoff and
-- delivery cursor on every row, including work pending during the upgrade.
ALTER TABLE outbox_events RENAME COLUMN schema_version TO original_version;
ALTER TABLE outbox_events ADD COLUMN schema_version TEXT NOT NULL DEFAULT 'V2'
    CHECK (schema_version IN ('V1', 'V2', 'V3'));
UPDATE outbox_events SET schema_version = original_version WHERE original_version <> 'V2';
ALTER TABLE outbox_events DROP COLUMN original_version;

DROP INDEX idx_outbox_pending_agent_order;
CREATE INDEX idx_outbox_pending_agent_order ON outbox_events(agent_id, id)
    WHERE sent_at_ms IS NULL AND cancelled_at_ms IS NULL;

ALTER TABLE activation_seals RENAME COLUMN schema_version TO original_version;
ALTER TABLE activation_seals ADD COLUMN schema_version TEXT NOT NULL DEFAULT 'V2'
    CHECK (schema_version IN ('V1', 'V2', 'V3'));
UPDATE activation_seals SET schema_version = original_version WHERE original_version <> 'V2';
ALTER TABLE activation_seals DROP COLUMN original_version;

-- An attempted seal with a missing acknowledgement may already be public.
CREATE TRIGGER release_unsubmitted_name AFTER UPDATE OF status ON agent_registrations
WHEN NEW.version = '' AND NEW.status IN ('REVOKED','EXPIRED','FAILED')
    AND OLD.status IN ('PENDING_VALIDATION','PENDING_DNS')
    AND NOT EXISTS (SELECT 1 FROM activation_seals WHERE agent_id = NEW.agent_id)
BEGIN
    UPDATE agent_registrations SET name_released = 1 WHERE id = NEW.id;
END;

CREATE TRIGGER release_revoked_name AFTER UPDATE OF sent_at_ms ON outbox_events
WHEN NEW.event_type = 'AGENT_REVOKED' AND NEW.sent_at_ms IS NOT NULL AND COALESCE(NEW.log_id, '') <> ''
BEGIN
    UPDATE agent_registrations SET name_released = 1
    WHERE agent_id = NEW.agent_id AND version = '' AND status = 'REVOKED';
END;

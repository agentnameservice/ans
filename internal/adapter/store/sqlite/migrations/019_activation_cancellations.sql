ALTER TABLE agent_registrations ADD COLUMN cancelled_for_host INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agent_registrations ADD COLUMN cancellation_reason TEXT NOT NULL DEFAULT '';

-- Prepared submissions from before the upgrade may already have sealed.
ALTER TABLE activation_seals ADD COLUMN unconfirmed_attempts INTEGER NOT NULL DEFAULT 1;
ALTER TABLE activation_seals ADD COLUMN next_check_at_ms INTEGER;
CREATE INDEX idx_cancelled_activation ON activation_seals(next_check_at_ms)
    WHERE next_check_at_ms IS NOT NULL;

UPDATE activation_seals SET next_check_at_ms = 0
WHERE agent_id IN (SELECT agent_id FROM agent_registrations WHERE status = 'REVOKED')
  AND NOT EXISTS (SELECT 1 FROM outbox_events o WHERE o.agent_id = activation_seals.agent_id
                  AND o.event_type IN ('AGENT_REGISTERED', 'AGENT_REVOKED'));

CREATE TRIGGER reconcile_cancelled_activation AFTER UPDATE OF status ON agent_registrations
WHEN OLD.status = 'PENDING_DNS' AND NEW.status = 'REVOKED'
BEGIN
    UPDATE activation_seals SET next_check_at_ms = 0 WHERE agent_id = NEW.agent_id;
END;

-- Only a definitive rejection of every attempt rules out an eventual seal.
CREATE TRIGGER discard_rejected_activation AFTER UPDATE OF unconfirmed_attempts ON activation_seals
WHEN NEW.unconfirmed_attempts = 0
BEGIN
    UPDATE agent_registrations SET name_released = 1
        WHERE agent_id = NEW.agent_id AND version = '' AND status = 'REVOKED';
    DELETE FROM activation_seals WHERE agent_id = NEW.agent_id;
END;

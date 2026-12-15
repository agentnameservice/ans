-- A delayed delivery can have a lower outbox ID than the last visible
-- event. Give each acknowledged log ID one permanent feed position.
CREATE TABLE agent_feed (
    position INTEGER PRIMARY KEY,
    log_id TEXT NOT NULL,
    outbox_id INTEGER NOT NULL REFERENCES outbox_events(id) ON DELETE CASCADE,
    published_at_ms INTEGER NOT NULL
);
CREATE UNIQUE INDEX idx_agent_feed_log ON agent_feed(log_id);
CREATE INDEX idx_agent_feed_retention ON agent_feed(published_at_ms);

-- Preserve the existing order and retention window for retained cursors.
INSERT INTO agent_feed(log_id, outbox_id, published_at_ms)
SELECT log_id, id, created_at_ms FROM outbox_events
WHERE sent_at_ms IS NOT NULL AND log_id IS NOT NULL
ORDER BY id
ON CONFLICT(log_id) DO NOTHING;

CREATE TRIGGER feed_activation AFTER INSERT ON outbox_events
WHEN NEW.sent_at_ms IS NOT NULL AND NEW.log_id IS NOT NULL
BEGIN
    INSERT INTO agent_feed(log_id, outbox_id, published_at_ms)
    VALUES(NEW.log_id, NEW.id, NEW.sent_at_ms) ON CONFLICT(log_id) DO NOTHING;
END;

CREATE TRIGGER feed_delivery AFTER UPDATE OF sent_at_ms, log_id ON outbox_events
WHEN NEW.sent_at_ms IS NOT NULL AND NEW.log_id IS NOT NULL
BEGIN
    INSERT INTO agent_feed(log_id, outbox_id, published_at_ms)
    VALUES(NEW.log_id, NEW.id, NEW.sent_at_ms) ON CONFLICT(log_id) DO NOTHING;
END;

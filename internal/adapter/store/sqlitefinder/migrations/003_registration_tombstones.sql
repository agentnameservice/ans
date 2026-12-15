-- A versionless name can outlive multiple registrations. Keep suppression
-- independent of the replaceable search entries and the producer's clock.
CREATE TABLE finder_tombstones (
    agent_id TEXT NOT NULL,
    ans_name TEXT NOT NULL,
    PRIMARY KEY (agent_id, ans_name)
) WITHOUT ROWID;

INSERT INTO finder_tombstones(agent_id, ans_name)
SELECT DISTINCT agent_id, ans_name FROM finder_entries
WHERE lifecycle IN ('REVOKED', 'DEPRECATED');

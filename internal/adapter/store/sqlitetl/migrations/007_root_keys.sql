-- Published TL verification lines (ANS-4 section 5.1).
--
-- /root-keys is append-only: a TL MAY add a key and MUST retain every
-- line it has published, because each retired key still verifies the
-- receipts, attestations, and status tokens it signed. Before this
-- table the TL rendered /root-keys from the current signing key at
-- startup, so changing the key dropped the previous line.
--
-- The line is stored as published, so a later change to the encoder
-- cannot alter bytes verifiers have already cached. Rows are never
-- updated or deleted. Retirement is out of band (ans-spec#56) and has
-- no column here.
--
-- Column semantics:
--   id                    — publication order; /root-keys lists rows
--                           oldest first.
--   origin                — log origin the line names.
--   key_hash              — 8-char hex keyhash, SHA-256(SPKI-DER)[0:4].
--                           Unique: verifiers resolve a kid to the
--                           first line that carries it.
--   line                  — the verification line exactly as served.
--   first_published_at_ms — when this TL first served the line.

CREATE TABLE IF NOT EXISTS tl_root_keys (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    origin                TEXT    NOT NULL,
    key_hash              TEXT    NOT NULL UNIQUE,
    line                  TEXT    NOT NULL UNIQUE,
    first_published_at_ms INTEGER NOT NULL
);

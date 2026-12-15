ALTER TABLE issued_certificates ADD COLUMN fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE issued_certificates ADD COLUMN public_key_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE issued_certificates ADD COLUMN external INTEGER NOT NULL DEFAULT 0;
-- NULL preserves the absence of an admission decision on older credentials.
ALTER TABLE issued_certificates ADD COLUMN shared_key INTEGER;
ALTER TABLE issued_certificates ADD COLUMN issuer_revocation_status TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_identity_key ON issued_certificates(public_key_hash) WHERE status = 'VALID';
CREATE INDEX idx_identity_leaf ON issued_certificates(fingerprint) WHERE status = 'VALID';

ALTER TABLE byoc_certificates ADD COLUMN retired_at_ms INTEGER;
CREATE INDEX idx_server_leaf ON byoc_certificates(fingerprint, agent_id);

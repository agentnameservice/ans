-- The proof covers the issuing instance even if another instance verifies it.
ALTER TABLE identities ADD COLUMN challenge_signing_input TEXT NOT NULL DEFAULT '';

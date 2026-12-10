ALTER TABLE auth_password_resets ADD COLUMN issued_email TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_password_resets ADD COLUMN credential_fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_email_verifications ADD COLUMN issued_email TEXT NOT NULL DEFAULT '';

UPDATE auth_password_resets SET used_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
WHERE used_at IS NULL AND (issued_email = '' OR credential_fingerprint = '');
UPDATE auth_email_verifications SET used_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
WHERE used_at IS NULL AND issued_email = '';

ALTER TABLE auth_sessions ADD COLUMN browser_refresh_expires_at DATETIME NULL;
ALTER TABLE auth_sessions ADD COLUMN browser_refresh_token_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_sessions ADD COLUMN previous_refresh_token_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_sessions ADD COLUMN previous_refresh_valid_until DATETIME NULL;
ALTER TABLE auth_sessions ADD COLUMN previous_refresh_user_agent TEXT NOT NULL DEFAULT '';
ALTER TABLE auth_sessions ADD COLUMN previous_refresh_ip_address TEXT NOT NULL DEFAULT '';

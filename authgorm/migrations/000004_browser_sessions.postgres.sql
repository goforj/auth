ALTER TABLE auth_sessions ADD COLUMN browser_refresh_expires_at TIMESTAMPTZ NULL;
ALTER TABLE auth_sessions ADD COLUMN browser_refresh_token_hash VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE auth_sessions ADD COLUMN previous_refresh_token_hash VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE auth_sessions ADD COLUMN previous_refresh_valid_until TIMESTAMPTZ NULL;
ALTER TABLE auth_sessions ADD COLUMN previous_refresh_user_agent VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE auth_sessions ADD COLUMN previous_refresh_ip_address VARCHAR(191) NOT NULL DEFAULT '';

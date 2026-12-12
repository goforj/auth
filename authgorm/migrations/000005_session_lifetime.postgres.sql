ALTER TABLE auth_sessions ADD COLUMN absolute_expires_at TIMESTAMPTZ NULL;
ALTER TABLE auth_sessions ADD COLUMN idle_timeout_ns BIGINT NOT NULL DEFAULT 0;

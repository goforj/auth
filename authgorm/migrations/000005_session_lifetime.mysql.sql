ALTER TABLE auth_sessions
    MODIFY expires_at TIMESTAMP(6) NOT NULL,
    ADD COLUMN absolute_expires_at TIMESTAMP(6) NULL DEFAULT NULL,
    ADD COLUMN idle_timeout_ns BIGINT NOT NULL DEFAULT 0;

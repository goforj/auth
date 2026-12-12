-- Generated from examples/internal/demo by make generate.
-- The example uses one connection to a fresh SQLite database.
PRAGMA foreign_keys = ON;

CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    avatar_url TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    active BOOLEAN NOT NULL,
    email_verified_at DATETIME,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until DATETIME,
    last_login_at DATETIME,
    last_seen_at DATETIME,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

CREATE TABLE auth_login_attempts (
    id INTEGER PRIMARY KEY,
    scope TEXT NOT NULL,
    identifier TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    first_failed_at DATETIME,
    last_failed_at DATETIME,
    blocked_until DATETIME,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    UNIQUE (scope, identifier, ip_address)
);

CREATE TABLE auth_sessions (
    id TEXT PRIMARY KEY NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    refresh_token_hash TEXT NOT NULL,
    refresh_rotated_at DATETIME,
    expires_at DATETIME NOT NULL,
    revoked_at DATETIME,
    last_seen_at DATETIME,
    user_agent TEXT NOT NULL DEFAULT '',
    ip_address TEXT NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    browser_refresh_expires_at DATETIME,
    browser_refresh_token_hash TEXT NOT NULL DEFAULT '',
    previous_refresh_token_hash TEXT NOT NULL DEFAULT '',
    previous_refresh_valid_until DATETIME,
    previous_refresh_user_agent TEXT NOT NULL DEFAULT '',
    previous_refresh_ip_address TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_auth_sessions_user_id ON auth_sessions(user_id);
CREATE INDEX idx_auth_sessions_expires_at ON auth_sessions(expires_at);
CREATE TABLE auth_oauth_states (
	id INTEGER PRIMARY KEY, provider TEXT, state TEXT UNIQUE, code_verifier TEXT, nonce TEXT,
	link_user_id INTEGER, link_session_id TEXT, browser_binding_hash TEXT, app_id TEXT,
	callback_uri TEXT, redirect_to TEXT, expires_at DATETIME, used_at DATETIME,
	created_at DATETIME, updated_at DATETIME
);

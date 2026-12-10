CREATE TABLE auth_password_resets (
	id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, token_hash TEXT NOT NULL UNIQUE,
	issued_email TEXT NOT NULL, credential_fingerprint TEXT NOT NULL,
	expires_at DATETIME NOT NULL, used_at DATETIME, user_agent TEXT, ip_address TEXT,
	created_at DATETIME, updated_at DATETIME
);

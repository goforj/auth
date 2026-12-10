CREATE TABLE auth_email_verifications (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
    token_hash TEXT NOT NULL UNIQUE, issued_email TEXT NOT NULL,
    expires_at DATETIME NOT NULL, used_at DATETIME, user_agent TEXT, ip_address TEXT,
    created_at DATETIME, updated_at DATETIME
);

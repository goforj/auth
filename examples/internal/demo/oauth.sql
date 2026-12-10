CREATE TABLE auth_oauth_states (
	id INTEGER PRIMARY KEY, provider TEXT, state TEXT UNIQUE, code_verifier TEXT, nonce TEXT,
	link_user_id INTEGER, link_session_id TEXT, browser_binding_hash TEXT, app_id TEXT,
	callback_uri TEXT, redirect_to TEXT, expires_at DATETIME, used_at DATETIME,
	created_at DATETIME, updated_at DATETIME
);

CREATE TABLE login_events (
    user_id INTEGER NOT NULL REFERENCES users(id),
    signed_in_at DATETIME NOT NULL
);

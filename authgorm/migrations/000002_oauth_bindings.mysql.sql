ALTER TABLE auth_oauth_states ADD COLUMN browser_binding_hash VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE auth_oauth_states ADD COLUMN app_id VARCHAR(191) NOT NULL DEFAULT '';
ALTER TABLE auth_oauth_states ADD COLUMN callback_uri VARCHAR(2048) NOT NULL DEFAULT '';
ALTER TABLE auth_oauth_states ADD COLUMN link_session_id VARCHAR(191) NOT NULL DEFAULT '';

UPDATE auth_oauth_states SET used_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP
WHERE used_at IS NULL AND (browser_binding_hash = '' OR app_id = '' OR callback_uri = '' OR (link_user_id IS NOT NULL AND link_session_id = ''));

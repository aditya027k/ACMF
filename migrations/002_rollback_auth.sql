-- Safe rollback for 002_security_and_auth extension tables only.
-- Preserves users, chat_sessions, messages, and memories without data loss.

DROP TABLE IF EXISTS rate_limit_events;
DROP TABLE IF EXISTS audit_logs;
DROP TABLE IF EXISTS password_reset_tokens;
DROP TABLE IF EXISTS college_invites;
DROP TABLE IF EXISTS oauth_pkce_flows;
DROP TABLE IF EXISTS auth_sessions;
DROP TABLE IF EXISTS local_credentials;
DROP TABLE IF EXISTS user_identities;
DELETE FROM schema_migrations WHERE version = '002_security_and_auth';

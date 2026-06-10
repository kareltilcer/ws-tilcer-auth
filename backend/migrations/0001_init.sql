-- +goose Up
-- +goose StatementBegin

-- sites: a consumer application; owns its own roles and users.
CREATE TABLE sites (
    id          TEXT PRIMARY KEY,
    key         TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    description TEXT,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

-- users: superuser / multi_site / single_site identities.
-- single_site users carry site_id; multi_site/superuser do not (CHECK below).
-- Cross-type email exclusion (a global email blocks single_site reuse and vice versa)
-- is enforced by an app-level check inside the write transaction — see internal/users.
CREATE TABLE users (
    id                 TEXT PRIMARY KEY,
    email              TEXT NOT NULL,
    email_verified     INTEGER NOT NULL DEFAULT 0,
    password_hash      TEXT,
    display_name       TEXT NOT NULL DEFAULT '',
    type               TEXT NOT NULL CHECK (type IN ('superuser','multi_site','single_site')),
    site_id            TEXT REFERENCES sites(id) ON DELETE RESTRICT,
    status             TEXT NOT NULL CHECK (status IN ('pending_verification','active','disabled','deleted')),
    totp_secret_enc    BLOB,
    totp_confirmed_at  TEXT,
    created_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    CHECK ((type = 'single_site') = (site_id IS NOT NULL))
);

-- Partial uniques: global-email reservation vs per-site single_site.
CREATE UNIQUE INDEX ux_users_global_email
    ON users(email)
    WHERE type IN ('multi_site','superuser') AND status <> 'deleted';

CREATE UNIQUE INDEX ux_users_site_email
    ON users(site_id, email)
    WHERE type = 'single_site' AND status <> 'deleted';

CREATE INDEX idx_users_status ON users(status);
CREATE INDEX idx_users_type ON users(type);

-- roles: named permissions per site. The (site, role) pair is the authorization unit.
CREATE TABLE roles (
    id         TEXT PRIMARY KEY,
    site_id    TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    key        TEXT NOT NULL,
    name       TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (site_id, key)
);

CREATE INDEX idx_roles_site ON roles(site_id);

-- user_roles: grants. Each role belongs to a site, so the (site, role) pair is captured via role_id.
CREATE TABLE user_roles (
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id    TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    granted_by TEXT REFERENCES users(id) ON DELETE SET NULL,
    granted_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    PRIMARY KEY (user_id, role_id)
);

CREATE INDEX idx_user_roles_user ON user_roles(user_id);
CREATE INDEX idx_user_roles_role ON user_roles(role_id);

-- oauth_identities: provider sub → user link.
CREATE TABLE oauth_identities (
    id               TEXT PRIMARY KEY,
    user_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider         TEXT NOT NULL,
    provider_user_id TEXT NOT NULL,
    created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    UNIQUE (provider, provider_user_id)
);

CREATE INDEX idx_oauth_identities_user ON oauth_identities(user_id);

-- backup_codes: one-time TOTP recovery codes (hashed).
CREATE TABLE backup_codes (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    used_at    TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE INDEX idx_backup_codes_user ON backup_codes(user_id);

-- sessions: long-term server-side; token stored as sha256 hash.
CREATE TABLE sessions (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash    TEXT NOT NULL UNIQUE,
    last_site_id  TEXT REFERENCES sites(id) ON DELETE SET NULL,
    user_agent    TEXT NOT NULL DEFAULT '',
    ip            TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    last_seen_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    expires_at    TEXT NOT NULL,
    revoked_at    TEXT
);

CREATE INDEX idx_sessions_user ON sessions(user_id);

-- email_tokens: verify, reset, invite. token_hash stored.
CREATE TABLE email_tokens (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL CHECK (kind IN ('verify','reset','invite')),
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  TEXT NOT NULL,
    consumed_at TEXT,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE INDEX idx_email_tokens_user_kind ON email_tokens(user_id, kind);

-- mfa_challenges: short-lived (~5 min), single-use, site-bound login challenges.
CREATE TABLE mfa_challenges (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    site_id     TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    expires_at  TEXT NOT NULL,
    consumed_at TEXT,
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

-- audit_log: append-only.
CREATE TABLE audit_log (
    id            TEXT PRIMARY KEY,
    actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
    action        TEXT NOT NULL,
    target        TEXT NOT NULL DEFAULT '',
    meta          TEXT NOT NULL DEFAULT '{}',
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE INDEX idx_audit_log_created ON audit_log(created_at);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS mfa_challenges;
DROP TABLE IF EXISTS email_tokens;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS backup_codes;
DROP TABLE IF EXISTS oauth_identities;
DROP TABLE IF EXISTS user_roles;
DROP TABLE IF EXISTS roles;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS sites;
-- +goose StatementEnd

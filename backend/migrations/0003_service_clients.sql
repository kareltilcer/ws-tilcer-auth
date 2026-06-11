-- +goose Up
-- +goose StatementBegin

-- service_clients: per-service BE→BE identity (V2, PRD §3.5 / FR-20).
-- Replaces V1's single shared AUTH_SERVICE_SECRET. Each row is bound to exactly
-- one site; auth constrains every /internal/* and /introspect call to that site.
-- The plaintext secret is shown ONCE on create/rotate; only its SHA-256 hash is
-- stored here. Lookups go through ux_service_clients_secret_hash.
CREATE TABLE service_clients (
    id           TEXT PRIMARY KEY,
    key          TEXT NOT NULL UNIQUE,
    name         TEXT NOT NULL,
    secret_hash  TEXT NOT NULL,
    site_id      TEXT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
    status       TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
    last_used_at TEXT,
    created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE UNIQUE INDEX ux_service_clients_secret_hash ON service_clients(secret_hash);
CREATE INDEX idx_service_clients_site ON service_clients(site_id);

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
DROP INDEX IF EXISTS idx_service_clients_site;
DROP INDEX IF EXISTS ux_service_clients_secret_hash;
DROP TABLE IF EXISTS service_clients;
-- +goose StatementEnd

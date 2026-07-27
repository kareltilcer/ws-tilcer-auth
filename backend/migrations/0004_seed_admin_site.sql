-- +goose Up
-- +goose StatementBegin

-- Seed the initial "admin" site so the env-seeded bootstrap superuser
-- (AUTH_BOOTSTRAP_EMAIL) can actually log in on a fresh production DB.
--
-- Why this exists: POST /login hard-requires an existing site (unknown site ->
-- 404) BEFORE the user is resolved, and the only other way to create a site is
-- POST /admin/sites, which needs a superuser JWT that /login can only mint once
-- a site exists. With AUTH_DEV_SEED=false the DevSeed sites (blog/notes) never
-- run, leaving the sites table empty and the superuser locked out. This seed
-- breaks that chicken-and-egg by guaranteeing one site named "admin" exists.
--
-- The superuser (type=superuser) is minted with roles:["*"] and needs no grant
-- on this site; the site row alone is enough for login. The default role
-- template (admin/editor/reader) is seeded anyway to match every site created
-- via sites.Create, so "admin" is a normal, well-formed site.
--
-- IDs are fixed UUIDv7-shaped literals (valid UUIDs, so they pass ids.Valid on
-- the /admin/sites/{id} path params). INSERT OR IGNORE keeps this safe on a DB
-- where an "admin" site already exists (e.g. created manually before deploy):
-- the migration then no-ops instead of failing the boot.

INSERT OR IGNORE INTO sites (id, key, name, description) VALUES
    ('01920000-0000-7000-8000-000000000001', 'admin', 'Admin', 'Bootstrap admin/console site (seeded so the superuser can log in on a fresh DB).');

INSERT OR IGNORE INTO roles (id, site_id, key, name) VALUES
    ('01920000-0000-7000-8000-0000000000a1', (SELECT id FROM sites WHERE key = 'admin'), 'admin',  'admin'),
    ('01920000-0000-7000-8000-0000000000a2', (SELECT id FROM sites WHERE key = 'admin'), 'editor', 'editor'),
    ('01920000-0000-7000-8000-0000000000a3', (SELECT id FROM sites WHERE key = 'admin'), 'reader', 'reader');

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- Reverse the seed, but only when no user pins the admin site. users.site_id is
-- ON DELETE RESTRICT, so any single_site user bound to 'admin' — active OR
-- soft-deleted, since SoftDelete leaves site_id set — makes DELETE FROM sites
-- fail. Deleting the roles anyway (they'd otherwise cascade on site delete)
-- would strand a role-less site people still use, so both deletes are guarded
-- on the same NOT EXISTS: when the site is in use the rollback is a clean no-op
-- rather than a mid-rollback error.
DELETE FROM roles
 WHERE site_id = '01920000-0000-7000-8000-000000000001'
   AND NOT EXISTS (SELECT 1 FROM users WHERE site_id = '01920000-0000-7000-8000-000000000001');
DELETE FROM sites
 WHERE id = '01920000-0000-7000-8000-000000000001'
   AND NOT EXISTS (SELECT 1 FROM users WHERE site_id = '01920000-0000-7000-8000-000000000001');
-- +goose StatementEnd

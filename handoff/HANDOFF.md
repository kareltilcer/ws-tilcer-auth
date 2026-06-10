# Auth — Implementation Handoff (Claude Code)

> Read first: root `CLAUDE.md` (project conventions), then `PRD.md` and `openapi.yaml` in this folder. This brief covers repo layout, build order, and seed data. The PRD/spec are the source of truth for behavior.

## Repo

**Monorepo** named `auth` (frontend + backend together). Carry a copy of the root `CLAUDE.md` at the repo root (or symlink it) so Claude Code inherits the project conventions.

```
auth/
  CLAUDE.md                 # copy of root conventions
  backend/                  # Go + embedded SQLite
    cmd/auth/main.go        # entrypoint: config, logger, router, server
    internal/
      config/               # env loading (see PRD §9)
      http/                 # router, middleware (request log, CORS, rate limit, CSRF, auth), handlers
      auth/                 # password (argon2id), totp, oauth(google), jwt(HS256), sessions
      users/ sites/ roles/  # domain + SQLite queries
      mail/                 # Resend client (+ SMTP fallback)
      db/                   # sqlite open, migrate runner, litestream hooks
    migrations/             # Goose (0001_init.sql, ...)
    openapi.yaml            # copied/symlinked from services/auth/openapi.yaml (single source)
    Dockerfile
  frontend/                 # React + TS + Vite + TanStack Query
    src/
      api/                  # fetch wrapper (JWT attach, 401->refresh, CSRF header, credentials:'include')
      routes/               # public (login/signup/verify/reset), self (profile/security/sessions), admin (users/sites/roles)
      components/
    Dockerfile (or static build served by Coolify)
  docker-compose.yml        # local dev (backend + frontend + litestream optional)
  README.md
```

Two Coolify apps from one repo: `backend/` (Go, routed at `auth.tilcer.cz/api` or the API host) and `frontend/` (static SPA at `auth.tilcer.cz`). Decide the API path prefix during setup; the spec's `servers.url` is `https://auth.tilcer.cz` — keep API routes there (e.g. mount the SPA and let it call same-origin, simplest) or split with a path prefix.

## Build order

1. **DB + migrations first.** Goose `0001_init`: all tables in PRD §5, the two **partial unique indexes** (`ux_users_global_email`, `ux_users_site_email`), the `type`/`site_id` CHECK constraints, and FK cascades. Add a migrate-on-boot step and the Litestream restore-if-empty hook. Seed the bootstrap **superuser** from `AUTH_BOOTSTRAP_*` only when the users table is empty.
2. **Auth core.** config + structured logging + `/healthz` `/readyz`; Argon2id; HS256 JWT mint/verify (site-scoped claims, PRD §6); server-side sessions + cookie; CSRF + CORS middleware; rate limiting.
3. **Public flows.** signup → verify-email → login (global-then-single resolution, FR-3) → token refresh → logout. Then password reset (FR-10, `site` required).
4. **2FA + OAuth.** TOTP enroll/confirm/challenge/disable + backup codes; Google OAuth start/callback with signed single-use `state` carrying the site.
5. **Admin + RBAC.** user CRUD + `/promote` (block-with-conflicts); sites CRUD (seed default roles on create; block delete while non-empty); roles CRUD; grants.
6. **BE→BE.** `/introspect` and `/internal/sites/{key}/users` (service-secret).
7. **Frontend SPA.** public screens, self area (profile/security/sessions, multi_site site switcher), admin area (users/sites/roles, promote conflict UI). TanStack Query keys + invalidation per PRD §7.
8. **Backups + deploy.** Litestream → R2 (`auth/` prefix); Coolify apps + env; smoke-test fresh-build restore.

Write tests alongside each step (esp. the uniqueness matrix, login resolution, promotion conflicts, site-scoped token claims, and the §11 acceptance criteria). Every endpoint must match `openapi.yaml`.

## Local-dev seed data

After migrations, seed for development (skip in prod):

- **Superuser:** `AUTH_BOOTSTRAP_EMAIL` (e.g. `karel@tilcer.cz`) — env-seeded, god-mode.
- **Sample site:** `blog` ("Blog") with default roles `admin`, `editor`, `reader` (the template).
- **Second site:** `notes` ("Notes") with the same default roles — to exercise cross-site duplicate emails.
- **single_site user:** `writer@example.com` on `blog`, granted `blog-editor`.
- **single_site user (same email, different site):** `writer@example.com` on `notes`, granted `notes-reader` — proves the `UNIQUE(site_id,email)` rule and separate-accounts behavior.
- **multi_site user:** `ops@tilcer.cz` granted `blog-admin` + `notes-admin` — proves globally-reserved email + site switching via refresh.

This set lets you manually verify: site-scoped login on each site, the duplicate-email-across-sites case, a promotion-conflict (try promoting one `writer@example.com` to multi_site → expect the blocked conflict list), and `GET /internal/sites/blog/users`.

## Definition of done

- All §11 acceptance criteria pass; endpoints conform to `openapi.yaml`.
- `0001_init` applies cleanly on an empty DB and via Litestream restore; bootstrap superuser appears only when empty.
- Uniqueness matrix enforced (incl. the cross-type app-level check) under concurrent writes.
- Site-scoped JWTs verified via `/introspect` from a second service using the shared secret.
- Coolify deploy green; `/healthz` + `/readyz` live; R2 backup confirmed.
- Update `REGISTRY.md` (repo URL, status → live) when deployed.

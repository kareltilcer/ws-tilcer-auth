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

---

# V2 Addendum — Consumer-delegated login (2026-06-11)

> Read `CHANGELOG.md` and PRD §3.5 / FR-20–22 first. V1 is implemented; this addendum is the delta. Triggered by `fin` needing to host its own login UI (Mode B).

## What V2 adds

1. **Service clients** — per-service BE→BE secret **bound to one site**, replacing the single `AUTH_SERVICE_SECRET`.
2. **`/internal/login` (+ `/internal/login/mfa`)** — BE→BE credential verification, no cookie, account-keyed rate limit, TOTP proxied.
3. **`/internal/token/mint`** — BE→BE refresh: mint a fresh site-scoped JWT for a known `user_id`.
4. **Tightening** — `/introspect` and `/internal/sites/{key}/users` constrained to the caller's bound site.

## Build order (V2)

1. **Migration `0003_service_clients`** — create `service_clients` (PRD §5); optional `AUTH_SERVICE_CLIENTS_SEED` applied only when the table is empty. **First-run prerequisite:** the sites referenced by the seed must exist before boot (the seed runs after migrations but before the HTTP server starts). On a fresh prod deploy with no sites yet, boot once without the seed env, create the bound site via the admin GUI, then redeploy with `AUTH_SERVICE_CLIENTS_SEED` set.
2. **Service-client auth middleware** — replace `RequireServiceSecret` with `RequireServiceClient`: hash the presented `X-Service-Secret`, look it up in `service_clients` (constant-time), reject missing/disabled (`401`), put the client (+ bound site) in request context, bump `last_used_at`. Apply to the whole `/internal/*` + `/introspect` group.
3. **Scope existing BE→BE** — `/introspect` returns `active:false` when `token.site != client.site`; `/internal/sites/{key}/users` returns `403` when `key != client.site`.
4. **`/internal/token/mint`** — implement per the fin spec (≈80 lines), but derive/validate `site` against the **client's bound site** (not a free param): if `req.site != client.site` → `403`. Keep the single_site / multi_site / superuser rules and the `auth.token_mint` audit entry.
5. **`/internal/login` + `/internal/login/mfa`** — reuse the FR-3 credential-resolution and FR-5 MFA code paths; set **no cookie**; key the limiter on (client, email); `site` = client's bound site. Return `tokenResponse` or the MFA challenge.
6. **Admin service-client registry** — `GET/POST /admin/service-clients`, `DELETE /{id}`, `POST /{id}/rotate`; generate secret, store hash, return plaintext once. Add to the superuser admin GUI (a "Service clients" page).
7. **OpenAPI** — already updated to 0.4.0 in `handoff/openapi.yaml`; sync `backend/openapi.yaml`.

## fin migration (do this at cutover)

1. Deploy auth V2.
2. As superuser, create a service client `fin` bound to site `fin`; copy the one-time secret.
3. Set `FIN_AUTH_SERVICE_SECRET` to that secret in fin's Coolify env; remove the old shared `AUTH_SERVICE_SECRET`.
4. fin's `/internal/token/mint` body (`{user_id, site:"fin"}`) is unchanged — auth now validates `site` against the binding.
5. Smoke-test: fin `/login` (→ `/internal/login`) → `/me` → expire the bearer → confirm a silent `/internal/token/mint` refresh succeeds. Then disable the user in auth and confirm fin's session drops within ≤15 min.

## Tests (V2)

- **Service-client middleware:** unknown/disabled secret → `401`; valid secret resolves the right site; `last_used_at` updated.
- **mint matrix** (from the fin spec): happy paths single_site / multi_site / superuser; `403` single_site→other site; `403` multi_site without grant; `403` disabled; `403` unverified; `404` unknown user; `404` deleted user (no existence leak); `404` unknown site; `403` site ≠ caller's bound site; `422` missing fields; `400` bad JSON; `401` bad/missing client secret; audit row written.
- **`/internal/login`:** happy path (+JWT verifies for the site); MFA challenge → `/internal/login/mfa` completes; `401` bad password; `403` disabled/unverified; rate limit trips on (client, email) not IP; `403` if body `site` ≠ caller's.
- **Cross-client isolation:** a `blog` client secret cannot mint/login/list/introspect for site `fin`.
- **Scoped introspect/list:** foreign-site token → `active:false`; foreign `key` → `403`.

## Definition of done (V2)

- All V2 acceptance criteria (PRD §11) pass; endpoints conform to `openapi.yaml` 0.4.0.
- `AUTH_SERVICE_SECRET` fully removed; all BE→BE goes through service clients.
- `fin` runs Mode B end-to-end on its own service-client secret.
- `REGISTRY.md` updated.


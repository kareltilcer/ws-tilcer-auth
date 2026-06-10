# Project conventions (auth)

> Placeholder until the root tilcer `CLAUDE.md` is copied/symlinked here. Authoritative project conventions live at the org level; this file captures auth-specific guidance.

## Source of truth

- `handoff/PRD.md` — product/behavior spec (approved, v0.3).
- `handoff/openapi.yaml` — API contract (OpenAPI 3.1). Every backend handler must match it.
- `backend/openapi.yaml` — canonical copy used at build time (kept in sync with `handoff/openapi.yaml`).

## Backend conventions

- Go module: `github.com/tilcer/auth/backend`.
- Pure-Go SQLite via `modernc.org/sqlite` (no CGO). Build runs on plain `golang:alpine`.
- Migrations via Goose, embedded into the binary; ran on boot after a Litestream `restore -if-replica-exists`.
- Logging: stdlib `log/slog` JSON to stdout; one log per request with `request_id`, `method`, `path`, `status`, `latency_ms`, `user_id` (when known).
- IDs: UUIDv7 (sortable). Cursors on list endpoints are opaque UUIDv7 strings.
- Errors over the wire: `{ "error": "<code>", "detail": "<human>" }` per the OpenAPI `Error` schema.
- Cross-type email uniqueness (PRD §3.2) is enforced inside the write transaction in `internal/users` — the two partial unique indexes alone cannot express it.
- Site-scoped JWT claims (PRD §6): `aud == site == <site_key>`, `roles` are that site's roles only; superuser → `roles: ["*"]`.

## Frontend conventions

- React + TS + Vite. Router: `react-router-dom` v6. Data: `@tanstack/react-query`.
- All API requests go through `src/api/client.ts`: attaches JWT, sends `X-CSRF-Token`, sets `credentials: 'include'`, retries once on 401 via `POST /token/refresh`.
- Auth state: JWT held in memory only (never localStorage); session lives in the `session` HttpOnly cookie.
- Empty/loading/error states are explicit everywhere.

## Security baseline (do not regress)

- TOTP secrets AES-GCM encrypted at rest (`AUTH_TOTP_ENC_KEY`).
- All email/MFA/session tokens are stored as SHA-256 hashes, never plaintext.
- No user enumeration: uniform responses + a dummy Argon2id verify on unknown emails.
- Argon2id params from env (`AUTH_ARGON2_*`); rehash on login when params change.
- Cookies: `session` is `HttpOnly; Secure; SameSite=Lax`, host-only. `csrf` is `Secure; SameSite=Lax`, **not** HttpOnly, host-only.
- CSRF (double-submit) is required only on cookie-authenticated state-changing routes (`/token/refresh`, `/logout`).
- CORS allowlist is exact-match per `*.tilcer.cz` origin (never `*` with credentials).

## What to write (and not write)

- Tests alongside each handler, especially the uniqueness matrix, login resolution, promotion conflicts, and site-scoped JWT claims.
- Don't add features, abstractions, or fallbacks beyond what the PRD asks for. The PRD is intentionally tight; resist scope creep.

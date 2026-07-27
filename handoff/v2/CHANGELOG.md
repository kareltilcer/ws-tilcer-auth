# Auth — Changelog

Spec/PRD changelog for the auth service. Implementation lives in `ws-tilcer-auth`.

## V2.1 — 2026-07-27 — Recoverable soft-delete (issue #2)

**Why:** soft-delete was meant to be recoverable, but an admin could neither restore a soft-deleted account nor invite its email again — only a hard delete freed the address. Soft-delete now lives up to its name; hard-delete stays the permanent option.

**Added**

- **`POST /admin/users/{id}/restore`** — reverses a soft-delete. A verified account returns to `active`, an unverified one (invite never accepted) to `pending_verification`. Re-checks §3.2 uniqueness in the same transaction: `409` if another live account re-claimed the email, `422` if the target isn't soft-deleted.

**Changed**

- Soft-delete no longer reserves the email. `EnsureNoEmailConflict` dropped the outstanding-invite guard whose only effect was to block re-inviting a soft-deleted account — a live pending invite is still caught by its own (non-deleted) user row, so the §3.2 cross-type guarantee is unchanged.
- `GET /admin/users?status=deleted` now lists soft-deleted users (still hidden from the default list) so admins can find accounts to restore or re-invite.
- PRD **FR-12** and decision **D9** updated to document restore and recoverable soft-delete.

## V2 — 2026-06-11 (approved, implementation pending)

**Why:** the `fin` service needs to host its **own** login UI and own its **own** refresh session rather than redirecting users to `auth.tilcer.cz`. V1 only supported auth-hosted login (Mode A). V2 formally adds **consumer-delegated login (Mode B)** and the BE→BE surface it requires, with least-privilege credentials.

**Added**

- **Service clients (per-service BE→BE identity).** New `service_clients` table + `0003_service_clients` migration. Each consumer has its own high-entropy secret (stored hashed) **bound to exactly one site**. Replaces V1's single shared `AUTH_SERVICE_SECRET`. Admin registry: `GET/POST /admin/service-clients`, `DELETE /admin/service-clients/{id}`, `POST /admin/service-clients/{id}/rotate` (secret shown once). Optional first-run seed via `AUTH_SERVICE_CLIENTS_SEED`.
- **`POST /internal/login`** (+ **`POST /internal/login/mfa`**) — BE→BE credential verification for Mode B. No cookie set; rate-limited on (client, email); proxies TOTP; returns a site-scoped JWT or an MFA challenge.
- **`POST /internal/token/mint`** — BE→BE refresh: mint a fresh site-scoped JWT for a known `user_id` without auth's session cookie. single_site pinned to own site; multi_site needs a grant; superuser → `["*"]`; fails closed on disabled/deleted/unverified; writes `auth.token_mint` to `audit_log`.
- **PRD §3.5** (service clients + Mode A/B integration modes + trade-offs), **FR-20/21/22**, **D10/D11**, V2 acceptance criteria.
- OpenAPI: `serviceClient` security scheme, `BadRequest` (400) response, schemas `InternalLoginRequest`, `InternalMintRequest`, `ServiceClient`, `ServiceClientInput`, `ServiceClientWithSecret`.

**Changed**

- `/introspect` and `/internal/sites/{key}/users` are now **scoped to the calling client's bound site**: introspect returns `active:false` for a foreign-site token; list-users returns `403` if `key` ≠ the caller's site. Both authenticate as a `serviceClient` (was `serviceSecret`).
- OpenAPI security scheme `serviceSecret` → `serviceClient`. Spec version `0.3.1` → `0.4.0`.

**Removed / migration**

- **`AUTH_SERVICE_SECRET` (single shared secret) is removed.** Migration for `fin`: superuser creates a `fin` service client (bound to site `fin`) → copy the one-time secret into fin's `FIN_AUTH_SERVICE_SECRET` → deploy. fin's existing `/internal/token/mint` request body (`{user_id, site:"fin"}`) is unchanged; auth now validates `site` against the client's binding.

**Unchanged (compatibility)**

- JWT claim shape and TTL — minted tokens are identical to interactive ones (consuming backends need no change).
- All Mode A flows (`/login`, `/token/refresh`, `/oauth/google/*`, session cookie) — untouched. Google OAuth stays auth-hosted in both modes.

## V1 — 2026-06-05 (implemented in `ws-tilcer-auth`)

Initial approved spec: sites + per-site roles; account types superuser / multi_site / single_site; conditional email uniqueness; site-scoped HS256 JWTs (15 min) + 90-day sliding sessions; email+password (Argon2id) + TOTP 2FA + Google OAuth; auth-hosted login (Mode A); `/introspect` + `/internal/sites/{key}/users` on a single shared secret; Litestream→R2 backups. Implementation note: added a `site_key` field to `UserPublic` (spec synced to 0.3.1).

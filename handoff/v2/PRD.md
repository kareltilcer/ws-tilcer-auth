# PRD — Auth

> Status: **V2 (approved)** — V1 implemented; V2 adds consumer-delegated login (per-service BE→BE credentials, `/internal/login`, `/internal/token/mint`). Ready for implementation. · Owner: Karel · Last updated: 2026-06-11
> Companion spec: `openapi.yaml` (OpenAPI 3.1, v0.4.0) · Change log: `CHANGELOG.md`

> **V2 scope (see CHANGELOG.md):** a consumer site (e.g. `fin`) may host its **own** login UI and own its **own** refresh session, using auth purely as a BE→BE identity authority. This adds: a **service-client** identity (per-service secret **bound to a site**, replacing the single shared secret for least privilege); a BE→BE **login** surface (`/internal/login` + `/internal/login/mfa`); and a BE→BE **token mint** (`/internal/token/mint`). Existing `/introspect` and `/internal/sites/{key}/users` are tightened to the calling client's site.

## 1. Overview

- **One-line summary:** Central identity service for many **sites** — manages user accounts (scoped per site or across sites) and issues/validates site-scoped JWTs plus long-term sessions that every other frontend and backend relies on.
- **Type:** fe/be pair (management GUI + API). The API is also a microservice consumed by every other backend.
- **Subdomain:** `auth.tilcer.cz` (API). Management GUI served at `auth.tilcer.cz` (SPA) — see §7.
- **Exposure:** public. Login, signup, OAuth callback, and token endpoints must be reachable by browsers. BE→BE endpoints (`/introspect`, per-site user listing) are public-routed but gated by the service shared secret.
- **Consumers:**
  - End users (browser) — sign up / log in **to a specific site**, manage their own profile/2FA.
  - Admins (browser) — manage all users, sites, roles, grants, and **service clients** via the GUI.
  - Every other **frontend** — consumes a site-scoped JWT, obtained one of two ways (see *Integration modes* below).
  - Every other **backend** — verifies JWTs (via `/introspect`, or local verify) and may call BE→BE endpoints (login, token mint, introspection, "list users for my site") authenticated as a **service client**.

### Integration modes (how a consumer site logs users in)

A site picks one of two patterns; auth supports both:

- **Mode A — auth-hosted login (centralized).** The site's frontend redirects unauthenticated users to `auth.tilcer.cz`. Auth owns the login UI, the session cookie, and `POST /token/refresh`. Passwords, TOTP, and Google OAuth all live in auth; the site only ever holds JWTs. Simplest and most secure; the V1 default.
- **Mode B — consumer-delegated login.** The site hosts its **own** login page and owns its **own** refresh session (its own cookie + session store), calling auth BE→BE: `POST /internal/login` (+ `/internal/login/mfa`) to verify credentials, then `POST /internal/token/mint` to refresh the JWT without re-prompting. Auth remains the canonical identity store. **Google OAuth stays auth-hosted even in Mode B** (interactive redirect via `/oauth/google/start`). Trade-offs in §3.5/§8 — notably the consumer handles plaintext passwords in transit and owns its own revocation. Used by `fin`.
- **Depends on:**
  - **Email via Resend** (signup verification, password reset, invites). API key via Coolify env; generic SMTP retained as fallback.
  - **Google OAuth** (Sign in with Google). Client ID/secret via Coolify env.
  - No other internal service (auth is the root of the dependency graph).

### Terminology

- **Site** — a consumer application (e.g. `blog`, `notes`) that owns its own set of roles and its own users. (Distinct from the infrastructure "services" in the root `CLAUDE.md`; in the auth model the entity is a **site**.)
- **Role** — a named permission **within a site**. The authorization unit is the **(site, role) pair**: `blog-admin` and `notes-admin` are different even though both are named `admin`. A user may hold e.g. `site1-admin`, `site2-admin`, `site3-reader`.
- **Default role template** — the set of roles seeded into a new site at creation (proposed default: `admin`, `editor`, `reader`), fully editable per site afterward.

## 2. Goals & Non-Goals

**Goals**

- One auth backend serving many sites, each with an independent role set.
- Three account types (see §3): **superuser**, **multi_site**, **single_site**.
- Per-site authorization carried as **site-scoped** JWT claims so each backend authorizes against only its own site.
- Self-service signup (per site) *and* admin provisioning/management of accounts, sites, roles, and grants.
- Support email+password, optional TOTP 2FA, and Google OAuth.
- Let a site's own backend fetch the list of users relevant to that site (BE→BE).
- Be the reference implementation of the project's conventions (observability, migrations, backups, OpenAPI 3.1).

**Non-Goals (v1)**

- No passwordless magic links (SMTP used only for verification/reset/invite).
- No SSO/SAML/OIDC *provider* role for third parties.
- No OAuth providers beyond Google.
- No cross-site token (a token is always scoped to exactly one site; switching sites mints a new token).
- No fine-grained per-resource ACLs — authorization stops at the (site, role) pair.
- No org/team hierarchy above sites.

## 3. Users, Types & Roles

### 3.1 Account types

- **superuser** — god-mode access to everything (all sites, all admin functions). One is always seeded from env; additional superusers can be added. Email is globally unique/reserved.
- **multi_site** — a single identity with access to **multiple sites at once**, holding (site, role) grants across many sites. Email is globally unique/reserved.
- **single_site** — bound to exactly **one** site; may hold multiple roles **within that site**. Email is unique only **within its site**.

### 3.2 Email / login-name uniqueness (key rules)

`email` is the login name (one identifier).

- **single_site:** `UNIQUE(site_id, email)`. The same email may exist as separate accounts on **different** sites (treated as distinct users, each with its own password). Not allowed twice within one site.
- **multi_site / superuser:** email is **globally reserved** — no other account of *any* type, on *any* site, may use that email.
- **Consequence:** an email is either owned by one global (multi/super) account, **or** by one-or-more single_site accounts across distinct sites — never both. This keeps login resolution unambiguous.
- **Enforcement:** partial unique indexes (see §5) as DB backstops + an application-level cross-type check inside the write transaction (FR-1, FR-12, FR-18).

### 3.3 Roles

A **site** owns a set of **roles**. A user is granted zero or more roles **per site** (`user_roles` → `roles` → `sites`). Grants are emitted in the site-scoped JWT `roles` claim (§6). superuser is represented in tokens as `roles: ["*"]` (wildcard) and `type: superuser`; consuming backends treat that as full access.

### 3.4 Auth requirements for this service's own endpoints

- Public: signup (site-scoped), login (site-scoped), OAuth start/callback, password-reset request/confirm, token refresh, health.
- `single_site`/`multi_site` (own JWT): read/update own profile, change password, enroll/disable own TOTP, list/revoke own sessions.
- `superuser` (JWT with `type=superuser`): all `/admin/*` endpoints (users, sites, roles, grants, promotion, service clients).
- `serviceClient` (BE→BE): `/internal/login`, `/internal/login/mfa`, `/internal/token/mint`, `/introspect`, `/internal/sites/{key}/users` — each scoped to the calling client's bound site (§3.5).

### 3.5 Service clients (BE→BE identity)  *(V2)*

BE→BE callers authenticate as a **service client**, not with one global shared secret. This is the least-privilege replacement for V1's single `AUTH_SERVICE_SECRET`.

- A **service client** has its own high-entropy secret (presented as `X-Service-Secret`) and is **bound to exactly one site**. Auth stores only a hash of the secret; the plaintext is shown once at creation and lives in the consumer's Coolify env (e.g. `FIN_AUTH_SERVICE_SECRET`).
- **Every `/internal/*` and `/introspect` call is constrained to the client's bound site.** Mint/login only issue tokens for that site; `/internal/sites/{key}/users` only lists that site; `/introspect` reports `active:false` for a token whose `site` differs from the caller's.
- **Why this matters:** with one shared secret, any holder could mint a token for any user on any site — including a superuser `["*"]` token for *another* site. Binding a client to a site means a compromised consumer is contained to its own site (and site-scoped `aud` does the rest). superusers and multi_site users are still only minted for the client's site.
- Clients are provisioned by a superuser via the GUI (FR-20), or seeded on first run from env. Secrets are rotatable.

**Mode B trade-offs to accept (Mode A avoids all of these):**

- The consumer's backend receives users' **plaintext passwords** to forward to `/internal/login` — it must use TLS, never log or persist them, and discard immediately. (In Mode A the password only ever reaches auth.)
- The consumer reimplements its own **session + revocation**. A disabled/deleted user keeps a working JWT until expiry (≤15 min), after which the next mint fails closed and the consumer drops its session (§8). "Log out everywhere" spans auth + each consumer.
- **TOTP** must be proxied by the consumer (`/internal/login` → challenge → `/internal/login/mfa`). **Google OAuth is not delegated** — it stays auth-hosted.

## 4. Functional Requirements

### FR-1: Self-service signup (site-scoped)
- **Description:** A visitor creates a **single_site** account for a specific site.
- **Trigger:** User submits the signup form on a site's login page.
- **Inputs:** `site_id` (or site key), `email` (lowercased), `password` (≥12, denylist-checked), `display_name`.
- **Behaviour:** Validate site exists. Cross-type uniqueness check: reject if a global (multi/super) account already owns this email, or a single_site account already exists for `(site_id, email)`. Hash with **Argon2id**. Create `users` row `type=single_site`, `site_id=…`, `status=pending_verification`. Send verification email (single-use token, hashed, ~24 h). No session until verified.
- **Outputs:** `201` user public profile; verification email sent.
- **Errors:** `409` email already in use (per the rules above); `404` unknown site; `422` validation; `429` rate-limited.

### FR-2: Email verification
- As before: validate token hash, set `email_verified=true`, `status=active`, consume token; idempotent. `400/410` on invalid/expired.

### FR-3: Login (password, site-scoped)
- **Description:** Authenticate to a specific site; issue session + **site-scoped** JWT (subject to 2FA).
- **Inputs:** `site_id` (or key), `email`, `password`.
- **Behaviour / resolution order:**
  1. Find a **global** account (multi_site/superuser) with this `email`. If found → candidate. Verify password. Authorize site access: superuser always; multi_site must hold ≥1 grant on the requested site (else `403`).
  2. Else find the **single_site** account for `(site_id, email)`. Verify password.
  Always run a dummy Argon2id verify when no candidate, to avoid enumeration/timing leaks. Account must be `active` + `email_verified`. If the resolved account has TOTP enabled → return a single-use `mfa_token` and stop. Otherwise create a server-side **session** (256-bit token, hashed, 90-day sliding) as `httpOnly; Secure; SameSite=Lax` cookie and mint a **site-scoped** 15-min JWT for the requested site.
- **Outputs:** `200 { access_token, expires_in }` + `Set-Cookie: session` — OR `200 { mfa_required:true, mfa_token }`.
- **Errors:** `401` bad credentials (generic); `403` disabled / unverified / multi_site without access to that site; `404` unknown site; `429` throttled.

### FR-4: TOTP 2FA — enrollment
- Unchanged from prior draft: generate secret (encrypted at rest), return `otpauth://` URI; confirm with a 6-digit code; issue 10 single-use backup codes. `400` if already enabled; `422` invalid code.

### FR-5: TOTP 2FA — challenge at login
- Validate `mfa_token` (single-use, ~5 min). Verify TOTP (±1 step) or consume a backup code. On success issue session + the **site-scoped** JWT for the originally requested site. `401/422/429` as appropriate.

### FR-6: TOTP 2FA — disable
- Requires re-auth (password or current TOTP). Deletes secret + backup codes. `200`; `422` on re-auth failure.

### FR-7: Google OAuth sign-in (site-scoped)
- **Inputs:** `site_id` (carried through `state`), OAuth `code` + `state` on callback.
- **Behaviour:** `/oauth/google/start?site=…` builds the consent URL with a signed single-use `state` embedding the site + return URL. On callback: validate `state`, exchange `code`, verify ID token, read `sub`/`email`/`email_verified`. Account resolution:
  - If an `oauth_identities(google, sub)` exists → that user.
  - Else, apply the same uniqueness rules: if a **global** account owns the email → link to it; else look for a single_site account on the requested site with that email → link; else **create** a `single_site` user for the requested site (`active`, `email_verified=true`).
  - If the resolved account has TOTP → run FR-5 first.
  Issue session + site-scoped JWT. multi_site/superuser still require/skip site-access checks as in FR-3.
- **Errors:** `401` state/code invalid; `409` email collides with a verification-pending password account; `404` unknown site; `502` Google failure.

### FR-8: Token refresh (silent, site-selectable)
- **Description:** Exchange the session cookie for a fresh **site-scoped** JWT.
- **Inputs:** `session` cookie; optional `site` (id/key) — defaults to the login site. For `single_site` users `site` is fixed to their site (mismatch → `403`). For `multi_site`/`superuser`, `site` may be any site they can access → lets them switch sites without re-login.
- **Behaviour:** Validate session; slide expiry; re-read current grants for the target site; mint a new site-scoped JWT (so grant changes apply within ≤15 min).
- **Outputs:** `200 { access_token, expires_in }`.
- **Errors:** `401` invalid/expired session; `403` user lacks access to requested site; `404` unknown site.

### FR-9: Logout & session management
- `logout` revokes the current session + clears cookie. Users list active sessions (UA, IP, last-seen) and revoke individually / all-but-current. Session revocation immediate; outstanding site-scoped JWTs live out their ≤15-min window.

### FR-10: Password reset
- **Request requires `site`** (the reset form is always on a per-site page). Resolution: if a **global** (multi_site/superuser) account owns the email, target it; otherwise target the **single_site** account for `(site, email)`. Always returns `200` (no enumeration). Confirm sets a new Argon2id hash and **revokes all of that account's sessions**. `404` only for an unknown site.

### FR-11: Self profile
- Read/update own `display_name`; email change re-triggers verification and must re-satisfy the §3.2 uniqueness rules for the account's type.

### FR-12: Admin — user CRUD
- **Create:** admin chooses `type` (superuser/multi_site/single_site). `single_site` requires `site_id`. Provision via temp password or invite email. Optional initial (site, role) grants. Enforces §3.2 uniqueness for the chosen type (global accounts: email globally free; single_site: free within its site).
- **List/filter:** by `type`, `status`, `site_id`, email prefix; paginated. Soft-deleted users are excluded by default and only appear when `status=deleted` is requested explicitly.
- **Update:** `status` (disable → block login + revoke sessions), `display_name`. (Type changes go through FR-18.)
- **Delete:** soft by default (`status=deleted`); hard behind `?hard=true`. A soft-delete never reserves the email — it can be **invited again** (a new account) or the deleted account can be **restored** (see below). Only hard-delete is irreversible.
- **Restore:** `POST /admin/users/{id}/restore` reverses a soft-delete. A verified account returns to `active`, an unverified one (invite never accepted) to `pending_verification`. The §3.2 uniqueness rule is re-checked in the same transaction, so a restore is blocked with `409` if another live account has since claimed the email.
- **Errors:** `403` non-superuser; `404`; `409` uniqueness violation / email re-claimed on restore; `422` restoring a user that isn't soft-deleted.

### FR-13: Admin — sites registry
- **Create site:** `key` (slug, unique), `name`, optional `description`, optional `default_roles` override. On create, **seed the default role template** (proposed `admin`, `editor`, `reader`, or the provided override) as that site's initial roles.
- CRUD of `sites`. **Deletion is blocked while the site is non-empty** — if any single_site users or role grants still reference it, return `409` with the counts/list so the admin reassigns or removes them first. Only an empty site (no users, no grants; its seeded roles are removed with it) can be deleted.
- **Errors:** `403`; `409` duplicate key (create) / site not empty (delete).

### FR-14: Admin — roles registry (per site)
- CRUD of roles scoped to a site. `(site_id, key)` unique. Admin can edit the seeded defaults or add/remove roles per site. `403`; `404` unknown site; `409` duplicate role.

### FR-15: Admin — role grants
- Grant/revoke a user's (site, role). Identify the role by `role_id` or `{site_key, role_key}`. Reflected in the user's **next** site-scoped JWT (≤15 min). Records `granted_by`, `granted_at`. For `single_site` users, all grants must belong to their bound site (else `422`). `403`; `404`.

### FR-16: Token introspection (BE→BE)
- Authenticated as a **service client** (§3.5) + `{ token }`. Verify HS256 + expiry; return `{ active, sub, email, type, site, roles, exp }` (site-scoped). **Scoped:** if the token's `site` differs from the caller's bound site, return `active:false` (a client may only introspect its own site's tokens). Recommended verification path so the signing secret need not be distributed. `401` bad/missing client secret.

### FR-17: List users for a site (BE→BE)
- **Description:** A site's own backend fetches all users **relevant to that site**.
- **Trigger:** Backend calls as a service client + a site key.
- **Inputs:** `site` (path) — **must equal the caller's bound site** (else `403`); optional `include_superusers` (default true), pagination.
- **Behaviour:** Return all users who can access the site: every `single_site` user bound to it, every `multi_site` user with ≥1 grant on it, and (unless excluded) all `superuser`s. Each item includes the user's roles **on that site**.
- **Outputs:** `200` paged list of `{ user, roles[] }`.
- **Errors:** `401` bad/missing client secret; `403` site ≠ caller's bound site; `404` unknown site.

### FR-18: Admin — change account type / promotion
- **Description:** Convert between account types, notably `single_site → multi_site` (and `→ superuser`).
- **Trigger:** Admin action in the GUI.
- **Behaviour:** Target type `multi_site`/`superuser` requires the email to be **globally free** apart from this account. Run the cross-type conflict check; if any other account (single_site on any site, or another global) shares the email, **block** and return the conflicting accounts so the admin can rename/delete them first. On success: set `type`, clear `site_id` (sites now derive from grants); existing grants are retained. Demotion `multi_site → single_site` requires specifying the target `site_id` and that all retained grants belong to it.
- **Outputs:** `200` updated user; or `409` with `conflicts: [UserPublic…]`.
- **Errors:** `403`; `404`; `409` conflicts.

### FR-19: Health probes
- `GET /healthz`, `GET /readyz` (SQLite ping) per baseline.

### FR-20: Admin — service-client registry  *(V2)*
- **Description:** Superuser manages BE→BE consumer credentials.
- **Trigger:** Admin GUI.
- **Inputs:** create (`key` slug e.g. `fin`, `name`, `site_id` it is bound to); rotate; delete.
- **Behaviour:** **Create** generates a high-entropy secret, stores only its hash, binds it to `site_id`, and returns the **plaintext once** (never retrievable again). **Rotate** issues a new secret (old one invalid immediately), returns it once. **Delete** revokes the client. `last_used_at` is recorded on each authenticated call. A client is bound to exactly one site (v1; multi-site bindings can be added later via a join table).
- **Outputs:** `201`/`200` with the client; create/rotate additionally return `{ secret }` once.
- **Errors:** `403` non-superuser; `404`; `409` duplicate key.

### FR-21: BE→BE login (delegated)  *(V2)*
- **Description:** Verify a user's credentials on behalf of a consumer that hosts its own login UI, and mint the first site-scoped JWT.
- **Trigger:** Consumer backend calls as a service client when a user submits the consumer's login form.
- **Inputs:** service-client secret; `{ email, password }`. The **site is the caller's bound site** (an optional `site` in the body must match it, else `403`).
- **Behaviour:** Identical credential resolution + checks to FR-3 (global-then-single, dummy verify, `active` + `email_verified`), but **no cookie is set** and **rate limiting is keyed on (client, email)/(client, site) — not on IP** (the client IP is the consumer's server). If the resolved account has TOTP → return `{ mfa_required:true, mfa_token }` (the consumer presents the challenge and calls `/internal/login/mfa` with `{ mfa_token, code|backup_code }`). Otherwise mint and return a site-scoped JWT. **Google OAuth is not available here** — direct the user to auth-hosted `/oauth/google/start` instead.
- **Outputs:** `200 { access_token, token_type, expires_in, site }` — OR `200 { mfa_required:true, mfa_token }`.
- **Errors:** `400` malformed; `401` bad credentials **or** bad/missing client secret; `403` disabled / unverified / site≠caller's; `422` missing fields; `429` throttled (per client+account).

### FR-22: BE→BE token mint  *(V2)*
- **Description:** Mint a fresh site-scoped JWT for an **already-known** user, without auth's session cookie — the refresh complement to FR-21 for Mode B consumers that own their session lifecycle.
- **Trigger:** Consumer backend calls as a service client when its own session is valid but the cached JWT has expired.
- **Inputs:** service-client secret; `{ user_id, site }` — `site` **must equal the caller's bound site** (else `403`).
- **Behaviour:** Resolve user; require not-deleted, not-disabled, email-verified. **single_site** users only mint for their own site; **multi_site** users must hold ≥1 grant on the site; **superuser** → `roles:["*"]`. Re-read grants live, then mint (same claims/TTL as FR-3). Write an `audit_log` entry `auth.token_mint` (actor = the user; `via=service`, `client=<key>`). No per-user throttle beyond the per-client BE→BE limiter.
- **Outputs:** `200 { access_token, token_type, expires_in, site }`.
- **Errors:** `400` malformed; `401` bad/missing client secret; `403` disabled / unverified / `single_site` requesting another site / `multi_site` without a grant / site≠caller's; `404` unknown user (incl. deleted — do not leak existence) or unknown site; `422` missing fields; `500` DB/sign error.

## 5. Data Model

SQLite (embedded), Goose migrations. Timestamps UTC ISO-8601. IDs UUIDv7 (sortable) unless noted.

**users**
- `id` PK · `email` TEXT NOT NULL (lowercased) · `email_verified` BOOL · `password_hash` TEXT NULL (NULL for OAuth-only) · `display_name` TEXT · `type` TEXT CHECK in (`superuser`,`multi_site`,`single_site`) · `site_id` TEXT NULL FK→sites (set **iff** `type=single_site`) · `status` TEXT CHECK in (`pending_verification`,`active`,`disabled`,`deleted`) · `totp_secret_enc` BLOB NULL · `totp_confirmed_at` TIMESTAMP NULL · `created_at` · `updated_at`
- **Uniqueness (partial indexes):**
  - `CREATE UNIQUE INDEX ux_users_global_email ON users(email) WHERE type IN ('multi_site','superuser') AND status <> 'deleted';`
  - `CREATE UNIQUE INDEX ux_users_site_email ON users(site_id, email) WHERE type = 'single_site' AND status <> 'deleted';`
  - Cross-type exclusion (a global email blocking single_site reuse, and vice versa) is enforced by an **app-level check in the write transaction** — the two indexes alone can't express it.
- `CHECK (type = 'single_site') = (site_id IS NOT NULL)` — single_site rows always have a site; global rows never do.
- Index: `idx_users_status`, `idx_users_type`.

**sites** (formerly "services")
- `id` PK · `key` TEXT UNIQUE (slug) · `name` TEXT · `description` TEXT NULL · `created_at`.

**roles**
- `id` PK · `site_id` FK→sites ON DELETE CASCADE · `key` TEXT · `name` TEXT · `created_at`
- Unique: `(site_id, key)`.

**user_roles**
- `user_id` FK ON DELETE CASCADE · `role_id` FK ON DELETE CASCADE · `granted_by` FK→users NULL · `granted_at`
- PK `(user_id, role_id)`; Index `(user_id)`, `(role_id)`. (Each role belongs to a site, so the (site, role) pair is captured via `role_id`.)

**oauth_identities**
- `id` PK · `user_id` FK ON DELETE CASCADE · `provider` TEXT (`google`) · `provider_user_id` TEXT · `created_at`
- Unique `(provider, provider_user_id)`; Index `(user_id)`.

**backup_codes** — `id` PK · `user_id` FK · `code_hash` TEXT · `used_at` NULL · `created_at`. Index `(user_id)`.

**sessions**
- `id` PK · `user_id` FK ON DELETE CASCADE · `token_hash` TEXT UNIQUE (SHA-256 of cookie) · `last_site_id` TEXT NULL (last site a token was minted for; convenience) · `user_agent` · `ip` · `created_at` · `last_seen_at` · `expires_at` · `revoked_at` NULL
- Index `idx_sessions_user`, `idx_sessions_token_hash` (unique).

**email_tokens** — `id` PK · `user_id` FK · `kind` TEXT (`verify`,`reset`,`invite`) · `token_hash` TEXT UNIQUE · `expires_at` · `consumed_at` NULL · `created_at`. Index `(user_id, kind)`.

**mfa_challenges** — `id` PK · `user_id` FK · `site_id` TEXT (site the login targeted) · `token_hash` TEXT UNIQUE · `expires_at` · `consumed_at` NULL · `created_at`.

**audit_log** — `id` PK · `actor_user_id` NULL · `action` · `target` · `meta` JSON · `created_at`. Append-only.

**service_clients** *(V2)* — `id` PK · `key` TEXT UNIQUE (slug, e.g. `fin`) · `name` TEXT · `secret_hash` TEXT (SHA-256 of the secret; constant-time compared) · `site_id` TEXT FK→sites ON DELETE CASCADE · `status` TEXT CHECK in (`active`,`disabled`) DEFAULT `active` · `last_used_at` TIMESTAMP NULL · `created_at`. Index `(secret_hash)` for lookup. Bound 1:1 to a site in v1.

**Default-role seeding:** site creation (FR-13) inserts the default role template into `roles` for the new `site_id` within the same transaction. Template lives in code (`{admin, editor, reader}`) and may be overridden per create.

**Goose notes:** `0001_init` creates all V1 tables, partial indexes, and the type/site CHECKs, and seeds the bootstrap **superuser** from env when the users table is empty. `0002_mfa_attempts` adds the V1 MFA-attempt counter. **`0003_service_clients`** *(V2)* adds the `service_clients` table; the boot path applies `AUTH_SERVICE_CLIENTS_SEED` after migrations when the table is empty (sites referenced by the seed must already exist — see HANDOFF.md). Future migrations: more OAuth providers, magic-link tokens.

## 6. API Surface

Full detail in `openapi.yaml`. Groups:

- **Public auth:** `POST /signup`, `POST /verify-email`, `POST /login`, `POST /login/mfa`, `GET /oauth/google/start`, `GET /oauth/google/callback`, `POST /password/reset-request`, `POST /password/reset-confirm`, `POST /token/refresh`.
- **Self (JWT):** `GET/PATCH /me`, `POST /me/password`, `POST /me/totp/start|confirm|disable`, `GET /me/sessions`, `DELETE /me/sessions/{id}`, `POST /logout`.
- **Admin (JWT, superuser):** `GET/POST /admin/users`, `GET/PATCH/DELETE /admin/users/{id}`, `POST /admin/users/{id}/promote`, `POST/DELETE /admin/users/{id}/roles`, `GET/POST /admin/sites`, `GET/PATCH/DELETE /admin/sites/{id}`, `GET/POST /admin/sites/{id}/roles`, `PATCH/DELETE /admin/roles/{id}`, **`GET/POST /admin/service-clients`, `DELETE /admin/service-clients/{id}`, `POST /admin/service-clients/{id}/rotate` *(V2)*`**.
- **BE→BE (serviceClient):** `POST /introspect`, `GET /internal/sites/{key}/users`, **`POST /internal/login`, `POST /internal/login/mfa`, `POST /internal/token/mint` *(V2)***.
- **Health (public):** `GET /healthz`, `GET /readyz`.

**Auth per endpoint:** `security: []` for public + health; `bearerAuth` for self/admin (admin additionally requires `type=superuser`); `serviceClient` (per-service secret, §3.5) for `/introspect` and `/internal/*`, each scoped to the caller's bound site. Session cookie used implicitly by `/token/refresh` and `/logout`.

**Site-scoped JWT claims (HS256):**
```
{
  "iss": "auth.tilcer.cz",
  "aud": "<site_key>",                 // the site this token is for
  "sub": "<user uuid>",
  "email": "user@example.com",
  "name": "Display Name",
  "type": "superuser" | "multi_site" | "single_site",
  "site": "<site_key>",                // explicit, == aud
  "roles": ["admin","editor"],         // roles for THIS site; superuser => ["*"]
  "iat": <epoch>, "exp": <iat + 900>, "jti": "<uuid>"
}
```
A consuming backend for site X validates `aud/site == X` and reads `roles` (treating `["*"]`/`type=superuser` as full access). `exp` = 15 min.

**Conventions:** list endpoints support `?limit=&cursor=` (UUIDv7 cursor), `?sort=` (whitelisted), and field filters. Errors use the shared `Error { error, detail }` schema; conflict responses on promotion add a `conflicts` array.

## 7. Frontend (Management GUI)

React + TS + TanStack Query SPA. Login/signup screens are **site-aware** (the site is supplied by the originating app or chosen on a multi-site login).

**Self area**

- **Login / Signup / Verify / Reset** (public, site-scoped). States: idle, submitting, error (inline), success/redirect.
- **Profile** — display name, email; **Security** — 2FA enroll (QR + confirm), backup codes (shown once), disable; sessions list with revoke. multi_site users see a **site switcher** (re-mints a token via refresh).

**Admin area (superuser)**

- **Users** — paginated table filterable by `type`, `status`, `site`; create/invite drawer (pick type; single_site requires a site); edit status; **promote** flow that surfaces the conflict list when blocked; per-user (site, role) grant matrix.
- **Sites** — CRUD; on create, shows the default role template (editable before/after).
- **Roles** — per-site role CRUD.

**Data fetching (TanStack Query):**

- Query keys: `['me']`, `['me','sessions']`, `['admin','users',{filters}]`, `['admin','user',id]`, `['admin','sites']`, `['admin','site',id,'roles']`.
- Invalidation: grant/role/site mutations invalidate the relevant list/detail keys.
- Shared fetch wrapper attaches the JWT and, on `401`, calls `POST /token/refresh` (for the current site) once and retries; on failure redirects to login.
- Explicit empty / loading / error states everywhere.

## 8. Non-Functional Requirements

- **Observability:** baseline — `GET /healthz`, `GET /readyz` (SQLite ping), structured JSON logs to stdout, per-request log (method, path, status, latency, request id). Auth events (login success/fail, grants, promotions) logged + `audit_log`.
- **Performance:** personal-scale. Targets: p95 < 50 ms for refresh/introspect/list-users, < 250 ms for login (Argon2id-dominated; tuned to ~100–250 ms).
- **Security (general):** TOTP secrets AES-GCM at rest; all email/MFA/session tokens stored hashed (SHA-256); the §3.2 uniqueness checks run inside the write transaction to avoid races; input validation everywhere; no enumeration (uniform responses + dummy verify); secrets via Coolify env only; HTTPS via Coolify.
- **Password hashing (Argon2id):** defaults `memory=64 MiB, iterations=3, parallelism=2, salt=16 B, key=32 B` — tune iterations/memory so one hash costs ~100–250 ms on the droplet. Overridable via `AUTH_ARGON2_*` env. Re-hash on login when params change.
- **Cookies:** `session` — `HttpOnly; Secure; SameSite=Lax; Path=/`, **host-only** on `auth.tilcer.cz` (no `Domain`), `Max-Age = AUTH_SESSION_TTL_DAYS`. `csrf` — `Secure; SameSite=Lax`, **not** HttpOnly (read by JS), host-only.
- **CSRF:** double-submit token. Cookie-authenticated state-changing routes (`/token/refresh`, `/logout`) require a matching `X-CSRF-Token` header **and** an `Origin`/`Referer` allowlist check. Bearer-authenticated routes need no CSRF (no ambient cookie auth).
- **CORS (cross-subdomain):** explicit per-origin allowlist of `*.tilcer.cz` (echo the matching `Origin`, never `*` with credentials), `Access-Control-Allow-Credentials: true`, `Vary: Origin`, allow methods `GET,POST,PATCH,DELETE` and headers `Authorization, Content-Type, X-CSRF-Token`. Other-subdomain frontends reach `/token/refresh` and `/logout` as **same-site** (shared `tilcer.cz`) requests, so the `Lax` session cookie is sent; FE fetches use `credentials: 'include'`.
- **Rate limiting (defaults, env-tunable via `AUTH_RATELIMIT_*`):** login 5/account and 20/IP per 15 min (soft lockout + backoff); signup 5/IP per hour; MFA verify 5 per `mfa_token` then invalidate, 10/account per 15 min; password-reset request 3/email and 10/IP per hour; token refresh 60/session per min; `/introspect` 100/s per client. *(V2)* `/internal/login` is keyed on **(client, email)** — 5/account per 15 min (no IP key, since the IP is the consumer's server); `/internal/token/mint` is capped by the per-client BE→BE limiter only (the consumer is trusted with its secret). `429` with `Retry-After`.
- **BE→BE secrets *(V2)*:** service-client secrets are high-entropy (≥32 bytes), stored only as a hash, constant-time compared, bound to one site (§3.5), and rotatable. Mode B consumers receive users' plaintext passwords on `/internal/login` — they must use TLS, never log/persist them, and discard immediately.
- **Backup:** Litestream → Cloudflare R2 prefix `auth/`. Fresh build restores DB from R2 before serving; bootstrap superuser seeded only if users table is empty after restore.

## 9. Configuration

Env vars (values in Coolify):

- `AUTH_JWT_SECRET` — HS256 signing secret (256-bit).
- `AUTH_SERVICE_CLIENTS_SEED` *(V2)* — optional first-run seed of service clients, format `key:site_key:secret[,…]` (e.g. `fin:fin:<secret>`); applied only when `service_clients` is empty. Primary provisioning path is the admin GUI (FR-20). **Replaces V1's single `AUTH_SERVICE_SECRET`** (removed — see CHANGELOG migration).
- `AUTH_TOTP_ENC_KEY` — 32-byte AES-GCM key for TOTP secrets.
- `AUTH_DB_PATH` — SQLite file path (persisted volume).
- `AUTH_BOOTSTRAP_EMAIL` (+ `AUTH_BOOTSTRAP_PASSWORD` or invite) — initial **superuser** seed.
- `AUTH_DEFAULT_ROLES` — optional override of the default role template (default `admin,editor,reader`).
- `AUTH_BASE_URL` — the **API** origin (JWT `iss` + Google OAuth callback registration). In a split deploy where the API is fronted under `/api`, this is `https://auth.tilcer.cz/api`.
- `AUTH_APP_URL` — the **SPA** origin that emailed links (invite / verify-email / password-reset-confirm) and post-login OAuth redirects point to, e.g. `https://auth.tilcer.cz` (no `/api`). Defaults to `AUTH_BASE_URL` when unset (single-origin deploys). Must NOT carry the `/api` prefix, or invite/verify/reset links 404 against the backend.
- `AUTH_ALLOWED_ORIGINS` — CORS allowlist (`https://*.tilcer.cz`).
- `AUTH_SESSION_TTL_DAYS` — session sliding window (default `90`).
- `AUTH_ARGON2_MEMORY_KIB` / `AUTH_ARGON2_ITERATIONS` / `AUTH_ARGON2_PARALLELISM` — password-hash tuning (defaults `65536` / `3` / `2`).
- `AUTH_RATELIMIT_*` — optional overrides of the §8 rate-limit defaults.
- `RESEND_API_KEY` — transactional email (Resend). `MAIL_FROM` — sender address.
- `SMTP_HOST/PORT/USER/PASS/FROM` — optional SMTP fallback if Resend is unavailable.
- `GOOGLE_OAUTH_CLIENT_ID` / `GOOGLE_OAUTH_CLIENT_SECRET`.
- `LITESTREAM_*` / R2 creds.

**BE→BE *(V2)*:** per-service-client secrets (stored hashed in `service_clients`, §3.5) gate `/introspect` + `/internal/*`, each scoped to the client's bound site. Each consumer holds its own secret in its env (e.g. `FIN_AUTH_SERVICE_SECRET`). The JWT signing secret is **not** distributed; verification goes through `/introspect` (§10 D1).

## 10. Resolved Decisions

All open questions were resolved with Karel on 2026-06-05:

- **D1 — JWT verification by other backends:** other backends verify via **`POST /introspect`** (service-secret gated). The HS256 signing secret never leaves auth. Local-verify (distributing `AUTH_JWT_SECRET`) remains available per backend if a high-traffic service opts in; EdDSA stays a future option.
- **D2 — Default role template:** new sites seed **`admin, editor, reader`** (`AUTH_DEFAULT_ROLES` overrides; editable per site).
- **D3 — GUI hosting:** a **single role-gated SPA** at `auth.tilcer.cz` serving both the self-service and superuser-admin areas.
- **D4 — Email provider:** **Resend** (`RESEND_API_KEY`), generic SMTP retained as fallback.
- **D5 — Admin-created accounts:** default to **invite link** (user sets own password); temp-password remains an option.
- **D6 — Password reset:** the request **requires `site`**; resolves to the global account if the email is global, else the single_site account for `(site, email)`.
- **D7 — Site deletion:** **blocked while non-empty** — `409` with counts/list until single_site users and grants are removed/reassigned; only an empty site can be deleted.
- **D8 — multi_site site switching:** **one session**, switch sites by re-minting via `POST /token/refresh` with `site`; no re-login.
- **D9 — User deletion / session lifetime:** user delete is **soft** by default (`?hard=true` for hard). Soft-delete is **recoverable** — the email frees up immediately for a fresh invite, and the account itself can be restored via `POST /admin/users/{id}/restore`; only hard-delete is permanent. Session is a **90-day sliding** window (`AUTH_SESSION_TTL_DAYS`).

**V2 (2026-06-11):**

- **D10 — BE→BE identity:** **per-service-client secrets, each bound to one site** (§3.5), replacing V1's single shared `AUTH_SERVICE_SECRET`. All `/internal/*` and `/introspect` calls are constrained to the caller's bound site (least privilege; contains a compromised consumer).
- **D11 — Consumer-delegated login (Mode B):** formally supported. Adds `/internal/login` (+ `/internal/login/mfa`, account-keyed rate limit, TOTP proxied) and `/internal/token/mint`. Google OAuth stays auth-hosted; consumers handle plaintext passwords in transit and own their own session + revocation (accepted trade-offs, §3.5/§8).

## 11. Acceptance Criteria

- [ ] PRD + `openapi.yaml` reviewed and approved; open questions resolved.
- [ ] Goose `0001_init` creates all §5 tables, partial unique indexes, type/site CHECKs; seeds bootstrap **superuser** when empty.
- [ ] **Uniqueness rules** hold: single_site duplicates allowed across sites but not within a site; multi_site/superuser emails globally reserved; cross-type collisions blocked atomically.
- [ ] **Site-scoped login** (FR-3) resolves global-then-single, enforces multi_site site-access, and issues a JWT whose `aud/site/roles` match the requested site.
- [ ] TOTP enroll/confirm/challenge/disable incl. backup codes.
- [ ] Google OAuth creates/links per the §3.2 rules and respects TOTP.
- [ ] `/token/refresh` mints a fresh site-scoped JWT, supports `site` switching for multi_site/superuser, and reflects current grants; logout + session revocation work.
- [ ] Admin can CRUD users (all types), sites (with default-role seeding), roles, and grants; non-superuser → `403`.
- [ ] **Promotion** single_site → multi_site blocks with a `conflicts` list when the email is used elsewhere, and succeeds when free.
- [ ] `POST /introspect` returns site-scoped claims; `GET /internal/sites/{key}/users` lists all users relevant to a site (single_site of that site + multi_site with grants + superusers), each with their roles on that site; both reject a bad service secret.
- [ ] Baseline observability + rate limiting present.
- [ ] Litestream→R2 (`auth/`) configured; fresh-build restore verified.
- [ ] Service registered in `REGISTRY.md`.

**V2 additions:**

- [ ] `0003_service_clients` migration creates `service_clients`; optional `AUTH_SERVICE_CLIENTS_SEED` applies only when empty.
- [ ] Superuser can create/rotate/delete service clients; the secret is shown once and only its hash is stored.
- [ ] BE→BE calls authenticate as a service client and are **scoped to the bound site**: mint/login only for that site; `/internal/sites/{key}/users` rejects a foreign `key` (`403`); `/introspect` returns `active:false` for a foreign-site token.
- [ ] `POST /internal/login` verifies credentials (global-then-single), sets **no cookie**, is rate-limited on (client, email), proxies TOTP via `/internal/login/mfa`, and returns a site-scoped JWT.
- [ ] `POST /internal/token/mint` mints a fresh site-scoped JWT for a known `user_id`: single_site pinned to own site, multi_site needs a grant, superuser → `["*"]`; fails closed on disabled/deleted/unverified; writes `auth.token_mint` to `audit_log`.
- [ ] A second consumer using a different client secret cannot mint/list/introspect for another client's site.
- [ ] `fin` migrated from the shared secret to its own service client; full Mode B loop (login → mint refresh) verified.

## 12. Changelog

Full detail in `CHANGELOG.md`.

- **V2 (2026-06-11)** — Consumer-delegated login (Mode B). Per-service-client BE→BE identity bound to a site (replaces the single `AUTH_SERVICE_SECRET`); `/internal/login` + `/internal/login/mfa`; `/internal/token/mint`; `/introspect` + `/internal/sites/{key}/users` scoped to the caller's site; `service_clients` table + `0002` migration; admin service-client registry; OpenAPI → 0.4.0. Triggered by the `fin` service needing to host its own login UI.
- **V1 (2026-06-05)** — Initial approved spec: sites + per-site roles, three account types, site-scoped HS256 JWTs + sessions, email/password + TOTP + Google OAuth, auth-hosted login (Mode A). Implemented in `ws-tilcer-auth`.

# Auth — Decisions & Notes

> Working notes for the auth service. Drafts in `PRD.md` + `openapi.yaml`. Status: **awaiting Karel's review**.

## Decisions (interview, 2026-06-05)

- **Provisioning:** both self-service signup *and* admin provisioning/management.
- **Auth methods (v1):** email + password (Argon2id), TOTP 2FA (optional, with backup codes), Google OAuth. *No* magic links.
- **JWT signing:** HS256 (symmetric), 15-min expiry. Long-term auth via server-side session cookie.

## Decisions — multi-site identity model (2026-06-05, follow-up)

- **Sites** own roles *and* users. The auth model entity is a **site** (renamed from the earlier "services"); the (site, role) pair is the authorization unit. New sites seed a **default role template** (`admin, editor, reader`, overridable per site, editable after).
- **Account types:** `superuser` (god-mode, env-seeded + addable), `multi_site` (many sites at once), `single_site` (bound to one site).
- **Email/login uniqueness:**
  - `single_site`: unique **within a site** only — `UNIQUE(site_id, email)`. Same email may exist as separate accounts on *different* sites. *(Q1 answer.)*
  - `multi_site`/`superuser`: email **globally reserved** — no other account, any type, anywhere may reuse it. *(Q2 answer.)*
  - Cross-type exclusion enforced by an app-level check inside the write transaction, with partial unique indexes as DB backstops.
- **Login is site-scoped:** request carries `site` + email + password; resolves global-account-first, else the single_site account for `(site, email)`.
- **Promotion** `single_site → multi_site/superuser`: if the email is used by any other account, **block and return the conflict list** for the admin to resolve; succeed when free. *(Q3 answer.)*
- **Tokens are site-scoped:** a JWT covers exactly one site (`aud`=`site`=site key, `roles`=that site's roles; superuser → `["*"]`). multi_site/superuser switch sites by re-minting via `/token/refresh?site=…` from one session — no re-login. *(Q4 answer.)*
- **BE→BE per-site user list:** `GET /internal/sites/{key}/users` (service-secret) returns everyone relevant to a site (its single_site users + multi_site users granted on it + superusers), each with their roles on that site.

## Key design points

- **HS256 + BE→BE verification.** `/introspect` (gated by `X-Service-Secret`) is the default validation path so `AUTH_JWT_SECRET` never leaves auth. Local verify (distribute the secret) stays available per-backend. (EdDSA + public key remains an easy switch.)
- **Session vs JWT.** Session cookie (30-day sliding, hashed) is the source of truth; the site-scoped JWT is a ≤15-min cache of claims. Grant changes propagate on next refresh; session revocation is immediate, outstanding JWTs live out their window.
- **No enumeration.** Uniform responses + dummy Argon2id verify on unknown emails.
- **Secrets at rest.** TOTP secrets AES-GCM encrypted; all email/MFA/session tokens hashed.

## Resolved decisions (2026-06-05) — mirror of PRD §10

1. **JWT verification:** other backends use `POST /introspect` (service-secret gated); signing secret stays in auth. Local-verify available per-backend if needed.
2. **Default roles:** `admin, editor, reader` (overridable via `AUTH_DEFAULT_ROLES`).
3. **GUI:** single role-gated SPA at `auth.tilcer.cz`.
4. **Email:** Resend (`RESEND_API_KEY`); SMTP fallback retained.
5. **Admin-created accounts:** invite link by default; temp password optional.
6. **Password reset:** `site` required; global account wins, else single_site on `(site, email)`.
7. **Site deletion:** blocked while non-empty (409 with counts); only empty sites delete.
8. **multi_site switching:** one session, `POST /token/refresh` with `site`; no re-login.
9. **User delete / session:** soft-delete default (`?hard=true` for hard); 90-day sliding session (`AUTH_SESSION_TTL_DAYS`).

## V2 decisions (2026-06-11)

- **D10 — per-service-client secrets bound to a site**, replacing the single `AUTH_SERVICE_SECRET`; all `/internal/*` + `/introspect` scoped to the caller's site (least privilege).
- **D11 — consumer-delegated login (Mode B)** formalized: `/internal/login` (+mfa) + `/internal/token/mint`; Google OAuth stays auth-hosted; consumers handle plaintext passwords in transit and own their session/revocation.
- Triggered by `fin` hosting its own login UI. Full detail in `CHANGELOG.md`; spec at openapi 0.4.0.

## Next steps

1. ~~Karel reviews PRD + openapi.yaml; resolve open questions.~~ V1 done.
2. ~~Implement V1 with Claude Code.~~ Done — `ws-tilcer-auth`.
3. **Implement V2** (see `HANDOFF.md` V2 addendum): `0002_service_clients` migration → service-client middleware → scope introspect/list → mint → internal login → admin registry. Then migrate `fin` to its own client secret.

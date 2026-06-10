# auth — central identity service

Central identity for `*.tilcer.cz` sites. Issues site-scoped HS256 JWTs (15 min) and 90-day sliding server-side sessions. Supports email+password (Argon2id), TOTP 2FA with backup codes, and Google OAuth.

- **PRD:** `handoff/PRD.md`
- **OpenAPI:** `handoff/openapi.yaml` (canonical copy lives at `backend/openapi.yaml`)
- **Handoff brief:** `handoff/HANDOFF.md`
- **Decision log:** `handoff/notes.md`

## Layout

```
backend/    # Go + embedded SQLite (modernc.org/sqlite) + Goose migrations
frontend/   # React + TS + Vite + TanStack Query + React Router v6
handoff/    # PRD, OpenAPI spec, decision log
```

## Quick start (local dev)

```sh
# backend
cd backend
go run ./cmd/auth

# frontend
cd frontend
npm install
npm run dev
```

See `backend/README.md` (TODO) and `frontend/README.md` (TODO) for per-app details. Required env per `handoff/PRD.md` §9.

## Deploy

Two Coolify apps from this repo: `backend/` (API on `auth.tilcer.cz`) and `frontend/` (SPA on the same host). SQLite is backed up to Cloudflare R2 via Litestream (prefix `auth/`).

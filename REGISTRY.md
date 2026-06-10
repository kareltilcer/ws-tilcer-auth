# Service registry — auth

| Field | Value |
|---|---|
| Name | auth |
| Repo | (set when pushed) |
| Subdomain | auth.tilcer.cz |
| Status | ready-to-deploy |
| Owner | Karel |
| Dependencies | Resend (email), Google OAuth, Cloudflare R2 (backup) |
| Consumers | every other tilcer FE and BE |

Update the row to `status: live` once Coolify is green and the R2 backup is confirmed (per HANDOFF "Definition of done").

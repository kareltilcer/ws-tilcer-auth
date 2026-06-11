package handlers

import (
	"database/sql"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/sites"
	"github.com/tilcer/auth/backend/internal/users"
)

type introspectReq struct {
	Token string `json:"token"`
	// Site is accepted but advisory only — VerifyForSite always enforces
	// aud == caller's bound site, so a foreign-site token always returns
	// active:false regardless of what the body claims.
	Site string `json:"site,omitempty"`
}

// Introspect implements POST /introspect (FR-16). Service-client gated by
// middleware (V2). Invalid/expired/wrong-audience JWTs return {active:false}
// (200); bad service secret is 401 via mw. The caller's bound site narrows the
// scope: a token minted for another site is reported as inactive so a leaked
// client secret can't observe foreign-site identities (PRD §3.5).
func (h *Deps) Introspect(w http.ResponseWriter, r *http.Request) {
	var req introspectReq
	if err := decodeJSON(r, &req); err != nil || req.Token == "" {
		respond.WriteJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	client := authmw.ServiceClientFromCtx(r.Context())
	if client == nil {
		respond.WriteJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	// The caller-bound site is authoritative. VerifyForSite rejects any token
	// whose aud differs from client.SiteKey, so body.Site cannot widen access
	// and is not consulted here.
	claims, err := h.JWTSigner.VerifyForSite(req.Token, client.SiteKey)
	if err != nil {
		respond.WriteJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	if claims == nil || claims.ExpiresAt == nil {
		respond.WriteJSON(w, http.StatusOK, map[string]any{"active": false})
		return
	}
	respond.WriteJSON(w, http.StatusOK, map[string]any{
		"active": true,
		"sub":    claims.Subject,
		"email":  claims.Email,
		"type":   string(claims.Type),
		"site":   claims.Site,
		"roles":  claims.Roles,
		"exp":    claims.ExpiresAt.Unix(),
	})
}

// InternalSiteUsers implements GET /internal/sites/{key}/users (FR-17).
// Returns the union of:
//   - single_site users bound to the site
//   - multi_site users with at least one grant on the site
//   - superusers (unless include_superusers=false)
//
// Each row carries the user's roles[] on this site (["*"] for superusers).
func (h *Deps) InternalSiteUsers(w http.ResponseWriter, r *http.Request) {
	siteKey := chi.URLParam(r, "key")
	client := authmw.ServiceClientFromCtx(r.Context())
	// V2 (PRD §3.5): callers may only list their bound site. Foreign keys are
	// rejected before the DB lookup so a probe can't enumerate which sites exist.
	if client == nil || siteKey != client.SiteKey {
		respond.Forbidden(w, "site != caller's bound site")
		return
	}
	site, err := sites.FindByKey(r.Context(), h.DB, siteKey)
	if err != nil {
		respond.NotFound(w, "unknown site")
		return
	}
	includeSuperusers := true
	if v := r.URL.Query().Get("include_superusers"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			includeSuperusers = b
		}
	}
	limit := parseLimit(r.URL.Query().Get("limit"))
	cursor := r.URL.Query().Get("cursor")

	q := `
		SELECT id, email, email_verified, password_hash, display_name, type, site_id, status, totp_secret_enc, totp_confirmed_at, created_at, updated_at,
		       (SELECT key FROM sites WHERE sites.id = users.site_id) AS site_key
		  FROM users
		 WHERE status <> 'deleted'
		   AND (
		         (type = 'single_site' AND site_id = ?)
		      OR (type = 'multi_site' AND id IN (
		            SELECT ur.user_id FROM user_roles ur
		              JOIN roles r ON r.id = ur.role_id
		             WHERE r.site_id = ?))
	`
	args := []any{site.ID, site.ID}
	if includeSuperusers {
		q += `OR type = 'superuser'`
	}
	q += `)`
	if cursor != "" {
		q += ` AND id > ?`
		args = append(args, cursor)
	}
	q += ` ORDER BY id ASC LIMIT ?`
	args = append(args, limit+1)

	rows, err := h.DB.QueryContext(r.Context(), q, args...)
	if err != nil {
		respond.Internal(w, "query")
		return
	}
	defer rows.Close()

	type siteUser struct {
		User  publicUser `json:"user"`
		Roles []string   `json:"roles"`
	}
	// Scan all rows (LIMIT limit+1) then trim to the page size. Setting the
	// next cursor to the last *included* row's id (not the trimmed overflow
	// row) avoids the off-by-one that silently drops the boundary user.
	out := make([]siteUser, 0, limit+1)
	for rows.Next() {
		var u users.User
		var confirmed sql.NullString
		var created, updated string
		if err := rows.Scan(&u.ID, &u.Email, &u.EmailVerified, &u.PasswordHash, &u.DisplayName, &u.Type, &u.SiteID, &u.Status, &u.TOTPSecretEnc, &confirmed, &created, &updated, &u.SiteKey); err != nil {
			respond.Internal(w, "scan")
			return
		}
		if confirmed.Valid {
			t, _ := parseRFC(confirmed.String)
			u.TOTPConfirmedAt = sql.NullTime{Time: t, Valid: true}
		}
		u.CreatedAt, _ = parseRFC(created)
		u.UpdatedAt, _ = parseRFC(updated)

		roleKeys := []string{}
		if u.Type == users.Superuser {
			roleKeys = []string{"*"}
		} else {
			got, err := users.RolesOnSite(r.Context(), h.DB, u.ID, site.ID)
			if err != nil {
				respond.Internal(w, "roles lookup")
				return
			}
			if got != nil {
				roleKeys = got
			}
		}
		out = append(out, siteUser{User: toPublic(&u), Roles: roleKeys})
	}
	var nextCursor *string
	if len(out) > limit {
		cursorID := out[limit-1].User.ID
		nextCursor = &cursorID
		out = out[:limit]
	}
	respond.WriteJSON(w, http.StatusOK, map[string]any{
		"items":       out,
		"next_cursor": nextCursor,
	})
}

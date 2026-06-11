package handlers

import (
	"errors"
	"net/http"

	"github.com/tilcer/auth/backend/internal/audit"
	authjwt "github.com/tilcer/auth/backend/internal/auth/jwt"
	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/sites"
	"github.com/tilcer/auth/backend/internal/users"
)

type internalMintReq struct {
	UserID string `json:"user_id"`
	Site   string `json:"site"`
}

// InternalTokenMint implements POST /internal/token/mint (FR-22, V2). BE→BE
// service-client gated; the bound site is authoritative. Refresh complement
// to /internal/login for Mode B consumers that own their own session lifecycle.
//
// Authorization mirrors /login + /token/refresh:
//   - single_site: site must equal the user's bound site.
//   - multi_site:  user must hold ≥1 grant on the site.
//   - superuser:   roles → ["*"].
//
// Closed by default: disabled / unverified / deleted users get 403/404 even when
// the caller's secret is valid (a stale fin session must drop within ≤15 min).
// Unknown users are 404 — we never leak the existence of a deleted account.
func (h *Deps) InternalTokenMint(w http.ResponseWriter, r *http.Request) {
	client := authmw.ServiceClientFromCtx(r.Context())
	if client == nil {
		respond.Unauthorized(w, "missing service secret")
		return
	}

	var req internalMintReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	if req.UserID == "" || req.Site == "" {
		respond.Validation(w, "user_id and site required")
		return
	}
	if req.Site != client.SiteKey {
		respond.Forbidden(w, "site != caller's bound site")
		return
	}

	site, err := sites.FindByKey(r.Context(), h.DB, client.SiteKey)
	if err != nil {
		// The client binds to a real sites.id via FK; the row vanishing is a
		// pathological state (ON DELETE CASCADE would have wiped the client
		// row too), so 404 is the cleanest answer.
		respond.NotFound(w, "unknown site")
		return
	}

	u, err := users.FindByID(r.Context(), h.DB, req.UserID)
	if err != nil {
		if errors.Is(err, users.ErrNotFound) {
			respond.NotFound(w, "unknown user")
			return
		}
		respond.Internal(w, "user lookup")
		return
	}
	// "no existence leak" — surface deleted users as 404, never 403.
	if u.Status == users.StatusDeleted {
		respond.NotFound(w, "unknown user")
		return
	}
	if u.Status == users.StatusDisabled {
		respond.Forbidden(w, "account disabled")
		return
	}
	if !u.EmailVerified || u.Status == users.StatusPending {
		respond.Forbidden(w, "email not verified")
		return
	}

	var roles []string
	switch u.Type {
	case users.Superuser:
		roles = []string{"*"}
	case users.SingleSite:
		if !u.SiteID.Valid || u.SiteID.String != site.ID {
			respond.Forbidden(w, "single_site user bound to a different site")
			return
		}
		roles, err = users.RolesOnSite(r.Context(), h.DB, u.ID, site.ID)
		if err != nil {
			respond.Internal(w, "roles lookup")
			return
		}
	case users.MultiSite:
		// One query, not two: HasGrantOnSite + RolesOnSite races a concurrent
		// grant revocation between the existence check and the role read, and
		// the user could walk out with a roles:[] JWT. Reading roles first and
		// treating empty as "no grant" makes the decision atomic.
		roles, err = users.RolesOnSite(r.Context(), h.DB, u.ID, site.ID)
		if err != nil {
			respond.Internal(w, "roles lookup")
			return
		}
		if len(roles) == 0 {
			respond.Forbidden(w, "no access to this site")
			return
		}
	default:
		respond.Forbidden(w, "unsupported account type")
		return
	}

	jwtStr, _, err := h.JWTSigner.Mint(authjwt.MintInput{
		UserID:      u.ID,
		Email:       u.Email,
		DisplayName: u.DisplayName,
		Type:        authjwt.UserType(u.Type),
		SiteKey:     site.Key,
		Roles:       roles,
	})
	if err != nil {
		respond.Internal(w, "jwt mint")
		return
	}

	_ = audit.Log(r.Context(), h.DB, u.ID, "auth.token_mint", u.ID, map[string]any{
		"site":   site.Key,
		"via":    "service",
		"client": client.Key,
	})

	respond.WriteJSON(w, http.StatusOK, tokenResponse{
		AccessToken: jwtStr,
		TokenType:   "Bearer",
		ExpiresIn:   int(h.JWTSigner.AccessTTL().Seconds()),
		Site:        site.Key,
	})
}

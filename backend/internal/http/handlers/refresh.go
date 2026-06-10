package handlers

import (
	"net/http"

	authjwt "github.com/tilcer/auth/backend/internal/auth/jwt"
	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/sites"
	"github.com/tilcer/auth/backend/internal/users"
)

type refreshReq struct {
	Site string `json:"site,omitempty"`
}

// TokenRefresh implements POST /token/refresh (FR-8). Requires a session cookie
// (the RequireSession middleware has already populated ctx). Picks the target site,
// re-reads current grants, and mints a fresh site-scoped JWT.
func (h *Deps) TokenRefresh(w http.ResponseWriter, r *http.Request) {
	var req refreshReq
	if r.ContentLength > 0 {
		_ = decodeJSON(r, &req) // body is optional
	}
	sess := authmw.SessionFromCtx(r.Context())
	if sess == nil {
		respond.Unauthorized(w, "no session")
		return
	}
	u, err := users.FindByID(r.Context(), h.DB, sess.UserID)
	if err != nil {
		respond.Unauthorized(w, "user not found")
		return
	}
	if u.Status != users.StatusActive {
		respond.Forbidden(w, "account not active")
		return
	}

	// Pick the target site:
	//  - single_site users are fixed to u.SiteID (request site must match if set).
	//  - else use the request site, else the session's last_site_id.
	siteID, err := h.resolveTargetSite(r, u, sess.LastSiteID.String, req.Site)
	if err != nil {
		respond.WriteError(w, http.StatusForbidden, "site_access_denied", err.Error())
		return
	}
	site, err := sites.FindByID(r.Context(), h.DB, siteID)
	if err != nil {
		respond.NotFound(w, "unknown site")
		return
	}

	roles, err := h.rolesForToken(r, u, site.ID)
	if err != nil {
		respond.Internal(w, "roles lookup")
		return
	}
	if u.Type != users.Superuser && len(roles) == 0 {
		respond.Forbidden(w, "no access to this site")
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
	// PRD §FR-8: slide the session expiry and update last_site_id; do NOT
	// rotate the cookie. Rotation would break multi-tab use (one tab's refresh
	// invalidates every other tab's cookie). The 15-min JWT is the primary
	// access credential and is regenerated above with current grants; the
	// session is the longer-lived refresh anchor.
	if err := h.Sessions.Touch(r.Context(), sess.ID, site.ID); err != nil {
		respond.Internal(w, "session touch")
		return
	}
	respond.WriteJSON(w, http.StatusOK, tokenResponse{
		AccessToken: jwtStr,
		TokenType:   "Bearer",
		ExpiresIn:   int(h.JWTSigner.AccessTTL().Seconds()),
		Site:        site.Key,
	})
}

// resolveTargetSite implements the FR-8 site selection rules.
func (h *Deps) resolveTargetSite(r *http.Request, u *users.User, lastSiteID, requestSite string) (string, error) {
	switch u.Type {
	case users.SingleSite:
		if !u.SiteID.Valid {
			return "", errCannotRefresh
		}
		if requestSite != "" {
			site, err := sites.FindByKeyOrID(r.Context(), h.DB, requestSite)
			if err != nil {
				return "", err
			}
			if site.ID != u.SiteID.String {
				return "", errCannotRefresh
			}
		}
		return u.SiteID.String, nil
	default:
		if requestSite != "" {
			site, err := sites.FindByKeyOrID(r.Context(), h.DB, requestSite)
			if err != nil {
				return "", err
			}
			return site.ID, nil
		}
		if lastSiteID != "" {
			return lastSiteID, nil
		}
		// multi_site/superuser without a site picked: any single grant or first site.
		// For superuser, "any site" is the only useful pick — return error so the FE
		// must supply ?site explicitly.
		return "", errCannotRefresh
	}
}

var errCannotRefresh = httpForbidden("cannot refresh for that site")

// httpForbidden is a tiny error wrapper purely so we can return string literals.
type httpForbidden string

func (e httpForbidden) Error() string { return string(e) }

package handlers

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/tilcer/auth/backend/internal/audit"
	"github.com/tilcer/auth/backend/internal/db"
	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/sites"
	"github.com/tilcer/auth/backend/internal/users"
)

var errPromoteCrossSite = errors.New("promote: cross-site grants present")

type promoteReq struct {
	Type   string `json:"type"`
	SiteID string `json:"site_id,omitempty"`
}

// AdminPromote implements POST /admin/users/{id}/promote (FR-18).
// Returns 409 with `conflicts` when promotion to multi_site/superuser is blocked
// by other accounts sharing the email.
func (h *Deps) AdminPromote(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req promoteReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	t := users.Type(req.Type)
	if t != users.Superuser && t != users.MultiSite && t != users.SingleSite {
		respond.Validation(w, "invalid type")
		return
	}
	u, err := users.FindByID(r.Context(), h.DB, id)
	if err != nil {
		respond.NotFound(w, "user not found")
		return
	}

	var newSiteID *string
	if t == users.SingleSite {
		if req.SiteID == "" {
			respond.Validation(w, "site_id required for demotion to single_site")
			return
		}
		site, err := sites.FindByKeyOrID(r.Context(), h.DB, req.SiteID)
		if err != nil {
			respond.NotFound(w, "unknown site")
			return
		}
		v := site.ID
		newSiteID = &v
	}

	var (
		txErr     error
		crossSite bool
	)
	txErr = db.WithTx(r.Context(), h.DB, func(tx *sql.Tx) error {
		desiredSite := ""
		if newSiteID != nil {
			desiredSite = *newSiteID
		}
		// PRD §3.2: a single_site user MUST NOT hold grants on any other site.
		// Re-check inside the tx (not before it) to close a TOCTOU race where a
		// concurrent AdminGrant inserts a foreign-site grant between the check
		// and SetType.
		if newSiteID != nil {
			var bad int
			if err := tx.QueryRowContext(r.Context(), `
				SELECT COUNT(1) FROM user_roles ur
				  JOIN roles r ON r.id = ur.role_id
				 WHERE ur.user_id = ? AND r.site_id <> ?`, id, *newSiteID).Scan(&bad); err != nil {
				return err
			}
			if bad > 0 {
				crossSite = true
				return errPromoteCrossSite
			}
		}
		if err := users.EnsureNoEmailConflict(r.Context(), tx, u.Email, t, desiredSite, u.ID); err != nil {
			return err
		}
		// PRD §3.3: if this user is currently an active superuser AND we are
		// changing their type to anything else, refuse when no other active
		// superuser exists. Without this the only remaining admin can lock
		// themselves out with a single PATCH.
		stillSuperuser := t == users.Superuser
		if u.Type == users.Superuser && u.Status == users.StatusActive {
			if err := users.EnsureSuperuserFloor(r.Context(), tx, u.ID, stillSuperuser); err != nil {
				return err
			}
		}
		return users.SetType(r.Context(), tx, u.ID, t, newSiteID)
	})
	if txErr != nil {
		if crossSite {
			respond.Validation(w, "user holds grants outside the target site")
			return
		}
		var c *users.EmailConflict
		if errors.As(txErr, &c) {
			conflicts := make([]publicUser, 0, len(c.Conflicts))
			for i := range c.Conflicts {
				conflicts = append(conflicts, toPublic(&c.Conflicts[i]))
			}
			respond.WriteJSON(w, http.StatusConflict, map[string]any{
				"error":     "email_in_use",
				"detail":    "promotion blocked by other accounts sharing the email",
				"conflicts": conflicts,
			})
			return
		}
		if errors.Is(txErr, users.ErrSuperuserFloor) {
			respond.WriteError(w, http.StatusConflict, "superuser_floor", "at least one active superuser must remain")
			return
		}
		respond.Internal(w, "promote failed")
		return
	}
	full, err := users.FindByID(r.Context(), h.DB, u.ID)
	if err != nil {
		respond.Internal(w, "read after promote")
		return
	}
	grants, _ := users.AllGrants(r.Context(), h.DB, u.ID)
	_ = audit.Log(r.Context(), h.DB, claimSubject(authmw.ClaimsFromCtx(r.Context())), "user.promote", u.ID, map[string]any{
		"from": string(u.Type), "to": string(t),
	})
	respond.WriteJSON(w, http.StatusOK, struct {
		publicUser
		Roles map[string][]string `json:"roles"`
	}{toPublic(full), grants})
}

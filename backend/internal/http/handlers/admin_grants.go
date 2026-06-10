package handlers

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/tilcer/auth/backend/internal/audit"
	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/roles"
	"github.com/tilcer/auth/backend/internal/users"
)

// AdminGrant implements POST /admin/users/{id}/roles (FR-15).
func (h *Deps) AdminGrant(w http.ResponseWriter, r *http.Request) {
	actor := authmw.ClaimsFromCtx(r.Context())
	id := chi.URLParam(r, "id")
	var g grantRequestIn
	if err := decodeJSON(r, &g); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	u, err := users.FindByID(r.Context(), h.DB, id)
	if err != nil {
		respond.NotFound(w, "user not found")
		return
	}
	role, err := h.resolveRole(r, h.DB, g)
	if err != nil {
		respond.NotFound(w, "role not found")
		return
	}
	if u.Type == users.SingleSite && u.SiteID.Valid && role.SiteID != u.SiteID.String {
		respond.Validation(w, "single_site grant must target user's bound site")
		return
	}
	if err := roles.Grant(r.Context(), h.DB, u.ID, role.ID, claimSubject(actor)); err != nil {
		respond.Internal(w, "grant")
		return
	}
	_ = audit.Log(r.Context(), h.DB, claimSubject(actor), "grant.add", u.ID, map[string]any{
		"role_id": role.ID, "site_id": role.SiteID,
	})
	respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// AdminRevoke implements DELETE /admin/users/{id}/roles (FR-15).
func (h *Deps) AdminRevoke(w http.ResponseWriter, r *http.Request) {
	actor := authmw.ClaimsFromCtx(r.Context())
	id := chi.URLParam(r, "id")
	var g grantRequestIn
	if err := decodeJSON(r, &g); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	role, err := h.resolveRole(r, h.DB, g)
	if err != nil {
		respond.NotFound(w, "role not found")
		return
	}
	if err := roles.Revoke(r.Context(), h.DB, id, role.ID); err != nil {
		respond.Internal(w, "revoke")
		return
	}
	_ = audit.Log(r.Context(), h.DB, claimSubject(actor), "grant.remove", id, map[string]any{
		"role_id": role.ID, "site_id": role.SiteID,
	})
	w.WriteHeader(http.StatusNoContent)
}

package handlers

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/tilcer/auth/backend/internal/db"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/roles"
	"github.com/tilcer/auth/backend/internal/sites"
)

type siteDTO struct {
	ID          string `json:"id"`
	Key         string `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	CreatedAt   string `json:"created_at"`
}

type roleDTO struct {
	ID        string `json:"id"`
	SiteID    string `json:"site_id"`
	Key       string `json:"key"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at"`
}

func toSiteDTO(s *sites.Site) siteDTO {
	return siteDTO{ID: s.ID, Key: s.Key, Name: s.Name, Description: s.Description, CreatedAt: s.CreatedAt.Format("2006-01-02T15:04:05.000Z07:00")}
}

func toRoleDTO(r *roles.Role) roleDTO {
	return roleDTO{ID: r.ID, SiteID: r.SiteID, Key: r.Key, Name: r.Name, CreatedAt: r.CreatedAt.Format("2006-01-02T15:04:05.000Z07:00")}
}

// AdminListSites implements GET /admin/sites (FR-13).
func (h *Deps) AdminListSites(w http.ResponseWriter, r *http.Request) {
	list, err := sites.List(r.Context(), h.DB)
	if err != nil {
		respond.Internal(w, "list sites")
		return
	}
	out := make([]siteDTO, 0, len(list))
	for i := range list {
		out = append(out, toSiteDTO(&list[i]))
	}
	respond.WriteJSON(w, http.StatusOK, out)
}

type siteCreateReq struct {
	Key          string   `json:"key"`
	Name         string   `json:"name"`
	Description  string   `json:"description,omitempty"`
	DefaultRoles []string `json:"default_roles,omitempty"`
}

// AdminCreateSite implements POST /admin/sites (FR-13).
func (h *Deps) AdminCreateSite(w http.ResponseWriter, r *http.Request) {
	var req siteCreateReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	site, err := sites.Create(r.Context(), h.DB, sites.CreateInput{
		Key:          req.Key,
		Name:         req.Name,
		Description:  req.Description,
		DefaultRoles: req.DefaultRoles,
	}, h.Cfg.DefaultRoles)
	if err != nil {
		respond.Conflict(w, err.Error())
		return
	}
	respond.WriteJSON(w, http.StatusCreated, toSiteDTO(site))
}

type sitePatchReq struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
}

// AdminPatchSite implements PATCH /admin/sites/{id} (FR-13).
func (h *Deps) AdminPatchSite(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req sitePatchReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	site, err := sites.Update(r.Context(), h.DB, id, sites.UpdateInput{Name: req.Name, Description: req.Description})
	if err != nil {
		respond.NotFound(w, "site not found")
		return
	}
	respond.WriteJSON(w, http.StatusOK, toSiteDTO(site))
}

// errSiteNotEmpty carries the reference counts from inside the delete tx so the
// 409 response surface mirrors PRD §FR-13.
type errSiteNotEmpty struct{ N sites.NonEmpty }

func (e *errSiteNotEmpty) Error() string { return "site not empty" }

// AdminDeleteSite implements DELETE /admin/sites/{id} (FR-13). Returns 409 with
// counts when the site is non-empty. The reference count and the delete run in
// the same tx so a concurrent grant or single_site signup can't slip a row in
// between the count and the delete, leaving orphaned FK refs (ON DELETE CASCADE
// would otherwise silently wipe them).
func (h *Deps) AdminDeleteSite(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	txErr := db.WithTx(r.Context(), h.DB, func(tx *sql.Tx) error {
		if _, err := sites.FindByID(r.Context(), tx, id); err != nil {
			return err
		}
		n, err := sites.CountReferences(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if n.UserCount > 0 || n.GrantCount > 0 || n.ServiceClientCount > 0 {
			return &errSiteNotEmpty{N: n}
		}
		return sites.Delete(r.Context(), tx, id)
	})
	if txErr != nil {
		var ne *errSiteNotEmpty
		if errors.As(txErr, &ne) {
			detail := "remove users, grants, and service clients first"
			if ne.N.DeletedUserCount > 0 {
				// These blockers are hidden from the default user list; point the
				// admin at how to find and purge them so the 409 isn't a dead-end.
				detail += " (some are soft-deleted — list with GET /admin/users?status=deleted and hard-delete via DELETE /admin/users/{id}?hard=true)"
			}
			respond.WriteJSON(w, http.StatusConflict, map[string]any{
				"error":                "site_not_empty",
				"detail":               detail,
				"user_count":           ne.N.UserCount,
				"deleted_user_count":   ne.N.DeletedUserCount,
				"grant_count":          ne.N.GrantCount,
				"service_client_count": ne.N.ServiceClientCount,
			})
			return
		}
		if errors.Is(txErr, sites.ErrNotFound) {
			respond.NotFound(w, "site not found")
			return
		}
		respond.Internal(w, "delete")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminListSiteRoles implements GET /admin/sites/{id}/roles (FR-14).
func (h *Deps) AdminListSiteRoles(w http.ResponseWriter, r *http.Request) {
	siteID := chi.URLParam(r, "id")
	if _, err := sites.FindByID(r.Context(), h.DB, siteID); err != nil {
		respond.NotFound(w, "site not found")
		return
	}
	list, err := roles.ListBySite(r.Context(), h.DB, siteID)
	if err != nil {
		respond.Internal(w, "roles list")
		return
	}
	out := make([]roleDTO, 0, len(list))
	for i := range list {
		out = append(out, toRoleDTO(&list[i]))
	}
	respond.WriteJSON(w, http.StatusOK, out)
}

type roleInput struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// AdminCreateRole implements POST /admin/sites/{id}/roles (FR-14).
func (h *Deps) AdminCreateRole(w http.ResponseWriter, r *http.Request) {
	siteID := chi.URLParam(r, "id")
	if _, err := sites.FindByID(r.Context(), h.DB, siteID); err != nil {
		respond.NotFound(w, "site not found")
		return
	}
	var req roleInput
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	if req.Key == "" || req.Name == "" {
		respond.Validation(w, "key + name required")
		return
	}
	role, err := roles.Create(r.Context(), h.DB, siteID, req.Key, req.Name)
	if err != nil {
		respond.Conflict(w, err.Error())
		return
	}
	respond.WriteJSON(w, http.StatusCreated, toRoleDTO(role))
}

// AdminPatchRole implements PATCH /admin/roles/{id} (FR-14).
func (h *Deps) AdminPatchRole(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req roleInput
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	role, err := roles.Update(r.Context(), h.DB, id, req.Key, req.Name)
	if err != nil {
		respond.NotFound(w, "role not found")
		return
	}
	respond.WriteJSON(w, http.StatusOK, toRoleDTO(role))
}

// AdminDeleteRole implements DELETE /admin/roles/{id} (FR-14). Blocked while
// grants reference the role so ON DELETE CASCADE on user_roles can't silently
// wipe every admin's access in one click — admins must revoke grants first.
// The count and the delete run in one tx to close the obvious TOCTOU.
func (h *Deps) AdminDeleteRole(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	txErr := db.WithTx(r.Context(), h.DB, func(tx *sql.Tx) error {
		if _, err := roles.FindByID(r.Context(), tx, id); err != nil {
			return err
		}
		n, err := roles.CountGrants(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if n > 0 {
			return &errRoleInUse{Grants: n}
		}
		return roles.Delete(r.Context(), tx, id)
	})
	if txErr != nil {
		var inUse *errRoleInUse
		if errors.As(txErr, &inUse) {
			respond.WriteJSON(w, http.StatusConflict, map[string]any{
				"error":       "role_in_use",
				"detail":      "revoke this role from all users before deleting it",
				"grant_count": inUse.Grants,
			})
			return
		}
		if errors.Is(txErr, roles.ErrNotFound) {
			respond.NotFound(w, "role not found")
			return
		}
		respond.Internal(w, "delete")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// errRoleInUse mirrors errSiteNotEmpty for the role-delete guard.
type errRoleInUse struct{ Grants int }

func (e *errRoleInUse) Error() string { return "role in use" }

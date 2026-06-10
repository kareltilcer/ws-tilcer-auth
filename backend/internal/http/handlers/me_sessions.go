package handlers

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
)

type sessionDTO struct {
	ID         string  `json:"id"`
	UserAgent  string  `json:"user_agent"`
	IP         string  `json:"ip"`
	LastSite   *string `json:"last_site,omitempty"`
	CreatedAt  string  `json:"created_at"`
	LastSeenAt string  `json:"last_seen_at"`
	ExpiresAt  string  `json:"expires_at"`
	Current    bool    `json:"current"`
}

// MeSessions implements GET /me/sessions (FR-9).
func (h *Deps) MeSessions(w http.ResponseWriter, r *http.Request) {
	c := authmw.ClaimsFromCtx(r.Context())
	if c == nil {
		respond.Unauthorized(w, "no claims")
		return
	}
	list, err := h.Sessions.List(r.Context(), c.Subject)
	if err != nil {
		respond.Internal(w, "sessions list")
		return
	}
	// When the request came via bearer there's no session in ctx, but we may
	// still want to mark a current session in future iterations. For now, leave Current=false.
	currentID := ""
	if s := authmw.SessionFromCtx(r.Context()); s != nil {
		currentID = s.ID
	}
	out := make([]sessionDTO, 0, len(list))
	for _, s := range list {
		var lastSite *string
		if s.LastSiteID.Valid {
			v := s.LastSiteID.String
			lastSite = &v
		}
		out = append(out, sessionDTO{
			ID:         s.ID,
			UserAgent:  s.UserAgent,
			IP:         s.IP,
			LastSite:   lastSite,
			CreatedAt:  s.CreatedAt.Format("2006-01-02T15:04:05.000Z07:00"),
			LastSeenAt: s.LastSeenAt.Format("2006-01-02T15:04:05.000Z07:00"),
			ExpiresAt:  s.ExpiresAt.Format("2006-01-02T15:04:05.000Z07:00"),
			Current:    s.ID == currentID,
		})
	}
	respond.WriteJSON(w, http.StatusOK, out)
}

// MeSessionRevoke implements DELETE /me/sessions/{id} (FR-9).
func (h *Deps) MeSessionRevoke(w http.ResponseWriter, r *http.Request) {
	c := authmw.ClaimsFromCtx(r.Context())
	if c == nil {
		respond.Unauthorized(w, "no claims")
		return
	}
	id := chi.URLParam(r, "id")
	// Ensure the session belongs to the caller.
	list, err := h.Sessions.List(r.Context(), c.Subject)
	if err != nil {
		respond.Internal(w, "lookup")
		return
	}
	owns := false
	for _, s := range list {
		if s.ID == id {
			owns = true
			break
		}
	}
	if !owns {
		respond.NotFound(w, "session not found")
		return
	}
	if err := h.Sessions.Revoke(r.Context(), id); err != nil {
		respond.Internal(w, "revoke")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

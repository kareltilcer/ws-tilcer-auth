package handlers

import (
	"net/http"

	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
)

// Logout implements POST /logout (FR-9). Revokes the session row and clears the cookie.
func (h *Deps) Logout(w http.ResponseWriter, r *http.Request) {
	sess := authmw.SessionFromCtx(r.Context())
	if sess == nil {
		respond.Unauthorized(w, "no session")
		return
	}
	if err := h.Sessions.Revoke(r.Context(), sess.ID); err != nil {
		respond.Internal(w, "revoke failed")
		return
	}
	clearSessionCookie(w)
	respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

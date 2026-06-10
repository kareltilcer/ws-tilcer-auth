package handlers

import (
	"database/sql"
	"net/http"
	"strings"
	"time"

	"github.com/tilcer/auth/backend/internal/audit"
	"github.com/tilcer/auth/backend/internal/db"
	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/users"
)

// Me implements GET /me (FR-11). Returns UserDetail (UserPublic + grants).
func (h *Deps) Me(w http.ResponseWriter, r *http.Request) {
	c := authmw.ClaimsFromCtx(r.Context())
	if c == nil {
		respond.Unauthorized(w, "no claims")
		return
	}
	u, err := users.FindByID(r.Context(), h.DB, c.Subject)
	if err != nil {
		respond.NotFound(w, "user not found")
		return
	}
	grants, err := users.AllGrants(r.Context(), h.DB, u.ID)
	if err != nil {
		respond.Internal(w, "grants lookup")
		return
	}
	pub := toPublic(u)
	respond.WriteJSON(w, http.StatusOK, struct {
		publicUser
		Roles map[string][]string `json:"roles"`
	}{pub, grants})
}

type mePatchReq struct {
	DisplayName string `json:"display_name,omitempty"`
	Email       string `json:"email,omitempty"`
}

// MePatch implements PATCH /me (FR-11). Email changes flip verified=false and
// re-issue a verification token; the §3.2 uniqueness rules re-apply.
//
// The uniqueness check, profile update, and verification-token issuance all
// run inside the same db.WithTx so they're atomic — PRD §3.2 mandates the
// cross-type check run inside the write transaction (the two partial unique
// indexes alone cannot express the cross-type rule). Doing the check on h.DB
// outside any tx, then updating later, let two concurrent PATCHes pass the
// check and both commit, collapsing the §3.2 invariant.
func (h *Deps) MePatch(w http.ResponseWriter, r *http.Request) {
	c := authmw.ClaimsFromCtx(r.Context())
	if c == nil {
		respond.Unauthorized(w, "no claims")
		return
	}
	var req mePatchReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	req.Email = normEmail(req.Email)

	u, err := users.FindByID(r.Context(), h.DB, c.Subject)
	if err != nil {
		respond.NotFound(w, "user not found")
		return
	}

	emailChanged := req.Email != "" && req.Email != u.Email
	newName := u.DisplayName
	if req.DisplayName != "" {
		newName = req.DisplayName
	}

	var verifyTokenPlain string
	txErr := db.WithTx(r.Context(), h.DB, func(tx *sql.Tx) error {
		if emailChanged {
			siteID := ""
			if u.SiteID.Valid {
				siteID = u.SiteID.String
			}
			if err := users.EnsureNoEmailConflict(r.Context(), tx, req.Email, u.Type, siteID, u.ID); err != nil {
				return err
			}
		}
		if err := users.UpdateProfile(r.Context(), tx, u.ID, newName, req.Email); err != nil {
			return err
		}
		if emailChanged {
			_, plain, err := users.IssueEmailToken(r.Context(), tx, u.ID, users.KindVerify, 24*time.Hour)
			if err != nil {
				return err
			}
			verifyTokenPlain = plain
		}
		return nil
	})
	if txErr != nil {
		if users.IsConflict(txErr) {
			respond.Conflict(w, "email already in use")
			return
		}
		respond.Internal(w, "patch profile")
		return
	}

	if emailChanged && verifyTokenPlain != "" {
		// Best-effort email send: the user-visible state (email changed,
		// pending verification, token present in DB) is already committed.
		// If the mail send fails the user can re-trigger verification by
		// touching the email again or via a future resend endpoint.
		siteKey := ""
		if u.SiteID.Valid {
			if s, err := h.DB.QueryContext(r.Context(), `SELECT key FROM sites WHERE id = ?`, u.SiteID.String); err == nil {
				defer s.Close()
				if s.Next() {
					_ = s.Scan(&siteKey)
				}
			}
		}
		go h.sendVerification(req.Email, verifyTokenPlain, siteKey)
	}

	full, err := users.FindByID(r.Context(), h.DB, u.ID)
	if err != nil {
		// The patch landed; surface a fresh-read failure honestly instead of
		// nil-dereffing through toPublic.
		respond.Internal(w, "read after update")
		return
	}
	_ = audit.Log(r.Context(), h.DB, u.ID, "user.profile_update", u.ID, map[string]any{"email_changed": emailChanged})
	respond.WriteJSON(w, http.StatusOK, toPublic(full))
}

type mePasswordReq struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// MePassword implements POST /me/password (FR-11). Requires current password.
// On success ALL sessions for the user are revoked — same posture as the
// password-reset flow (FR-10), so a stolen session cookie loses access the
// moment the legitimate user changes their password. The user's own current
// session is included; the 15-min JWT keeps the tab usable until expiry, then
// /token/refresh fails and they re-login. Tradeoff: a small UX hit on the
// active tab in exchange for actually evicting an attacker.
func (h *Deps) MePassword(w http.ResponseWriter, r *http.Request) {
	c := authmw.ClaimsFromCtx(r.Context())
	if c == nil {
		respond.Unauthorized(w, "no claims")
		return
	}
	var req mePasswordReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	if len(req.NewPassword) < 12 {
		respond.Validation(w, "new_password must be at least 12 characters")
		return
	}
	u, err := users.FindByID(r.Context(), h.DB, c.Subject)
	if err != nil || !u.PasswordHash.Valid {
		respond.Unauthorized(w, "no password set")
		return
	}
	ok, _, err := h.Hasher.Verify(req.CurrentPassword, u.PasswordHash.String)
	if err != nil || !ok {
		respond.Unauthorized(w, "current password invalid")
		return
	}
	hash, err := h.Hasher.Encode(req.NewPassword)
	if err != nil {
		respond.Internal(w, "hash failure")
		return
	}
	txErr := db.WithTx(r.Context(), h.DB, func(tx *sql.Tx) error {
		if err := users.UpdatePassword(r.Context(), tx, u.ID, hash); err != nil {
			return err
		}
		_, err := tx.ExecContext(r.Context(),
			`UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`,
			time.Now().UTC().Format(time.RFC3339Nano), u.ID)
		return err
	})
	if txErr != nil {
		respond.Internal(w, "update password")
		return
	}
	_ = audit.Log(r.Context(), h.DB, u.ID, "user.password_change", u.ID, nil)
	respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

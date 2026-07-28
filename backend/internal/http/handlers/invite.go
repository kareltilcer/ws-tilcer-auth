package handlers

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/tilcer/auth/backend/internal/audit"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/users"
)

type inviteAcceptReq struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

// errNotInvitable is returned from the accept tx when the account the invite
// points at is no longer eligible (disabled or soft-deleted). It rolls the tx
// back, so the token is not consumed and no password is set.
var errNotInvitable = errors.New("account not invitable")

// InviteAccept implements POST /invite/accept (D5). It completes an admin-issued
// invite: the recipient sets their first password. Because an invited account is
// created pending_verification with no password (admin_users.go), this single
// step must both set the password and verify+activate the account — otherwise
// the user would end up with a password but still be pending_verification and
// unable to log in. The finalStep below (SetEmailVerified) flips email_verified
// and, when the status was pending, flips it to active.
//
// The consume→hash→update ordering (and its DoS rationale) lives in
// setPasswordFromToken, shared with PasswordResetConfirm.
func (h *Deps) InviteAccept(w http.ResponseWriter, r *http.Request) {
	var req inviteAcceptReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	if req.Token == "" || len(req.NewPassword) < 12 {
		respond.Validation(w, "token + 12-char new_password required")
		return
	}
	ctx := r.Context()
	userID, txErr := h.setPasswordFromToken(ctx, users.KindInvite, req.Token, req.NewPassword,
		func(tx *sql.Tx, uid string) error {
			// Re-check the account is still invitable inside the tx. The token was
			// issued against a pending_verification account, but an admin may have
			// disabled or soft-deleted it since. SetEmailVerified only promotes
			// pending→active, so without this guard a deleted/disabled user would
			// get a password + a 200 "you're all set" yet never be able to log in.
			// Mirrors resolveResetTarget's status guard on the reset path.
			u, err := users.FindByID(ctx, tx, uid)
			if err != nil {
				return err
			}
			if u.Status != users.StatusPending && u.Status != users.StatusActive {
				return errNotInvitable
			}
			return users.SetEmailVerified(ctx, tx, uid)
		})
	if txErr != nil {
		if errors.Is(txErr, users.ErrTokenInvalid) {
			respond.Validation(w, "token invalid or expired")
			return
		}
		if errors.Is(txErr, errNotInvitable) {
			respond.Validation(w, "invite no longer valid")
			return
		}
		respond.Internal(w, "invite accept")
		return
	}
	if userID != "" {
		_ = audit.Log(ctx, h.DB, userID, "invite.accept", userID, nil)
	}
	respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

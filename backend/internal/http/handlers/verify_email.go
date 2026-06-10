package handlers

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/tilcer/auth/backend/internal/db"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/users"
)

type verifyEmailReq struct {
	Token string `json:"token"`
}

// VerifyEmail implements POST /verify-email (FR-2). Idempotent on already-verified.
func (h *Deps) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req verifyEmailReq
	if err := decodeJSON(r, &req); err != nil || req.Token == "" {
		respond.WriteError(w, http.StatusGone, "invalid_token", "missing or invalid token")
		return
	}
	// Consume token and activate account in a single transaction so a crash
	// between the two steps cannot leave the token consumed but the account
	// stuck in pending_verification with no way to re-verify.
	txErr := db.WithTx(r.Context(), h.DB, func(tx *sql.Tx) error {
		userID, err := users.ConsumeEmailToken(r.Context(), tx, users.KindVerify, req.Token)
		if err != nil {
			return err
		}
		return users.SetEmailVerified(r.Context(), tx, userID)
	})
	if txErr != nil {
		if errors.Is(txErr, users.ErrTokenInvalid) {
			respond.WriteError(w, http.StatusGone, "invalid_token", "token invalid, expired, or already consumed")
			return
		}
		respond.Internal(w, "verify failed")
		return
	}
	respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

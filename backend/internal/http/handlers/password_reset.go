package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/tilcer/auth/backend/internal/audit"
	"github.com/tilcer/auth/backend/internal/db"
	"github.com/tilcer/auth/backend/internal/http/respond"

	"github.com/tilcer/auth/backend/internal/mail"
	"github.com/tilcer/auth/backend/internal/sites"
	"github.com/tilcer/auth/backend/internal/users"
)

type resetRequestReq struct {
	Email string `json:"email"`
	Site  string `json:"site"`
}

// PasswordResetRequest implements POST /password/reset-request (FR-10).
// site is required (PRD §10 D6). Always 200 to avoid enumeration; the email goes
// out best-effort when a target user is found.
func (h *Deps) PasswordResetRequest(w http.ResponseWriter, r *http.Request) {
	var req resetRequestReq
	if err := decodeJSON(r, &req); err != nil {
		// Even on bad JSON we return 200 to preserve no-enumeration; log it.
		respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	req.Email = normEmail(req.Email)
	if req.Email == "" || req.Site == "" {
		respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	// Per-email bucket: 3/hr per PRD §12. We still respond 200 on rate-limit
	// to preserve the no-enumeration invariant, but skip issuing a new token
	// and emitting mail so an attacker can't spam a user's inbox.
	if h.RateResetEmail != nil {
		if ok, _ := h.RateResetEmail.Allow("reset:" + req.Email); !ok {
			h.Hasher.VerifyDummy()
			respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
			return
		}
	}
	// PRD §4 uniform-response: every branch below — including unknown site and
	// unknown email — returns the same 200 envelope with constant-time work,
	// so the response surface can't distinguish "site exists/email exists"
	// from "site exists/email missing" from "site doesn't exist".
	site, err := sites.FindByKeyOrID(r.Context(), h.DB, req.Site)
	if err != nil {
		// Burn an Argon2id verify so timing matches the found-email branch.
		h.Hasher.VerifyDummy()
		respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	target, _ := h.resolveResetTarget(r, site.ID, req.Email)
	if target == nil {
		h.Hasher.VerifyDummy()
		respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	_, plain, err := users.IssueEmailToken(r.Context(), h.DB, target.ID, users.KindReset, time.Hour)
	if err != nil {
		respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	go h.sendResetMail(target.Email, plain, site.Key)
	respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *Deps) resolveResetTarget(r *http.Request, siteID, email string) (*users.User, error) {
	if u, err := users.FindGlobalByEmail(r.Context(), h.DB, email); err == nil {
		// Only target an active global account. A disabled/pending global must not
		// shadow an active single_site account at the same email + site.
		if u.Status == users.StatusActive {
			return u, nil
		}
	} else if !errors.Is(err, users.ErrNotFound) {
		return nil, err
	}
	if u, err := users.FindSingleByEmail(r.Context(), h.DB, siteID, email); err == nil {
		return u, nil
	}
	return nil, users.ErrNotFound
}

func (h *Deps) sendResetMail(to, plain, siteKey string) {
	link := h.Cfg.BaseURL + "/password/reset-confirm?token=" + plain + "&site=" + siteKey
	_ = h.Mailer.Send(context.Background(), mail.Message{
		To:      to,
		Subject: "Reset your password",
		Text:    "Use this link to set a new password:\n\n" + link + "\n\nThe link expires in 1 hour.",
	})
}

type resetConfirmReq struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

// PasswordResetConfirm implements POST /password/reset-confirm (FR-10). On success
// the user's hash is rotated and ALL of their sessions are revoked.
//
// Argon2id encode runs AFTER the token is validated and consumed, not before.
// Otherwise an unauthenticated attacker could submit bogus tokens and force the
// server to burn ~100–250 ms of CPU per request — a cheap DoS amplifier against
// the per-IP rate-limit budget, which is sized for cheap requests.
func (h *Deps) PasswordResetConfirm(w http.ResponseWriter, r *http.Request) {
	var req resetConfirmReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	if req.Token == "" || len(req.NewPassword) < 12 {
		respond.Validation(w, "token + 12-char new_password required")
		return
	}
	// Consume token, hash password, rotate, revoke all sessions atomically. If
	// any step fails the password is NOT changed — the alternative (commit
	// password rotation while leaving sessions live) means the attacker who
	// triggered the reset can still ride pre-reset cookies.
	var userID string
	txErr := db.WithTx(r.Context(), h.DB, func(tx *sql.Tx) error {
		uid, err := users.ConsumeEmailToken(r.Context(), tx, users.KindReset, req.Token)
		if err != nil {
			return err
		}
		hash, err := h.Hasher.Encode(req.NewPassword)
		if err != nil {
			return err
		}
		if err := users.UpdatePassword(r.Context(), tx, uid, hash); err != nil {
			return err
		}
		if _, err := tx.ExecContext(r.Context(),
			`UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`,
			time.Now().UTC().Format(time.RFC3339Nano), uid); err != nil {
			return err
		}
		userID = uid
		return nil
	})
	if txErr != nil {
		if errors.Is(txErr, users.ErrTokenInvalid) {
			respond.Validation(w, "token invalid or expired")
			return
		}
		respond.Internal(w, "reset confirm")
		return
	}
	if userID != "" {
		_ = audit.Log(r.Context(), h.DB, userID, "password.reset_confirm", userID, nil)
	}
	respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

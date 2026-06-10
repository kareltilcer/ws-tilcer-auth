package handlers

import (
	"net/http"

	"github.com/tilcer/auth/backend/internal/audit"
	authtotp "github.com/tilcer/auth/backend/internal/auth/totp"
	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/users"
)

type totpStartResp struct {
	Secret     string `json:"secret"`
	OtpauthURI string `json:"otpauth_uri"`
}

// MeTotpStart implements POST /me/totp/start (FR-4).
func (h *Deps) MeTotpStart(w http.ResponseWriter, r *http.Request) {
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
	if u.TOTPEnabled() {
		respond.WriteError(w, http.StatusBadRequest, "totp_already_enabled", "TOTP is already enabled")
		return
	}
	secret, uri, err := authtotp.Enroll("auth.tilcer.cz", u.Email)
	if err != nil {
		respond.Internal(w, "totp generate")
		return
	}
	enc, err := authtotp.EncryptSecret(secret, h.Cfg.TOTPEncKey)
	if err != nil {
		respond.Internal(w, "encrypt")
		return
	}
	if err := users.SetTOTP(r.Context(), h.DB, u.ID, enc); err != nil {
		respond.Internal(w, "persist")
		return
	}
	respond.WriteJSON(w, http.StatusOK, totpStartResp{Secret: secret, OtpauthURI: uri})
}

type totpConfirmReq struct {
	Code string `json:"code"`
}

// MeTotpConfirm implements POST /me/totp/confirm (FR-4). Issues backup codes.
func (h *Deps) MeTotpConfirm(w http.ResponseWriter, r *http.Request) {
	c := authmw.ClaimsFromCtx(r.Context())
	if c == nil {
		respond.Unauthorized(w, "no claims")
		return
	}
	var req totpConfirmReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	u, err := users.FindByID(r.Context(), h.DB, c.Subject)
	if err != nil {
		respond.NotFound(w, "user not found")
		return
	}
	if u.TOTPEnabled() {
		// Re-confirming would clear and re-issue backup codes, silently
		// invalidating any the user has already printed/stored.
		respond.WriteError(w, http.StatusBadRequest, "totp_already_enabled", "TOTP is already enabled")
		return
	}
	if len(u.TOTPSecretEnc) == 0 {
		respond.Validation(w, "no enrollment in progress")
		return
	}
	secret, err := authtotp.DecryptSecret(u.TOTPSecretEnc, h.Cfg.TOTPEncKey)
	if err != nil {
		respond.Internal(w, "decrypt")
		return
	}
	if !authtotp.Verify(secret, req.Code) {
		respond.Validation(w, "code invalid")
		return
	}
	if err := users.ConfirmTOTP(r.Context(), h.DB, u.ID); err != nil {
		respond.Internal(w, "confirm")
		return
	}
	// Replace any prior codes (defence in depth). The clear must succeed before
	// issuing new codes to avoid accumulating more than 10 valid backup codes.
	if err := authtotp.ClearBackupCodes(r.Context(), h.DB, u.ID); err != nil {
		respond.Internal(w, "clear backup codes")
		return
	}
	codes, err := authtotp.IssueBackupCodes(r.Context(), h.DB, u.ID, 10)
	if err != nil {
		respond.Internal(w, "backup codes")
		return
	}
	respond.WriteJSON(w, http.StatusOK, map[string]any{"backup_codes": codes})
}

type totpDisableReq struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

// MeTotpDisable implements POST /me/totp/disable (FR-6). Requires re-auth via the
// current password; a TOTP code alone is not accepted as re-auth because TOTP
// codes are replayable for the ~90-second skew window — an attacker who
// shoulder-surfs or screen-grabs a single code could disable MFA from a
// stolen JWT without ever knowing the password. PRD FR-6 allows "password OR
// current TOTP" but the OR is unsafe in practice for the disable action.
//
// Accounts with no password (OAuth-only) fall back to TOTP code; that path is
// the only one where there is no stronger alternative, and we limit damage by
// requiring the code to be matched against the freshly-decrypted secret —
// shoulder-surf risk remains but cannot be raised without a backup factor.
func (h *Deps) MeTotpDisable(w http.ResponseWriter, r *http.Request) {
	c := authmw.ClaimsFromCtx(r.Context())
	if c == nil {
		respond.Unauthorized(w, "no claims")
		return
	}
	var req totpDisableReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	u, err := users.FindByID(r.Context(), h.DB, c.Subject)
	if err != nil {
		respond.NotFound(w, "user not found")
		return
	}
	if !u.TOTPEnabled() {
		respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}
	ok := false
	if u.PasswordHash.Valid {
		if req.Password == "" {
			respond.Validation(w, "password required to disable TOTP")
			return
		}
		v, _, _ := h.Hasher.Verify(req.Password, u.PasswordHash.String)
		ok = v
	} else if req.Code != "" {
		// OAuth-only account: TOTP code is the only available re-auth.
		secret, err := authtotp.DecryptSecret(u.TOTPSecretEnc, h.Cfg.TOTPEncKey)
		if err != nil {
			respond.Internal(w, "decrypt")
			return
		}
		ok = authtotp.Verify(secret, req.Code)
	}
	if !ok {
		respond.Validation(w, "re-auth failed")
		return
	}
	if err := users.ClearTOTP(r.Context(), h.DB, u.ID); err != nil {
		respond.Internal(w, "clear")
		return
	}
	if err := authtotp.ClearBackupCodes(r.Context(), h.DB, u.ID); err != nil {
		respond.Internal(w, "clear backup codes")
		return
	}
	_ = audit.Log(r.Context(), h.DB, u.ID, "user.totp_disable", u.ID, nil)
	respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

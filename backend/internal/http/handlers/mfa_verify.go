package handlers

import (
	"errors"
	"net/http"

	"github.com/tilcer/auth/backend/internal/auth/mfachallenge"
	authtotp "github.com/tilcer/auth/backend/internal/auth/totp"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/sites"
	"github.com/tilcer/auth/backend/internal/users"
)

type mfaVerifyReq struct {
	MfaToken   string `json:"mfa_token"`
	Code       string `json:"code"`
	BackupCode string `json:"backup_code"`
}

// MfaVerify implements POST /login/mfa (FR-5). Resolves the challenge without
// consuming it, verifies the TOTP code or backup code, and only consumes the
// challenge on success. Wrong codes increment an attempt counter (PRD §8: 5
// per mfa_token then invalidate).
//
// The mfa_token can arrive either in the request body (password-login flow
// returns it in the JSON response and the FE echoes it back) or via the
// HttpOnly _mfa_pending cookie set by the OAuth callback when an MFA-enabled
// account completes Google sign-in. Body wins so explicit clients keep their
// existing wire shape.
func (h *Deps) MfaVerify(w http.ResponseWriter, r *http.Request) {
	u, site, ok := h.resolveMfaChallenge(w, r, true /* allowPendingCookie */, "" /* no caller-bound site */)
	if !ok {
		return
	}
	// Clear the pending-MFA cookie if present; the underlying mfa_token row is
	// already consumed in the DB, but clearing the client side keeps the
	// /login/mfa Path-scoped cookie from sticking around as dead weight.
	http.SetCookie(w, &http.Cookie{
		Name:     mfaPendingCookie,
		Value:    "",
		Path:     h.Cfg.PathPrefix() + "/login/mfa",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	h.completeLogin(w, r, u, site.ID, site.Key)
}

// resolveMfaChallenge runs the FR-5 challenge → verify → consume → site lookup
// path shared by /login/mfa and /internal/login/mfa. On success it returns the
// resolved user and the site the challenge was bound to; on any failure it
// writes the appropriate response and returns ok=false (caller bails).
//
// allowPendingCookie controls whether the `_mfa_pending` cookie may supply the
// mfa_token when the body omits it — only true for the interactive route
// (Mode A); BE→BE callers must always pass the token explicitly.
//
// expectedSiteKey, when non-empty, enforces that the challenge's site matches
// the caller's bound site (Mode B): the check fires BEFORE consuming the
// challenge or burning a backup code, so a foreign service-client cannot
// destroy state attached to another consumer's pending login. Mode A passes
// "" — the challenge's site is authoritative and there is no caller binding.
//
// The multi_site grant re-check (a grant may have been revoked during the MFA
// window) also runs BEFORE consume for the same reason: deny first, then
// destroy single-use state only on a successful verify.
func (h *Deps) resolveMfaChallenge(w http.ResponseWriter, r *http.Request, allowPendingCookie bool, expectedSiteKey string) (*users.User, *sites.Site, bool) {
	var req mfaVerifyReq
	if err := decodeJSON(r, &req); err != nil {
		respond.Validation(w, "invalid body")
		return nil, nil, false
	}
	if req.MfaToken == "" && allowPendingCookie {
		if ck, err := r.Cookie(mfaPendingCookie); err == nil && ck.Value != "" {
			req.MfaToken = ck.Value
		}
	}
	if req.MfaToken == "" {
		respond.Validation(w, "mfa_token required")
		return nil, nil, false
	}
	if req.Code == "" && req.BackupCode == "" {
		respond.Validation(w, "code or backup_code required")
		return nil, nil, false
	}
	ch, err := h.MFA.Resolve(r.Context(), req.MfaToken)
	if err != nil {
		respond.Unauthorized(w, "invalid challenge")
		return nil, nil, false
	}
	// Per-user MFA bucket: 10/15min per PRD §12. The challenge-level attempt
	// counter (5) is a tighter inner ring; this caps how many distinct
	// mfa_tokens a single user can burn through within the window.
	if !h.allowUserID(w, h.RateMfaUser, "mfa", ch.UserID) {
		return nil, nil, false
	}
	u, err := users.FindByID(r.Context(), h.DB, ch.UserID)
	if err != nil {
		respond.Unauthorized(w, "user vanished")
		return nil, nil, false
	}
	if u.Status != users.StatusActive {
		respond.Forbidden(w, "account inactive")
		return nil, nil, false
	}

	// Look up the site early so the caller-bound check and the multi_site
	// grant re-check can fire BEFORE we consume the challenge or burn a
	// backup code. A previous version did this after consume, which let a
	// foreign service-client (Mode B) destroy single-use state attached to
	// another consumer's pending login just by relaying the mfa_token.
	site, err := sites.FindByID(r.Context(), h.DB, ch.SiteID)
	if err != nil {
		respond.Internal(w, "site lookup")
		return nil, nil, false
	}
	if expectedSiteKey != "" && site.Key != expectedSiteKey {
		respond.Forbidden(w, "challenge site != caller's bound site")
		return nil, nil, false
	}
	if u.Type == users.MultiSite {
		ok, err := users.HasGrantOnSite(r.Context(), h.DB, u.ID, site.ID)
		if err != nil {
			respond.Internal(w, "grant lookup")
			return nil, nil, false
		}
		if !ok {
			respond.Forbidden(w, "no access to this site")
			return nil, nil, false
		}
	}

	// Verify the code BEFORE doing any destructive write. For TOTP we just
	// recompute the HOTP truncation (no side effect). For backup codes we
	// must consume atomically to prevent double-spend, but we defer that
	// consume until AFTER the challenge has been consumed: otherwise a race
	// where MFA.Consume returns ErrConsumed (concurrent submit, double-click)
	// would burn the user's backup code while still returning 401, costing
	// them one of only ten codes for nothing.
	verified := false
	useBackup := false
	if req.Code != "" {
		if !u.TOTPEnabled() {
			respond.Unauthorized(w, "totp not enrolled")
			return nil, nil, false
		}
		secret, err := authtotp.DecryptSecret(u.TOTPSecretEnc, h.Cfg.TOTPEncKey)
		if err != nil {
			respond.Internal(w, "decrypt secret")
			return nil, nil, false
		}
		verified = authtotp.Verify(secret, req.Code)
	} else if req.BackupCode != "" {
		// PRD §FR-5 also gates backup-code use on TOTP being enrolled — a
		// disabled TOTP wipes backup codes via ClearBackupCodes, so this is
		// belt-and-suspenders against a stale challenge surviving a recent
		// disable+re-enroll round.
		if !u.TOTPEnabled() {
			respond.Unauthorized(w, "totp not enrolled")
			return nil, nil, false
		}
		// Check existence + match without consuming. The atomic UPDATE in
		// the success branch below will be the actual single-use guard.
		var n int
		if err := h.DB.QueryRowContext(r.Context(),
			`SELECT COUNT(1) FROM backup_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
			ch.UserID, authtotp.HashCode(req.BackupCode)).Scan(&n); err != nil {
			respond.Internal(w, "backup verify")
			return nil, nil, false
		}
		verified = n == 1
		useBackup = verified
	}
	if !verified {
		_, burned, regErr := h.MFA.RegisterFailure(r.Context(), ch.ID)
		if regErr != nil {
			// Failing closed here: if we cannot record the failed attempt,
			// returning "code invalid" would let an attacker keep guessing
			// against this challenge without ever burning attempts. PRD §8's
			// 5-strikes cap depends on this UPDATE landing.
			respond.Internal(w, "mfa attempt")
			return nil, nil, false
		}
		if burned {
			respond.Unauthorized(w, "too many attempts")
			return nil, nil, false
		}
		respond.Unauthorized(w, "code invalid")
		return nil, nil, false
	}

	// Consume the challenge first (atomic). Only then mark the backup code
	// used, so a lost race on Consume preserves the backup code.
	if err := h.MFA.Consume(r.Context(), ch.ID); err != nil {
		if errors.Is(err, mfachallenge.ErrConsumed) {
			respond.Unauthorized(w, "challenge already consumed")
			return nil, nil, false
		}
		respond.Internal(w, "challenge consume")
		return nil, nil, false
	}
	if useBackup {
		ok, err := authtotp.ConsumeBackupCode(r.Context(), h.DB, ch.UserID, req.BackupCode)
		if err != nil && !errors.Is(err, authtotp.ErrBackupNotFound) {
			respond.Internal(w, "backup consume")
			return nil, nil, false
		}
		if !ok {
			// Lost a race against another in-flight backup-code redemption.
			// Surface as 401 so the FE prompts for a fresh code.
			respond.Unauthorized(w, "code invalid")
			return nil, nil, false
		}
	}
	return u, site, true
}

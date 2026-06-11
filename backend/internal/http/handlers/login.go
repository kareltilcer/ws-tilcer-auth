package handlers

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/tilcer/auth/backend/internal/audit"
	authjwt "github.com/tilcer/auth/backend/internal/auth/jwt"
	"github.com/tilcer/auth/backend/internal/auth/session"
	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/sites"
	"github.com/tilcer/auth/backend/internal/users"
)

type loginReq struct {
	Site     string `json:"site"`
	Email    string `json:"email"`
	Password string `json:"password"`
}

type mfaChallengeResp struct {
	MfaRequired bool   `json:"mfa_required"`
	MfaToken    string `json:"mfa_token"`
}

// Login implements POST /login (FR-3). Resolution order:
//  1. global account (multi_site/superuser) by email
//  2. else single_site account for (site, email)
//
// Runs a dummy Argon2id verify on a miss to maintain timing parity.
func (h *Deps) Login(w http.ResponseWriter, r *http.Request) {
	var req loginReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	req.Email = normEmail(req.Email)
	if req.Email == "" || req.Password == "" || req.Site == "" {
		respond.Validation(w, "site, email, password required")
		return
	}
	// Per-email bucket: a botnet rotating IPs still hits this. Applied before
	// the DB lookup so unknown-email attempts also count against the bucket
	// (otherwise the limiter would only kick in once a real user existed).
	if !h.allowEmail(w, h.RateLoginEmail, "login", req.Email) {
		return
	}
	site, err := sites.FindByKeyOrID(r.Context(), h.DB, req.Site)
	if err != nil {
		respond.NotFound(w, "unknown site")
		return
	}

	candidate, isGlobal, err := h.resolveLogin(r, site, req.Email)
	if err != nil {
		respond.Internal(w, "lookup failed")
		return
	}

	if candidate == nil || !candidate.PasswordHash.Valid {
		// Constant-time enumeration defence.
		h.Hasher.VerifyDummy()
		_ = audit.Log(r.Context(), h.DB, "", "auth.login_fail", req.Email, map[string]any{
			"site": req.Site, "reason": "unknown_or_no_password",
		})
		respond.Unauthorized(w, "invalid credentials")
		return
	}

	// Always run the password verify so the response timing for "wrong password"
	// and "right password, but account isn't allowed in" stay aligned. The
	// status gates below intentionally fire BEFORE the password-correctness
	// check is consulted: that way 403 'email not verified' / 'account
	// disabled' cannot be used as an oracle for (email, password) pair
	// correctness (PRD §4 no-enumeration). The downside — a probe with the
	// wrong password against a disabled/unverified account still gets 403 —
	// is acceptable; the existence of the account is already implied by
	// reaching this branch instead of the dummy-verify branch above.
	ok, needsRehash, verifyErr := h.Hasher.Verify(req.Password, candidate.PasswordHash.String)
	if verifyErr != nil {
		respond.Unauthorized(w, "invalid credentials")
		return
	}

	if candidate.Status == users.StatusDisabled {
		respond.Forbidden(w, "account disabled")
		return
	}
	if !candidate.EmailVerified || candidate.Status == users.StatusPending {
		respond.Forbidden(w, "email not verified")
		return
	}

	if !ok {
		_ = audit.Log(r.Context(), h.DB, candidate.ID, "auth.login_fail", req.Email, map[string]any{
			"site": req.Site, "reason": "bad_password",
		})
		respond.Unauthorized(w, "invalid credentials")
		return
	}

	if needsRehash {
		if newHash, err := h.Hasher.Encode(req.Password); err == nil {
			if upErr := users.UpdatePassword(r.Context(), h.DB, candidate.ID, newHash); upErr != nil {
				h.Logger.Warn("rehash persist failed",
					slog.String("user_id", candidate.ID),
					slog.String("err", upErr.Error()),
				)
			}
		}
	}

	// Site-access check for multi_site (superuser passes; single_site already
	// matched (site, email) above).
	if isGlobal && candidate.Type == users.MultiSite {
		ok, err := users.HasGrantOnSite(r.Context(), h.DB, candidate.ID, site.ID)
		if err != nil {
			respond.Internal(w, "grant lookup")
			return
		}
		if !ok {
			respond.Forbidden(w, "no access to this site")
			return
		}
	}

	// TOTP gate.
	if candidate.TOTPEnabled() {
		_, plain, err := h.MFA.Issue(r.Context(), candidate.ID, site.ID)
		if err != nil {
			respond.Internal(w, "mfa issue")
			return
		}
		respond.WriteJSON(w, http.StatusOK, mfaChallengeResp{MfaRequired: true, MfaToken: plain})
		return
	}

	// Mint session + JWT.
	h.completeLogin(w, r, candidate, site.ID, site.Key)
}

func (h *Deps) resolveLogin(r *http.Request, site *sites.Site, email string) (*users.User, bool, error) {
	global, err := users.FindGlobalByEmail(r.Context(), h.DB, email)
	if err == nil {
		return global, true, nil
	}
	if !errors.Is(err, users.ErrNotFound) {
		return nil, false, err
	}
	single, err := users.FindSingleByEmail(r.Context(), h.DB, site.ID, email)
	if err == nil {
		return single, false, nil
	}
	if errors.Is(err, users.ErrNotFound) {
		return nil, false, nil
	}
	return nil, false, err
}

// mintForUser computes roles + signs the site-scoped JWT for (u, site). On any
// error it writes the 5xx response and returns ok=false so the caller bails
// without touching cookies, the session table, or the audit log.
func (h *Deps) mintForUser(w http.ResponseWriter, r *http.Request, u *users.User, siteID, siteKey string) (string, bool) {
	roles, err := h.rolesForToken(r, u, siteID)
	if err != nil {
		respond.Internal(w, "roles lookup")
		return "", false
	}
	jwtStr, _, err := h.JWTSigner.Mint(authjwt.MintInput{
		UserID:      u.ID,
		Email:       u.Email,
		DisplayName: u.DisplayName,
		Type:        authjwt.UserType(u.Type),
		SiteKey:     siteKey,
		Roles:       roles,
	})
	if err != nil {
		respond.Internal(w, "jwt mint")
		return "", false
	}
	return jwtStr, true
}

// completeLogin issues the session cookie + JWT, used by both Login and the
// MFA path. JWT mint happens BEFORE the cookie is written so a roles-lookup or
// mint failure returns a clean 5xx rather than a 5xx with a stray Set-Cookie
// (the response body has no access_token but the browser would still hold a
// valid session). Session insert is the last fallible step before respond.
func (h *Deps) completeLogin(w http.ResponseWriter, r *http.Request, u *users.User, siteID, siteKey string) {
	jwtStr, ok := h.mintForUser(w, r, u, siteID, siteKey)
	if !ok {
		return
	}
	_, plainSession, err := h.Sessions.Create(r.Context(), u.ID, r.UserAgent(), authmw.IPKey(r), siteID)
	if err != nil {
		respond.Internal(w, "session create")
		return
	}
	setSessionCookie(w, plainSession, h.Sessions.TTL())
	_ = audit.Log(r.Context(), h.DB, u.ID, "auth.login_success", u.ID, map[string]any{
		"site": siteKey, "type": string(u.Type), "via": "interactive",
	})
	respond.WriteJSON(w, http.StatusOK, tokenResponse{
		AccessToken: jwtStr,
		TokenType:   "Bearer",
		ExpiresIn:   int(h.JWTSigner.AccessTTL().Seconds()),
		Site:        siteKey,
	})
}

// completeLoginNoSession mints + returns the site-scoped JWT WITHOUT touching
// the session cookie. Used by the V2 BE→BE flows (/internal/login + /internal/
// login/mfa) where the consumer owns its own session lifecycle. The `via`
// label distinguishes the audit row source ("service" for Mode B).
func (h *Deps) completeLoginNoSession(w http.ResponseWriter, r *http.Request, u *users.User, siteID, siteKey, via string) {
	jwtStr, ok := h.mintForUser(w, r, u, siteID, siteKey)
	if !ok {
		return
	}
	meta := map[string]any{"site": siteKey, "type": string(u.Type)}
	if via != "" {
		meta["via"] = via
		if client := authmw.ServiceClientFromCtx(r.Context()); client != nil {
			meta["client"] = client.Key
		}
	}
	_ = audit.Log(r.Context(), h.DB, u.ID, "auth.login_success", u.ID, meta)
	respond.WriteJSON(w, http.StatusOK, tokenResponse{
		AccessToken: jwtStr,
		TokenType:   "Bearer",
		ExpiresIn:   int(h.JWTSigner.AccessTTL().Seconds()),
		Site:        siteKey,
	})
}

// rolesForToken returns the roles claim for a (user, site) pair, applying the
// PRD §3.3 superuser wildcard rule.
func (h *Deps) rolesForToken(r *http.Request, u *users.User, siteID string) ([]string, error) {
	if u.Type == users.Superuser {
		return []string{"*"}, nil
	}
	return users.RolesOnSite(r.Context(), h.DB, u.ID, siteID)
}

func setSessionCookie(w http.ResponseWriter, value string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     session.CookieName,
		Value:    value,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(ttl.Seconds()),
	})
}

func clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     session.CookieName,
		Value:    "",
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

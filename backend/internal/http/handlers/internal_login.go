package handlers

import (
	"net/http"
	"strconv"

	"github.com/tilcer/auth/backend/internal/audit"
	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/ratelimit"
	"github.com/tilcer/auth/backend/internal/sites"
	"github.com/tilcer/auth/backend/internal/users"
)

type internalLoginReq struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Site     string `json:"site,omitempty"`
}

// InternalLogin implements POST /internal/login (FR-21, V2). BE→BE service-client
// gated. Mirrors FR-3 credential resolution exactly — global-then-single, dummy
// verify on miss, status gates before password-correctness oracle, multi_site
// grant check — but sets NO cookie. The site is the CALLER'S bound site (the
// optional body `site` must match, else 403).
//
// Rate limiting is keyed on (client, email) rather than IP: the IP a Mode B
// consumer presents is its own server's address, which is useless as a
// brute-force signal. A per-(client, email) bucket caps an attacker hitting
// /internal/login through the consumer with one user's email.
//
// TOTP is proxied: a TOTP-enabled account gets back {mfa_required, mfa_token}
// and the consumer relays it to /internal/login/mfa. Google OAuth is NOT
// available here — auth-hosted /oauth/google/start handles that even in Mode B.
func (h *Deps) InternalLogin(w http.ResponseWriter, r *http.Request) {
	client := authmw.ServiceClientFromCtx(r.Context())
	if client == nil {
		respond.Unauthorized(w, "missing service secret")
		return
	}

	var req internalLoginReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	req.Email = normEmail(req.Email)
	if req.Email == "" || req.Password == "" {
		respond.Validation(w, "email and password required")
		return
	}
	if req.Site != "" && req.Site != client.SiteKey {
		respond.Forbidden(w, "site != caller's bound site")
		return
	}

	if !h.allowInternalLogin(w, client.ID, req.Email) {
		return
	}

	site, err := sites.FindByKey(r.Context(), h.DB, client.SiteKey)
	if err != nil {
		// The client binds to sites.id via FK; the row should always exist.
		respond.Internal(w, "site lookup")
		return
	}

	candidate, isGlobal, err := h.resolveLogin(r, site, req.Email)
	if err != nil {
		respond.Internal(w, "lookup failed")
		return
	}

	if candidate == nil || !candidate.PasswordHash.Valid {
		h.Hasher.VerifyDummy()
		_ = audit.Log(r.Context(), h.DB, "", "auth.login_fail", req.Email, map[string]any{
			"site": client.SiteKey, "reason": "unknown_or_no_password", "via": "service", "client": client.Key,
		})
		respond.Unauthorized(w, "invalid credentials")
		return
	}

	// Same ordering as FR-3 (login.go): always run the password verify so wrong-
	// password and status-gate timings stay aligned. Status gates fire before the
	// password-correctness check is consulted so 403 cannot oracle credential pairs.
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
			"site": client.SiteKey, "reason": "bad_password", "via": "service", "client": client.Key,
		})
		respond.Unauthorized(w, "invalid credentials")
		return
	}

	if needsRehash {
		if newHash, err := h.Hasher.Encode(req.Password); err == nil {
			_ = users.UpdatePassword(r.Context(), h.DB, candidate.ID, newHash)
		}
	}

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

	if candidate.TOTPEnabled() {
		_, plain, err := h.MFA.Issue(r.Context(), candidate.ID, site.ID)
		if err != nil {
			respond.Internal(w, "mfa issue")
			return
		}
		respond.WriteJSON(w, http.StatusOK, mfaChallengeResp{MfaRequired: true, MfaToken: plain})
		return
	}

	h.completeLoginNoSession(w, r, candidate, site.ID, site.Key, "service")
}

// InternalLoginMfa implements POST /internal/login/mfa (FR-21, V2). Same MFA
// verification path as /login/mfa, but no cookie is set and the site is bound
// by the caller's service client (not the body). resolveMfaChallenge enforces
// that the challenge's site == client.SiteKey BEFORE consuming the challenge
// or burning a backup code, so a foreign client cannot destroy single-use
// state attached to another consumer's pending login.
func (h *Deps) InternalLoginMfa(w http.ResponseWriter, r *http.Request) {
	client := authmw.ServiceClientFromCtx(r.Context())
	if client == nil {
		respond.Unauthorized(w, "missing service secret")
		return
	}
	u, site, ok := h.resolveMfaChallenge(w, r, false /* no _mfa_pending cookie */, client.SiteKey)
	if !ok {
		return
	}
	h.completeLoginNoSession(w, r, u, site.ID, site.Key, "service")
}

// allowInternalLogin caps (client, email) attempts via the dedicated internal-
// login bucket. Returns false (with 429 written) when exhausted.
func (h *Deps) allowInternalLogin(w http.ResponseWriter, clientID, email string) bool {
	limiter := h.RateInternalLogin
	if limiter == nil {
		return true
	}
	return allowKey(w, limiter, "iclient:"+clientID+":"+email)
}

// allowKey is a thin wrapper that writes a 429 with Retry-After when the bucket
// is empty. Generalizes the per-email/per-userID helpers in handlers.go without
// reaching into them — those carry call-site-specific labels.
func allowKey(w http.ResponseWriter, limiter *ratelimit.Limiter, key string) bool {
	ok, retry := limiter.Allow(key)
	if ok {
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
	respond.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts for this identity")
	return false
}

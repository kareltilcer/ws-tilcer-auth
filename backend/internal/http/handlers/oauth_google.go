package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tilcer/auth/backend/internal/auth/oauth"
	"github.com/tilcer/auth/backend/internal/db"
	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/ids"
	"github.com/tilcer/auth/backend/internal/sites"
	"github.com/tilcer/auth/backend/internal/users"
)

// OAuthGoogleStart implements GET /oauth/google/start (FR-7).
func (h *Deps) OAuthGoogleStart(w http.ResponseWriter, r *http.Request) {
	site := r.URL.Query().Get("site")
	if site == "" {
		respond.Validation(w, "site required")
		return
	}
	if _, err := sites.FindByKeyOrID(r.Context(), h.DB, site); err != nil {
		respond.NotFound(w, "unknown site")
		return
	}
	redirect := r.URL.Query().Get("redirect")
	if redirect != "" && !originAllowed(redirect, h.Cfg.AllowedOrigins) {
		respond.Validation(w, "redirect not allowed")
		return
	}
	if h.Cfg.GoogleOAuthClientID == "" || h.Cfg.GoogleOAuthClientSecret == "" {
		respond.WriteError(w, http.StatusServiceUnavailable, "oauth_unconfigured", "Google OAuth is not configured")
		return
	}
	client := oauth.NewGoogleClient(h.Cfg.GoogleOAuthClientID, h.Cfg.GoogleOAuthClientSecret, h.Cfg.BaseURL+"/oauth/google/callback")
	state, nonce, err := oauth.SignState(h.Cfg.JWTSecret, site, redirect, 10*time.Minute)
	if err != nil {
		respond.Internal(w, "state sign")
		return
	}
	// Bind the nonce to the browser via a short-lived cookie so the state token
	// cannot be replayed from a different browser (OAuth CSRF protection).
	http.SetCookie(w, &http.Cookie{
		Name:     "_oauth_nonce",
		Value:    nonce,
		Path:     h.Cfg.PathPrefix() + "/oauth/google/callback",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int((10 * time.Minute).Seconds()),
	})
	http.Redirect(w, r, client.ConsentURL(state), http.StatusFound)
}

// OAuthGoogleCallback implements GET /oauth/google/callback (FR-7).
func (h *Deps) OAuthGoogleCallback(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	rawState := r.URL.Query().Get("state")
	if code == "" || rawState == "" {
		respond.Unauthorized(w, "missing code/state")
		return
	}
	st, err := oauth.VerifyState(h.Cfg.JWTSecret, rawState)
	if err != nil {
		respond.Unauthorized(w, "bad state")
		return
	}
	// Verify the nonce cookie matches the state to prevent replay attacks.
	nonceCk, err := r.Cookie("_oauth_nonce")
	if err != nil || nonceCk.Value == "" || nonceCk.Value != st.Nonce {
		respond.Unauthorized(w, "state nonce mismatch")
		return
	}
	// Consume the nonce cookie immediately.
	http.SetCookie(w, &http.Cookie{
		Name:     "_oauth_nonce",
		Value:    "",
		Path:     h.Cfg.PathPrefix() + "/oauth/google/callback",
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	site, err := sites.FindByKeyOrID(r.Context(), h.DB, st.Site)
	if err != nil {
		respond.NotFound(w, "unknown site")
		return
	}
	client := oauth.NewGoogleClient(h.Cfg.GoogleOAuthClientID, h.Cfg.GoogleOAuthClientSecret, h.Cfg.BaseURL+"/oauth/google/callback")
	info, err := client.Exchange(r.Context(), code)
	if err != nil {
		respond.WriteError(w, http.StatusBadGateway, "google_exchange_failed", err.Error())
		return
	}
	if !info.EmailVerified {
		respond.Forbidden(w, "google email not verified")
		return
	}

	user, needsLink, err := h.resolveOrCreateGoogleUser(r, site.ID, info)
	if err != nil {
		if users.IsConflict(err) {
			respond.Conflict(w, "email already in use by another account")
			return
		}
		if errors.Is(err, errOAuthInactive) {
			respond.Forbidden(w, "account not active")
			return
		}
		respond.Internal(w, "user resolve")
		return
	}
	// Site-access gate parity with /login. Without this:
	//   - a multi_site user who controls an account at site A could authenticate
	//     against site B by initiating OAuth there;
	//   - a single_site user (bound to site A) whose Google identity is already
	//     linked could complete OAuth at site B and land with a session cookie
	//     scoped to a site they don't belong to (PRD §3.2 binding violation).
	// Superusers pass; they're cross-site by definition.
	switch user.Type {
	case users.MultiSite:
		hasGrant, err := users.HasGrantOnSite(r.Context(), h.DB, user.ID, site.ID)
		if err != nil {
			respond.Internal(w, "grant lookup")
			return
		}
		if !hasGrant {
			respond.Forbidden(w, "no access to this site")
			return
		}
	case users.SingleSite:
		if !user.SiteID.Valid || user.SiteID.String != site.ID {
			respond.Forbidden(w, "no access to this site")
			return
		}
	}
	// Link AFTER the gate so a rejected OAuth flow does not leave an orphan
	// oauth_identities row that a later flow could ride into the account.
	if needsLink {
		if err := h.linkGoogle(r, user.ID, info.Sub); err != nil {
			respond.Internal(w, "link google")
			return
		}
	}
	if user.TOTPEnabled() {
		_, plain, err := h.MFA.Issue(r.Context(), user.ID, site.ID)
		if err != nil {
			respond.Internal(w, "mfa issue")
			return
		}
		// Put the mfa_token in a short-lived HttpOnly cookie scoped to
		// /login/mfa, NOT in the redirect URL. A token in the query string
		// leaks via Referer to every sub-resource the destination FE loads
		// (analytics, fonts, error trackers), and into browser history — a
		// single-use credential turned into a passive exfiltration channel.
		// The FE detects the cookie / `mfa_required` flag and POSTs the user
		// code to /login/mfa; the cookie rides along automatically.
		http.SetCookie(w, &http.Cookie{
			Name:     mfaPendingCookie,
			Value:    plain,
			Path:     h.Cfg.PathPrefix() + "/login/mfa",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   int(h.MFA.TTL().Seconds()),
		})
		next := st.Redirect
		if next == "" {
			// Browser redirect → the SPA, so AppBaseURL() (not BaseURL, which is the
			// /api origin and would 404 /login/mfa against the backend).
			next = h.Cfg.AppBaseURL() + "/login/mfa"
		}
		u, _ := url.Parse(next)
		q := u.Query()
		q.Set("mfa_required", "1")
		q.Set("site", site.Key)
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}

	_, plainSession, err := h.Sessions.Create(r.Context(), user.ID, r.UserAgent(), authmw.IPKey(r), site.ID)
	if err != nil {
		respond.Internal(w, "session create")
		return
	}
	setSessionCookie(w, plainSession, h.Sessions.TTL())
	// Redirect to the originating FE. The FE will call /token/refresh to receive
	// its bearer JWT — we don't expose the JWT via the URL, and we don't mint one
	// here because nothing on this code path consumes it.
	target := st.Redirect
	if target == "" {
		// Browser lands on the SPA, not the API origin.
		target = h.Cfg.AppBaseURL()
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// errOAuthInactive is sentinel-style: the OAuth callback maps it to 403 instead
// of "user not found" so disabled accounts can't quietly regain access.
var errOAuthInactive = errors.New("oauth: account not active")

// mfaPendingCookie carries the mfa_token across the OAuth → /login/mfa hop.
// HttpOnly + Path-scoped so it never leaks into Referer / browser history; the
// FE detects the `mfa_required=1` query param on the redirect and POSTs the
// user-entered code to /login/mfa, where the cookie rides along automatically.
const mfaPendingCookie = "_mfa_pending"

// resolveOrCreateGoogleUser implements the FR-7 account-resolution rules.
// needsLink is true when the caller must INSERT an oauth_identities row after
// the site-access gate passes; existing-identity matches already have a row.
func (h *Deps) resolveOrCreateGoogleUser(r *http.Request, siteID string, info *oauth.IDInfo) (*users.User, bool, error) {
	// 1) Existing OAuth identity → that user (status must be active).
	row := h.DB.QueryRowContext(r.Context(),
		`SELECT user_id FROM oauth_identities WHERE provider = 'google' AND provider_user_id = ?`, info.Sub)
	var existingUserID string
	if err := row.Scan(&existingUserID); err == nil {
		u, err := users.FindByID(r.Context(), h.DB, existingUserID)
		if err != nil {
			return nil, false, err
		}
		if u.Status != users.StatusActive {
			return nil, false, errOAuthInactive
		}
		return u, false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, false, err
	}

	// 2) Apply §3.2: global wins; else single_site on (site, email); else create single_site.
	if u, err := users.FindGlobalByEmail(r.Context(), h.DB, info.Email); err == nil {
		if u.Status != users.StatusActive {
			return nil, false, errOAuthInactive
		}
		return u, true, nil
	} else if !errors.Is(err, users.ErrNotFound) {
		return nil, false, err
	}
	if u, err := users.FindSingleByEmail(r.Context(), h.DB, siteID, info.Email); err == nil {
		if u.Status != users.StatusActive {
			return nil, false, errOAuthInactive
		}
		return u, true, nil
	} else if !errors.Is(err, users.ErrNotFound) {
		return nil, false, err
	}

	// 3) Create a fresh single_site account.
	var created *users.User
	txErr := db.WithTx(r.Context(), h.DB, func(tx *sql.Tx) error {
		if err := users.EnsureNoEmailConflict(r.Context(), tx, info.Email, users.SingleSite, siteID, ""); err != nil {
			return err
		}
		u := &users.User{
			ID:            ids.New(),
			Email:         info.Email,
			EmailVerified: true,
			DisplayName:   info.Name,
			Type:          users.SingleSite,
			SiteID:        sql.NullString{String: siteID, Valid: true},
			Status:        users.StatusActive,
		}
		if err := users.Create(r.Context(), tx, u); err != nil {
			return err
		}
		created = u
		return nil
	})
	if txErr != nil {
		return nil, false, txErr
	}
	return created, true, nil
}

func (h *Deps) linkGoogle(r *http.Request, userID, sub string) error {
	_, err := h.DB.ExecContext(r.Context(),
		`INSERT OR IGNORE INTO oauth_identities(id, user_id, provider, provider_user_id) VALUES (?, ?, 'google', ?)`,
		ids.New(), userID, sub)
	return err
}

// originAllowed parses url and checks against the cors allowlist (wildcard-aware).
func originAllowed(target string, allowed []string) bool {
	u, err := url.Parse(target)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	origin := u.Scheme + "://" + u.Host
	for _, a := range allowed {
		a = strings.TrimRight(a, "/")
		if a == origin {
			return true
		}
		au, err := url.Parse(a)
		if err != nil || !strings.HasPrefix(au.Host, "*.") {
			continue
		}
		if au.Scheme != u.Scheme {
			continue
		}
		suffix := au.Host[1:]
		if strings.HasSuffix(u.Host, suffix) && len(u.Host) > len(suffix) {
			return true
		}
	}
	return false
}

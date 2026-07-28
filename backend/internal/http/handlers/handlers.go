// Package handlers contains every HTTP handler. They depend on the Deps bag built
// by httpx.NewRouter and are kept small — domain logic lives in the internal/users,
// internal/sites, internal/auth/* packages.
package handlers

import (
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	authjwt "github.com/tilcer/auth/backend/internal/auth/jwt"
	"github.com/tilcer/auth/backend/internal/auth/mfachallenge"
	"github.com/tilcer/auth/backend/internal/auth/password"
	"github.com/tilcer/auth/backend/internal/auth/session"
	"github.com/tilcer/auth/backend/internal/config"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/mail"
	"github.com/tilcer/auth/backend/internal/ratelimit"
	"github.com/tilcer/auth/backend/internal/users"
)

// Deps is the dependency bag shared by every handler.
type Deps struct {
	Cfg       *config.Config
	DB        *sql.DB
	Logger    *slog.Logger
	Hasher    *password.Hasher
	JWTSigner *authjwt.Signer
	Sessions  *session.Store
	MFA       *mfachallenge.Store
	Mailer    mail.Mailer

	// Per-account/per-email rate limiters per PRD §8/§12. The route-level
	// IP limiters in server.go cap noise from a single network; these cap
	// brute-force against a single identity regardless of source IP.
	RateLoginEmail    *ratelimit.Limiter // 5 per email / 15 min
	RateResetEmail    *ratelimit.Limiter // 3 per email / hour
	RateMfaUser       *ratelimit.Limiter // 10 per user / 15 min
	RateInternalLogin *ratelimit.Limiter // V2: 5 per (client, email) / 15 min — FR-21
}

// allowEmail consumes a token from limiter for the given email + bucket label.
// Returns false (and writes a 429) when the bucket is empty so callers can just
// `if !h.allowEmail(...) { return }`. Empty email is treated as "no limit" to
// avoid silently sharing a global bucket across malformed requests.
//
// Callers MUST pass an already-normalized email (normEmail) — the bucket key
// and any downstream DB lookup share this value and would diverge if we
// silently re-normalized here.
func (h *Deps) allowEmail(w http.ResponseWriter, limiter *ratelimit.Limiter, label, email string) bool {
	if email == "" || limiter == nil {
		return true
	}
	ok, retry := limiter.Allow(label + ":" + email)
	if ok {
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
	respond.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts for this identity")
	return false
}

// allowUserID does the same as allowEmail but keyed by user id (e.g. MFA).
func (h *Deps) allowUserID(w http.ResponseWriter, limiter *ratelimit.Limiter, label, userID string) bool {
	if userID == "" || limiter == nil {
		return true
	}
	ok, retry := limiter.Allow(label + ":" + userID)
	if ok {
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
	respond.WriteError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts for this account")
	return false
}

// decodeJSON is a small helper to deserialize request bodies with a size cap.
func decodeJSON(r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, 64*1024)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// buildEmailLink assembles a link emailed to a user for a token-gated flow
// (verify-email, invite, password reset). The path is a SPA route, so the link is
// built from AppBaseURL() (the browser-facing SPA origin), NOT BaseURL (the API
// origin): in a split deploy BaseURL carries an /api prefix, and /api/invite hits
// the backend — which has no GET handler for it — and 404s. Both values are
// URL-query-escaped: the token is RawURLEncoding (already safe) but siteKey is
// site-controlled and a reserved character (`&`, `#`, `+`, space, …) would
// otherwise truncate or corrupt the query and drop the token or site from the
// link. site is omitted entirely when empty (multi_site/superuser invitees have
// no bound site).
func (h *Deps) buildEmailLink(path, token, siteKey string) string {
	link := h.Cfg.AppBaseURL() + path + "?token=" + url.QueryEscape(token)
	if siteKey != "" {
		link += "&site=" + url.QueryEscape(siteKey)
	}
	return link
}

// parseRFC parses RFC3339Nano timestamps with the import already used elsewhere.
func parseRFC(s string) (time.Time, error) { return time.Parse(time.RFC3339Nano, s) }

// normEmail lowercases + trims; the schema and uniqueness rules require it.
func normEmail(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// likeEscape neutralizes SQLite LIKE metacharacters (`%`, `_`, and the escape
// char itself) so user input is treated literally. Callers must pair this with
// `LIKE ? ESCAPE '\'` in the query.
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func likeEscape(s string) string { return likeEscaper.Replace(s) }

// publicUser is the JSON shape of components.schemas.UserPublic.
type publicUser struct {
	ID            string    `json:"id"`
	Email         string    `json:"email"`
	EmailVerified bool      `json:"email_verified"`
	DisplayName   string    `json:"display_name"`
	Type          string    `json:"type"`
	SiteID        *string   `json:"site_id,omitempty"`
	SiteKey       *string   `json:"site_key,omitempty"`
	Status        string    `json:"status"`
	TOTPEnabled   bool      `json:"totp_enabled"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func toPublic(u *users.User) publicUser {
	var siteID, siteKey *string
	if u.SiteID.Valid {
		v := u.SiteID.String
		siteID = &v
	}
	if u.SiteKey.Valid {
		v := u.SiteKey.String
		siteKey = &v
	}
	return publicUser{
		ID:            u.ID,
		Email:         u.Email,
		EmailVerified: u.EmailVerified,
		DisplayName:   u.DisplayName,
		Type:          string(u.Type),
		SiteID:        siteID,
		SiteKey:       siteKey,
		Status:        string(u.Status),
		TOTPEnabled:   u.TOTPEnabled(),
		CreatedAt:     u.CreatedAt,
		UpdatedAt:     u.UpdatedAt,
	}
}

// tokenResponse mirrors components.schemas.TokenResponse.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Site        string `json:"site"`
}

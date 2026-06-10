package httpx

import (
	"context"
	"database/sql"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	authjwt "github.com/tilcer/auth/backend/internal/auth/jwt"
	"github.com/tilcer/auth/backend/internal/auth/mfachallenge"
	"github.com/tilcer/auth/backend/internal/auth/password"
	"github.com/tilcer/auth/backend/internal/auth/session"
	"github.com/tilcer/auth/backend/internal/config"
	"github.com/tilcer/auth/backend/internal/db"
	"github.com/tilcer/auth/backend/internal/http/handlers"
	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/mail"
	"github.com/tilcer/auth/backend/internal/ratelimit"
)

// Deps is the dependency bag handlers reuse.
type Deps struct {
	Cfg       *config.Config
	DB        *sql.DB
	Logger    *slog.Logger
	Hasher    *password.Hasher
	JWTSigner *authjwt.Signer
	Sessions  *session.Store
	MFA       *mfachallenge.Store
	Mailer    mail.Mailer
}

// NewRouter builds the full chi router with global middleware + every route group.
// Handlers are wired in as they land in later phases; routes not yet implemented
// return 501 to make the gap obvious without hiding the route surface.
func NewRouter(d *Deps) http.Handler {
	r := chi.NewRouter()

	// Per-email/per-account limiters per PRD §8/§12. These complement the
	// route-level IP limiters: an attacker rotating IPs still hits a per-email
	// bucket, and an attacker spoofing email still hits the per-IP one. Each
	// is config-gated so AUTH_RATELIMIT_*=0 (or absent test-fixture value)
	// nils out the limiter; the handler helpers treat nil as "no limit".
	var rlLoginEmail, rlResetEmail, rlMfaUser *ratelimit.Limiter
	if d.Cfg.RateLoginEmailEvents > 0 {
		rlLoginEmail = ratelimit.New(ratelimit.Spec{Events: d.Cfg.RateLoginEmailEvents, Window: 15 * time.Minute})
	}
	if d.Cfg.RateResetEmailEvents > 0 {
		rlResetEmail = ratelimit.New(ratelimit.Spec{Events: d.Cfg.RateResetEmailEvents, Window: time.Hour})
	}
	if d.Cfg.RateMfaUserEvents > 0 {
		rlMfaUser = ratelimit.New(ratelimit.Spec{Events: d.Cfg.RateMfaUserEvents, Window: 15 * time.Minute})
	}

	hd := &handlers.Deps{
		Cfg:            d.Cfg,
		DB:             d.DB,
		Logger:         d.Logger,
		Hasher:         d.Hasher,
		JWTSigner:      d.JWTSigner,
		Sessions:       d.Sessions,
		MFA:            d.MFA,
		Mailer:         d.Mailer,
		RateLoginEmail: rlLoginEmail,
		RateResetEmail: rlResetEmail,
		RateMfaUser:    rlMfaUser,
	}

	cors := authmw.NewCORS(d.Cfg.AllowedOrigins)
	csrf := authmw.NewCSRF(cors)

	r.Use(authmw.RequestID)
	r.Use(authmw.Recover(d.Logger))
	r.Use(authmw.RequestLog(d.Logger))
	r.Use(cors.Handler)
	// Issue the csrf cookie globally so the FE always has it ready to echo.
	// Enforcement is scoped to cookie-auth state-changers (refresh, logout) per PRD §8.
	r.Use(csrf.Issue)

	// Per-route rate limiters per PRD §8 defaults.
	rlSignup := ratelimit.New(ratelimit.Spec{Events: 5, Window: time.Hour})
	rlLogin := ratelimit.New(ratelimit.Spec{Events: 20, Window: 15 * time.Minute})
	rlMfa := ratelimit.New(ratelimit.Spec{Events: 10, Window: 15 * time.Minute})
	rlReset := ratelimit.New(ratelimit.Spec{Events: 10, Window: time.Hour})
	rlRefresh := ratelimit.New(ratelimit.Spec{Events: 60, Window: time.Minute, Burst: 60})
	rlIntrospect := ratelimit.New(ratelimit.Spec{Events: 100, Window: time.Second, Burst: 200})

	// ---- health ----
	r.Get("/healthz", healthOK)
	r.Get("/readyz", readyHandler(d.DB))

	// ---- public auth ----
	r.Group(func(r chi.Router) {
		r.Use(authmw.RateLimit(rlSignup, authmw.IPKey))
		r.Post("/signup", hd.Signup)
	})
	r.Post("/verify-email", hd.VerifyEmail)

	r.Group(func(r chi.Router) {
		r.Use(authmw.RateLimit(rlLogin, authmw.IPKey))
		r.Post("/login", hd.Login)
	})
	r.Group(func(r chi.Router) {
		r.Use(authmw.RateLimit(rlMfa, authmw.IPKey))
		r.Post("/login/mfa", hd.MfaVerify)
	})
	r.Get("/oauth/google/start", hd.OAuthGoogleStart)
	r.Get("/oauth/google/callback", hd.OAuthGoogleCallback)
	r.Group(func(r chi.Router) {
		r.Use(authmw.RateLimit(rlReset, authmw.IPKey))
		r.Post("/password/reset-request", hd.PasswordResetRequest)
		r.Post("/password/reset-confirm", hd.PasswordResetConfirm)
	})

	r.Group(func(r chi.Router) {
		r.Use(csrf.Enforce)
		r.Use(authmw.RequireSession(d.Sessions))
		r.Use(authmw.RateLimit(rlRefresh, sessionKey))
		r.Post("/token/refresh", hd.TokenRefresh)
	})
	r.Group(func(r chi.Router) {
		r.Use(csrf.Enforce)
		r.Use(authmw.RequireSession(d.Sessions))
		r.Post("/logout", hd.Logout)
	})

	// ---- self (JWT) ----
	r.Group(func(r chi.Router) {
		r.Use(authmw.RequireBearer(d.JWTSigner))
		r.Get("/me", hd.Me)
		r.Patch("/me", hd.MePatch)
		r.Post("/me/password", hd.MePassword)
		r.Post("/me/totp/start", hd.MeTotpStart)
		r.Post("/me/totp/confirm", hd.MeTotpConfirm)
		r.Post("/me/totp/disable", hd.MeTotpDisable)
		r.Get("/me/sessions", hd.MeSessions)
		r.Delete("/me/sessions/{id}", hd.MeSessionRevoke)
	})

	// ---- admin (JWT + superuser) ----
	r.Group(func(r chi.Router) {
		r.Use(authmw.RequireBearer(d.JWTSigner))
		r.Use(authmw.RequireSuperuser)
		r.Get("/admin/users", hd.AdminListUsers)
		r.Post("/admin/users", hd.AdminCreateUser)
		r.Get("/admin/users/{id}", hd.AdminGetUser)
		r.Patch("/admin/users/{id}", hd.AdminPatchUser)
		r.Delete("/admin/users/{id}", hd.AdminDeleteUser)
		r.Post("/admin/users/{id}/promote", hd.AdminPromote)
		r.Post("/admin/users/{id}/roles", hd.AdminGrant)
		r.Delete("/admin/users/{id}/roles", hd.AdminRevoke)
		r.Get("/admin/sites", hd.AdminListSites)
		r.Post("/admin/sites", hd.AdminCreateSite)
		r.Patch("/admin/sites/{id}", hd.AdminPatchSite)
		r.Delete("/admin/sites/{id}", hd.AdminDeleteSite)
		r.Get("/admin/sites/{id}/roles", hd.AdminListSiteRoles)
		r.Post("/admin/sites/{id}/roles", hd.AdminCreateRole)
		r.Patch("/admin/roles/{id}", hd.AdminPatchRole)
		r.Delete("/admin/roles/{id}", hd.AdminDeleteRole)
	})

	// ---- internal (BE→BE) ----
	r.Group(func(r chi.Router) {
		r.Use(authmw.RequireServiceSecret(d.Cfg.ServiceSecret))
		r.Use(authmw.RateLimit(rlIntrospect, serviceKey))
		r.Post("/introspect", hd.Introspect)
		r.Get("/internal/sites/{key}/users", hd.InternalSiteUsers)
	})

	return r
}

func sessionKey(r *http.Request) string {
	s := authmw.SessionFromCtx(r.Context())
	if s == nil {
		return authmw.IPKey(r)
	}
	return "sid:" + s.ID
}

func serviceKey(r *http.Request) string {
	return "svc:" + r.Header.Get("X-Service-Secret")
}

func healthOK(w http.ResponseWriter, _ *http.Request) {
	respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func readyHandler(database *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := db.PingCtx(ctx, database); err != nil {
			respond.WriteError(w, http.StatusServiceUnavailable, "db_unavailable", err.Error())
			return
		}
		respond.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
}

func notImplemented(w http.ResponseWriter, _ *http.Request) {
	respond.WriteError(w, http.StatusNotImplemented, "not_implemented", "handler pending in a later phase")
}

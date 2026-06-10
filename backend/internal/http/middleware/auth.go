package middleware

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"

	authjwt "github.com/tilcer/auth/backend/internal/auth/jwt"
	"github.com/tilcer/auth/backend/internal/auth/session"
	authlog "github.com/tilcer/auth/backend/internal/log"
)

type ctxKey string

const (
	claimsCtxKey  ctxKey = "auth.claims"
	sessionCtxKey ctxKey = "auth.session"
)

// ClaimsFromCtx pulls verified JWT claims off the context (nil when absent).
func ClaimsFromCtx(ctx context.Context) *authjwt.Claims {
	v, _ := ctx.Value(claimsCtxKey).(*authjwt.Claims)
	return v
}

// SessionFromCtx returns the active session attached to ctx (nil when absent).
func SessionFromCtx(ctx context.Context) *session.Session {
	v, _ := ctx.Value(sessionCtxKey).(*session.Session)
	return v
}

// RequireBearer enforces a valid HS256 site-scoped JWT on the request. Sets
// claims on ctx for handlers to read.
func RequireBearer(signer *authjwt.Signer) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := r.Header.Get("Authorization")
			if !strings.HasPrefix(h, "Bearer ") {
				writeAuthErr(w, http.StatusUnauthorized, "missing bearer token")
				return
			}
			tok := strings.TrimPrefix(h, "Bearer ")
			c, err := signer.Verify(tok)
			if err != nil {
				writeAuthErr(w, http.StatusUnauthorized, "invalid token")
				return
			}
			ctx := context.WithValue(r.Context(), claimsCtxKey, c)
			if c.Subject != "" {
				ctx = authlog.WithUserID(ctx, c.Subject)
			}
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireSuperuser must be chained AFTER RequireBearer.
func RequireSuperuser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := ClaimsFromCtx(r.Context())
		if c == nil || c.Type != authjwt.TypeSuperuser {
			writeAuthErr(w, http.StatusForbidden, "superuser required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireSession resolves a `session` cookie to an active session row. The
// session is attached to ctx for handlers.
func RequireSession(store *session.Store) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ck, err := r.Cookie(session.CookieName)
			if err != nil || ck.Value == "" {
				writeAuthErr(w, http.StatusUnauthorized, "missing session cookie")
				return
			}
			sess, err := store.LookupActive(r.Context(), ck.Value)
			if err != nil {
				writeAuthErr(w, http.StatusInternalServerError, "session lookup failed")
				return
			}
			if sess == nil {
				writeAuthErr(w, http.StatusUnauthorized, "session expired or unknown")
				return
			}
			ctx := context.WithValue(r.Context(), sessionCtxKey, sess)
			ctx = authlog.WithUserID(ctx, sess.UserID)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireServiceSecret guards BE→BE endpoints (constant-time compare).
func RequireServiceSecret(secret string) func(http.Handler) http.Handler {
	want := []byte(secret)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got := r.Header.Get("X-Service-Secret")
			if subtle.ConstantTimeCompare([]byte(got), want) != 1 {
				writeAuthErr(w, http.StatusUnauthorized, "missing or invalid service secret")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func writeAuthErr(w http.ResponseWriter, code int, detail string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	switch code {
	case http.StatusUnauthorized:
		_, _ = w.Write([]byte(`{"error":"unauthorized","detail":"` + escape(detail) + `"}`))
	case http.StatusForbidden:
		_, _ = w.Write([]byte(`{"error":"forbidden","detail":"` + escape(detail) + `"}`))
	default:
		_, _ = w.Write([]byte(`{"error":"internal","detail":"` + escape(detail) + `"}`))
	}
}

func escape(s string) string {
	// Cheap JSON-string escape sufficient for the static messages here.
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

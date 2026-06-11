package middleware

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"sync"
	"time"

	authjwt "github.com/tilcer/auth/backend/internal/auth/jwt"
	"github.com/tilcer/auth/backend/internal/auth/session"
	authlog "github.com/tilcer/auth/backend/internal/log"
	"github.com/tilcer/auth/backend/internal/serviceclients"
)

type ctxKey string

const (
	claimsCtxKey        ctxKey = "auth.claims"
	sessionCtxKey       ctxKey = "auth.session"
	serviceClientCtxKey ctxKey = "auth.service_client"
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

// ServiceClientFromCtx returns the resolved service client attached by
// RequireServiceClient (nil when absent).
func ServiceClientFromCtx(ctx context.Context) *serviceclients.ServiceClient {
	v, _ := ctx.Value(serviceClientCtxKey).(*serviceclients.ServiceClient)
	return v
}

// touchInterval is the minimum gap between two last_used_at bumps for the
// same service client. SQLite serializes writes, so a burst of /introspect
// would otherwise spawn one goroutine per request all contending on the
// writer (and racing audit_log inserts from /internal/login). 30 s is
// granular enough for "is this client still in use" without churning the row.
const touchInterval = 30 * time.Second

type touchThrottler struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (t *touchThrottler) shouldTouch(id string, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if last, ok := t.seen[id]; ok && now.Sub(last) < touchInterval {
		return false
	}
	t.seen[id] = now
	return true
}

// RequireServiceClient guards BE→BE endpoints (V2, PRD §3.5). The presented
// X-Service-Secret is hashed and looked up in service_clients; the resolved
// client (with its bound site) is attached to ctx for downstream handlers, and
// last_used_at is bumped fire-and-forget (coalesced via touchThrottler so a
// burst hits the DB at most once per client per touchInterval). Unknown or
// disabled secrets all return 401 (no enumeration; the operator can disable a
// leaked secret without churning the row).
func RequireServiceClient(database *sql.DB) func(http.Handler) http.Handler {
	throttle := &touchThrottler{seen: make(map[string]time.Time)}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got := r.Header.Get("X-Service-Secret")
			if got == "" {
				writeAuthErr(w, http.StatusUnauthorized, "missing service secret")
				return
			}
			hash := serviceclients.HashSecret(got)
			client, err := serviceclients.FindBySecretHash(r.Context(), database, hash)
			if err != nil || !client.Active() {
				writeAuthErr(w, http.StatusUnauthorized, "invalid service secret")
				return
			}
			// Best-effort last_used_at bump, coalesced. Detached ctx so the
			// goroutine outlives the request without picking up its cancellation.
			if throttle.shouldTouch(client.ID, time.Now()) {
				go func(id string) {
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					defer cancel()
					_ = serviceclients.TouchLastUsed(ctx, database, id)
				}(client.ID)
			}

			ctx := context.WithValue(r.Context(), serviceClientCtxKey, client)
			next.ServeHTTP(w, r.WithContext(ctx))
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

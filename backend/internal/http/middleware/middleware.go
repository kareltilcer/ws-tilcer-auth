// Package middleware contains the shared chi-compatible middleware stack: request
// id, structured request logging, panic recovery, CORS allowlist, CSRF
// double-submit, and rate limit by route+key.
package middleware

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	authlog "github.com/tilcer/auth/backend/internal/log"
	"github.com/tilcer/auth/backend/internal/ratelimit"
)

// RequestID injects a per-request id into ctx (existing X-Request-ID is preserved
// when the upstream proxy/CDN supplies one).
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if id == "" {
			b := make([]byte, 8)
			_, _ = rand.Read(b)
			id = hex.EncodeToString(b)
		}
		ctx := authlog.WithRequestID(r.Context(), id)
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// trustForwardedFor toggles whether clientIP honours X-Forwarded-For /
// X-Real-IP. Default false — only flip via ConfigureTrust when the service
// is behind a trusted proxy that strips/overwrites these headers.
var trustForwardedFor bool

// ConfigureTrust sets the global trust flag from config.Config at boot. Doing
// this once at startup keeps clientIP allocation-free and avoids threading a
// config through every middleware constructor.
func ConfigureTrust(trust bool) { trustForwardedFor = trust }

// RequestLog emits one JSON log line per request after the handler returns.
func RequestLog(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(rw, r)
			authlog.FromCtx(r.Context(), logger).Info("request",
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.Int("status", rw.status),
				slog.Int64("latency_ms", time.Since(start).Milliseconds()),
				slog.String("remote", clientIP(r)),
			)
		})
	}
}

// Recover catches panics, logs a stack-free fatal line, and returns 500.
func Recover(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if p := recover(); p != nil {
					authlog.FromCtx(r.Context(), logger).Error("panic",
						slog.Any("err", p),
						slog.String("path", r.URL.Path),
					)
					w.Header().Set("Content-Type", "application/json; charset=utf-8")
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error":"internal","detail":"panic"}`))
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// CORS handler implements an exact-match allowlist of `*.tilcer.cz` origins per
// PRD §8: no `*` with credentials, `Vary: Origin`, methods + headers as listed.
type CORS struct {
	allowed map[string]struct{}
}

// NewCORS builds a CORS instance from a list of allowed origin strings.
// Allowed entries may include a wildcard subdomain (e.g. "https://*.tilcer.cz")
// in addition to exact origins.
func NewCORS(origins []string) *CORS {
	m := make(map[string]struct{}, len(origins))
	for _, o := range origins {
		m[strings.TrimRight(o, "/")] = struct{}{}
	}
	return &CORS{allowed: m}
}

func (c *CORS) Handler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && c.allow(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-CSRF-Token, X-Request-ID")
			w.Header().Set("Access-Control-Max-Age", "600")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// allow returns true when origin is in the allowlist (exact match or a wildcard
// subdomain entry like "https://*.tilcer.cz" matches "https://blog.tilcer.cz").
func (c *CORS) allow(origin string) bool {
	if _, ok := c.allowed[origin]; ok {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	for allowed := range c.allowed {
		au, err := url.Parse(allowed)
		if err != nil {
			continue
		}
		if !strings.HasPrefix(au.Host, "*.") {
			continue
		}
		if au.Scheme != u.Scheme {
			continue
		}
		suffix := au.Host[1:] // ".tilcer.cz"
		if strings.HasSuffix(u.Host, suffix) && len(u.Host) > len(suffix) {
			// Allow only a single subdomain level (e.g. blog.tilcer.cz) — reject
			// deeper nesting like evil.injected.tilcer.cz.
			sub := u.Host[:len(u.Host)-len(suffix)]
			if !strings.Contains(sub, ".") {
				return true
			}
		}
	}
	return false
}

// CSRFCookieName is the JS-readable double-submit cookie.
const CSRFCookieName = "csrf"

// CSRFHeader is the header the FE echoes back from the cookie.
const CSRFHeader = "X-CSRF-Token"

// CSRF holds the cookie-auth allowlist + cors reference. Per PRD §8 it has two
// modes:
//   - Issue (global): ensures every browser has a fresh `csrf` cookie ready to
//     echo back. Read-only side effect, never blocks a request.
//   - Enforce (scoped): double-submit verification, applied only to cookie-auth
//     state-changers (/token/refresh, /logout). Bearer routes need no CSRF.
type CSRF struct {
	cors *CORS
}

func NewCSRF(c *CORS) *CSRF {
	return &CSRF{cors: c}
}

// Issue sets the csrf cookie when missing. It never rejects the request.
func (c *CSRF) Issue(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ensureCSRFCookie(w, r)
		next.ServeHTTP(w, r)
	})
}

// Enforce requires a matching X-CSRF-Token header on state-changing requests and
// a same-origin Origin/Referer header.
func (c *CSRF) Enforce(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ensureCSRFCookie(w, r)
		if isStateChanging(r.Method) {
			if err := c.verify(r); err != nil {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusForbidden)
				_, _ = fmt.Fprintf(w, `{"error":"csrf_failed","detail":%q}`, err.Error())
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (c *CSRF) verify(r *http.Request) error {
	ck, err := r.Cookie(CSRFCookieName)
	if err != nil || ck.Value == "" {
		return errors.New("missing csrf cookie")
	}
	hdr := r.Header.Get(CSRFHeader)
	if hdr == "" {
		return errors.New("missing csrf header")
	}
	if subtle.ConstantTimeCompare([]byte(ck.Value), []byte(hdr)) != 1 {
		return errors.New("csrf token mismatch")
	}
	// Origin/Referer allowlist check. PRD §8 requires this on cookie-auth
	// state-changers; treating a missing Origin AND missing Referer as "skip"
	// would let any client that suppresses both headers slip through with just
	// the double-submit token, defeating one of the two layers.
	originRaw := r.Header.Get("Origin")
	if originRaw == "" {
		originRaw = r.Header.Get("Referer")
	}
	if originRaw == "" {
		return errors.New("missing origin/referer")
	}
	origin := originFromReferer(originRaw)
	if origin == "" {
		// Origin header is already in scheme://host form; originFromReferer may
		// fail for a bare value — fall back to the raw string.
		origin = originRaw
	}
	if !c.cors.allow(origin) {
		return errors.New("origin not allowed")
	}
	return nil
}

func originFromReferer(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func ensureCSRFCookie(w http.ResponseWriter, r *http.Request) {
	if ck, err := r.Cookie(CSRFCookieName); err == nil && len(ck.Value) >= 16 {
		return
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failing is catastrophic — issuing an all-zero token would
		// let any client present that known value and pass double-submit. Let
		// Recover catch this and return 500.
		panic(err)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CSRFCookieName,
		Value:    hex.EncodeToString(b),
		Path:     "/",
		Secure:   true,
		HttpOnly: false,
		SameSite: http.SameSiteLaxMode,
	})
}

func isStateChanging(m string) bool {
	switch m {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// RateLimit returns a middleware that consumes a token from limiter on every
// request, using keyFn to pick the bucket. Returns 429 with Retry-After when the
// bucket is empty.
func RateLimit(limiter *ratelimit.Limiter, keyFn func(*http.Request) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			k := keyFn(r)
			ok, retry := limiter.Allow(k)
			if !ok {
				w.Header().Set("Retry-After", strconv.Itoa(int(retry.Seconds())+1))
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"error":"rate_limited","detail":"too many requests"}`))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// IPKey returns a keyFn that buckets by the client IP.
func IPKey(r *http.Request) string { return clientIP(r) }

func clientIP(r *http.Request) string {
	if trustForwardedFor {
		if v := r.Header.Get("X-Forwarded-For"); v != "" {
			// Take the leftmost (originating) IP.
			if i := strings.IndexByte(v, ','); i > 0 {
				return strings.TrimSpace(v[:i])
			}
			return strings.TrimSpace(v)
		}
		if v := r.Header.Get("X-Real-IP"); v != "" {
			return v
		}
	}
	host := r.RemoteAddr
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return host
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

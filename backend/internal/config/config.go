package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Config is the typed view of process env per PRD §9.
// Values are validated at Load time; the process exits if required vars are missing
// or malformed so misconfiguration never reaches request handlers.
type Config struct {
	// Listener
	Addr string // default ":9999"

	// Identity / signing
	JWTSecret []byte
	// V2 (PRD §3.5): the V1 single shared AUTH_SERVICE_SECRET has been removed.
	// BE→BE callers authenticate as a per-service-client secret stored hashed in
	// service_clients; optional first-run seed comes from AUTH_SERVICE_CLIENTS_SEED.
	ServiceClientsSeed string
	TOTPEncKey         []byte // 32 bytes for AES-GCM
	// BaseURL is the API's own public origin — e.g. https://auth.tilcer.cz/api in a
	// split deploy. It backs the JWT `iss` and the Google OAuth callback URL
	// (registered with Google, must resolve to the backend). It is NOT where the SPA
	// lives, so it must not be used for links we email — see AppURL / AppBaseURL().
	BaseURL string
	// AppURL is the browser-facing SPA origin — where emailed links (invite,
	// verify-email, password-reset-confirm) and post-login OAuth redirects must
	// point (e.g. https://auth.tilcer.cz). Empty means "same origin as BaseURL"
	// (single-host dev / any deploy fronting SPA+API together); read it via
	// AppBaseURL() so that fallback applies.
	AppURL         string
	AllowedOrigins []string
	SessionTTLDays     int
	JWTAccessTTLSec    int // fixed 900 (15 min) per PRD; kept tunable for tests

	// Storage
	DBPath string

	// Bootstrap
	BootstrapEmail    string
	BootstrapPassword string

	// Defaults
	DefaultRoles []string // applied when a new site has no override

	// Argon2id parameters (tunable per droplet)
	ArgonMemoryKiB uint32
	ArgonTime      uint32
	ArgonThreads   uint8

	// Mail
	ResendAPIKey string
	MailFrom     string
	SMTPHost     string
	SMTPPort     int
	SMTPUser     string
	SMTPPass     string
	SMTPFrom     string

	// OAuth
	GoogleOAuthClientID     string
	GoogleOAuthClientSecret string

	// Litestream
	LitestreamConfigPath string // optional; if set we attempt restore-if-replica-exists

	// Dev
	DevSeed bool // gates non-prod sample data (HANDOFF "Local-dev seed data")

	// Proxy / network
	// TrustForwardedFor enables reading X-Forwarded-For / X-Real-IP for the
	// client-IP used by rate limiters and request logs. Leave OFF unless the
	// auth service is exclusively reachable through a trusted L7 proxy that
	// strips/overwrites these headers from clients — otherwise any caller can
	// spoof the IP and bypass IP-based rate limits.
	TrustForwardedFor bool

	// Per-identity rate limits (PRD §8). 0 = disabled (used by tests).
	// Windows are fixed to PRD numbers; tune the event count via env.
	RateLoginEmailEvents    int //  AUTH_RATELIMIT_LOGIN_EMAIL     default 5  / 15 min
	RateResetEmailEvents    int //  AUTH_RATELIMIT_RESET_EMAIL     default 3  / 1 hour
	RateMfaUserEvents       int //  AUTH_RATELIMIT_MFA_USER        default 10 / 15 min
	RateInternalLoginEvents int //  AUTH_RATELIMIT_INTERNAL_LOGIN  default 5  / 15 min  (V2, FR-21)
}

// Load reads Config from the process environment. Required vars produce errors.
func Load() (*Config, error) {
	c := &Config{
		Addr:                    envDefault("AUTH_ADDR", ":9999"),
		BaseURL:                 strings.TrimRight(envDefault("AUTH_BASE_URL", ""), "/"),
		AppURL:                  strings.TrimRight(envDefault("AUTH_APP_URL", ""), "/"),
		AllowedOrigins:          splitCSV(os.Getenv("AUTH_ALLOWED_ORIGINS")),
		DBPath:                  os.Getenv("AUTH_DB_PATH"),
		BootstrapEmail:          strings.ToLower(strings.TrimSpace(os.Getenv("AUTH_BOOTSTRAP_EMAIL"))),
		BootstrapPassword:       os.Getenv("AUTH_BOOTSTRAP_PASSWORD"),
		DefaultRoles:            splitCSV(envDefault("AUTH_DEFAULT_ROLES", "admin,editor,reader")),
		SessionTTLDays:          envInt("AUTH_SESSION_TTL_DAYS", 90),
		JWTAccessTTLSec:         envInt("AUTH_JWT_ACCESS_TTL_SECONDS", 900),
		ArgonMemoryKiB:          uint32(envInt("AUTH_ARGON2_MEMORY_KIB", 65536)),
		ArgonTime:               uint32(envInt("AUTH_ARGON2_ITERATIONS", 3)),
		ArgonThreads:            uint8(envInt("AUTH_ARGON2_PARALLELISM", 2)),
		ResendAPIKey:            os.Getenv("RESEND_API_KEY"),
		MailFrom:                envDefault("MAIL_FROM", "auth@tilcer.cz"),
		SMTPHost:                os.Getenv("SMTP_HOST"),
		SMTPPort:                envInt("SMTP_PORT", 0),
		SMTPUser:                os.Getenv("SMTP_USER"),
		SMTPPass:                os.Getenv("SMTP_PASS"),
		SMTPFrom:                os.Getenv("SMTP_FROM"),
		GoogleOAuthClientID:     os.Getenv("GOOGLE_OAUTH_CLIENT_ID"),
		GoogleOAuthClientSecret: os.Getenv("GOOGLE_OAUTH_CLIENT_SECRET"),
		LitestreamConfigPath:    os.Getenv("LITESTREAM_CONFIG"),
		DevSeed:                 envBool("AUTH_DEV_SEED", false),
		TrustForwardedFor:       envBool("AUTH_TRUST_FORWARDED_FOR", false),
		RateLoginEmailEvents:    envInt("AUTH_RATELIMIT_LOGIN_EMAIL", 5),
		RateResetEmailEvents:    envInt("AUTH_RATELIMIT_RESET_EMAIL", 3),
		RateMfaUserEvents:       envInt("AUTH_RATELIMIT_MFA_USER", 10),
		RateInternalLoginEvents: envInt("AUTH_RATELIMIT_INTERNAL_LOGIN", 5),
		ServiceClientsSeed:      os.Getenv("AUTH_SERVICE_CLIENTS_SEED"),
	}

	jwtSecret := os.Getenv("AUTH_JWT_SECRET")
	if len(jwtSecret) < 32 {
		return nil, errors.New("AUTH_JWT_SECRET must be at least 32 bytes")
	}
	c.JWTSecret = []byte(jwtSecret)

	totpKey := os.Getenv("AUTH_TOTP_ENC_KEY")
	if len(totpKey) < 32 {
		return nil, errors.New("AUTH_TOTP_ENC_KEY must be at least 32 bytes")
	}
	// AES-GCM wants exactly 32 bytes for AES-256; trim or reject longer.
	c.TOTPEncKey = []byte(totpKey)[:32]

	if c.DBPath == "" {
		return nil, errors.New("AUTH_DB_PATH is required")
	}
	if c.BaseURL == "" {
		return nil, errors.New("AUTH_BASE_URL is required")
	}
	if len(c.AllowedOrigins) == 0 {
		return nil, errors.New("AUTH_ALLOWED_ORIGINS is required (comma-separated)")
	}
	if len(c.DefaultRoles) == 0 {
		return nil, errors.New("AUTH_DEFAULT_ROLES must not be empty")
	}

	return c, nil
}

// AppBaseURL is the browser-facing origin for emailed links and post-login OAuth
// redirects — i.e. where the SPA is served. In a split deploy the SPA and the API
// live on different origins (SPA at https://auth.tilcer.cz, API at
// https://auth.tilcer.cz/api). BaseURL must stay the API origin (it backs the
// OAuth callback registration and the JWT `iss`), so a link built from it would
// carry the /api prefix and 404 against the SPA. AUTH_APP_URL names the SPA
// origin; it defaults to BaseURL for the single-origin case (dev, and any deploy
// that fronts SPA+API on one host).
func (c *Config) AppBaseURL() string {
	if c.AppURL != "" {
		return c.AppURL
	}
	return c.BaseURL
}

// PathPrefix is the URL path under which the API is mounted, derived from
// BaseURL — "" when the API owns the root (single-origin dev/deploy) or e.g.
// "/api" in a split deploy where the SPA owns the root and the API is fronted
// under a sub-path.
//
// Path-scoped cookies on the OAuth callback / MFA hop MUST include this prefix.
// The browser matches a Set-Cookie Path against the request path it actually
// navigates to (e.g. /api/oauth/google/callback for the Google redirect, or
// /api/login/mfa for the SPA's MFA POST), NOT the backend's post-proxy view. A
// bare "/oauth/google/callback" path therefore fails to prefix-match in a split
// deploy and the cookie is silently withheld, breaking the flow.
func (c *Config) PathPrefix() string {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return ""
	}
	return strings.TrimRight(u.Path, "/")
}

func envDefault(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		b, err := strconv.ParseBool(v)
		if err == nil {
			return b
		}
	}
	return fallback
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// String redacts secrets for logging. AppURL is logged raw (not via AppBaseURL())
// so an empty value is visible as "unset — falling back to BaseURL", rather than
// masquerading as an explicit AUTH_APP_URL that happens to equal BaseURL.
func (c *Config) String() string {
	return fmt.Sprintf("Config{Addr:%s BaseURL:%s AppURL:%s Origins:%v DB:%s Argon:{m:%d t:%d p:%d} Mail:{resend:%t smtp:%s:%d} OAuth:{google:%t} SessionTTLd:%d DevSeed:%t}",
		c.Addr, c.BaseURL, c.AppURL, c.AllowedOrigins, c.DBPath, c.ArgonMemoryKiB, c.ArgonTime, c.ArgonThreads,
		c.ResendAPIKey != "", c.SMTPHost, c.SMTPPort, c.GoogleOAuthClientID != "", c.SessionTTLDays, c.DevSeed)
}

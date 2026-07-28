package handlers_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	authjwt "github.com/tilcer/auth/backend/internal/auth/jwt"
	"github.com/tilcer/auth/backend/internal/auth/mfachallenge"
	"github.com/tilcer/auth/backend/internal/auth/password"
	"github.com/tilcer/auth/backend/internal/auth/session"
	"github.com/tilcer/auth/backend/internal/config"
	"github.com/tilcer/auth/backend/internal/db"
	httpx "github.com/tilcer/auth/backend/internal/http"
	"github.com/tilcer/auth/backend/internal/ids"
	"github.com/tilcer/auth/backend/internal/mail"
	"github.com/tilcer/auth/backend/internal/serviceclients"
	"github.com/tilcer/auth/backend/internal/sites"
	"github.com/tilcer/auth/backend/internal/users"
)

// fixture wires the full router + db for a single test. It mirrors what
// cmd/auth/main.go assembles, but with cheap Argon2 params, a silent logger,
// and a no-op mailer so handler tests stay fast and hermetic.
type fixture struct {
	t        *testing.T
	DB       *sql.DB
	Cfg      *config.Config
	Hasher   *password.Hasher
	Signer   *authjwt.Signer
	Sessions *session.Store
	MFA      *mfachallenge.Store
	Mailer   *captureMailer
	Router   http.Handler
}

// captureMailer records every sent message on an unbounded, mutex-guarded FIFO
// queue so tests can assert on emitted mail (e.g. the invite link's origin).
// Send never blocks and never drops: handlers fire mail from `go h.…Send(…)`
// goroutines, so a blocking sink would leak goroutines and a lossy one (the old
// fixed-buffer channel that dropped once full) would make assertions flaky.
// `ping` (buffered depth 1) just wakes a waiting nextMail; the queue itself is
// the source of truth, so a coalesced ping never loses a message.
type captureMailer struct {
	mu   sync.Mutex
	msgs []mail.Message
	ping chan struct{}
}

func newCaptureMailer() *captureMailer {
	return &captureMailer{ping: make(chan struct{}, 1)}
}

func (m *captureMailer) Send(_ context.Context, msg mail.Message) error {
	m.mu.Lock()
	m.msgs = append(m.msgs, msg)
	m.mu.Unlock()
	select {
	case m.ping <- struct{}{}:
	default:
	}
	return nil
}

// nextMail returns the oldest not-yet-consumed message in FIFO order, failing the
// test if none arrives within the timeout. It synchronizes against the handler's
// background send goroutine; because the queue is lossless, a test that emits a
// single mail (the common case) always gets exactly that message.
func (f *fixture) nextMail() mail.Message {
	f.t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		f.Mailer.mu.Lock()
		if len(f.Mailer.msgs) > 0 {
			msg := f.Mailer.msgs[0]
			f.Mailer.msgs = f.Mailer.msgs[1:]
			f.Mailer.mu.Unlock()
			return msg
		}
		f.Mailer.mu.Unlock()
		select {
		case <-f.Mailer.ping:
		case <-deadline:
			f.t.Fatal("timed out waiting for outgoing mail")
			return mail.Message{}
		}
	}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "auth.db")
	database, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })

	if err := db.Migrate(context.Background(), database); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	// Cheap Argon2 + 32-byte secrets so tests don't burn CPU or fail on length.
	hasher := password.New(password.Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1})
	cfg := &config.Config{
		Addr:            ":0",
		JWTSecret:       []byte("test-jwt-secret-32-bytes-padding!"),
		TOTPEncKey:      []byte("test-totp-aesgcm-key-32-bytes!!!"),
		BaseURL:         "http://test",
		// Distinct from BaseURL so tests can prove emailed links use the SPA origin
		// (AppURL), not the API origin (BaseURL). Mirrors a split deploy.
		AppURL:          "http://app.test",
		AllowedOrigins:  []string{"http://test"},
		DBPath:          dbPath,
		DefaultRoles:    []string{"admin", "editor", "reader"},
		SessionTTLDays:  30,
		JWTAccessTTLSec: 900,
		ArgonMemoryKiB:  8 * 1024,
		ArgonTime:       1,
		ArgonThreads:    1,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	signer := authjwt.New(cfg.JWTSecret, cfg.BaseURL, time.Duration(cfg.JWTAccessTTLSec)*time.Second)
	sessions := session.New(database, time.Duration(cfg.SessionTTLDays)*24*time.Hour)
	mfaStore := mfachallenge.New(database, 5*time.Minute)
	mailer := newCaptureMailer()

	router := httpx.NewRouter(&httpx.Deps{
		Cfg:       cfg,
		DB:        database,
		Logger:    logger,
		Hasher:    hasher,
		JWTSigner: signer,
		Sessions:  sessions,
		MFA:       mfaStore,
		Mailer:    mailer,
	})

	return &fixture{
		t:        t,
		DB:       database,
		Cfg:      cfg,
		Hasher:   hasher,
		Signer:   signer,
		Sessions: sessions,
		MFA:      mfaStore,
		Mailer:   mailer,
		Router:   router,
	}
}

// createSite inserts a site + its default roles, returning the new row.
func (f *fixture) createSite(key, name string) *sites.Site {
	f.t.Helper()
	s, err := sites.Create(context.Background(), f.DB, sites.CreateInput{Key: key, Name: name}, f.Cfg.DefaultRoles)
	if err != nil {
		f.t.Fatalf("create site %s: %v", key, err)
	}
	return s
}

// userSpec describes a user to seed in tests.
type userSpec struct {
	Email       string
	Password    string
	DisplayName string
	Type        users.Type
	SiteID      string // required for single_site
	Status      users.Status
	Verified    bool
}

// createUser inserts a user (skipping the cross-type uniqueness check, since
// tests sometimes want to construct conflicting fixtures intentionally — for
// uniqueness tests the schema-level partial indexes still apply).
func (f *fixture) createUser(spec userSpec) *users.User {
	f.t.Helper()
	if spec.Status == "" {
		spec.Status = users.StatusActive
		spec.Verified = true
	}
	id := ids.New()
	var pwHash sql.NullString
	if spec.Password != "" {
		h, err := f.Hasher.Encode(spec.Password)
		if err != nil {
			f.t.Fatalf("hash: %v", err)
		}
		pwHash = sql.NullString{String: h, Valid: true}
	}
	var siteParam any
	if spec.Type == users.SingleSite {
		if spec.SiteID == "" {
			f.t.Fatalf("single_site user requires SiteID")
		}
		siteParam = spec.SiteID
	} else {
		siteParam = nil
	}
	verified := 0
	if spec.Verified {
		verified = 1
	}
	_, err := f.DB.Exec(`
		INSERT INTO users (id, email, email_verified, password_hash, display_name, type, site_id, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, strings.ToLower(spec.Email), verified, pwHash, spec.DisplayName, spec.Type, siteParam, spec.Status)
	if err != nil {
		f.t.Fatalf("insert user %s: %v", spec.Email, err)
	}
	u, err := users.FindByID(context.Background(), f.DB, id)
	if err != nil {
		f.t.Fatalf("re-read user: %v", err)
	}
	return u
}

// createServiceClient creates a BE→BE client bound to siteID and returns the
// model + the plaintext secret (which only exists at creation time).
func (f *fixture) createServiceClient(key, siteID string) (*serviceclients.ServiceClient, string) {
	f.t.Helper()
	c, secret, err := serviceclients.Create(context.Background(), f.DB, serviceclients.CreateInput{
		Key:    key,
		Name:   key,
		SiteID: siteID,
	})
	if err != nil {
		f.t.Fatalf("create service client %s: %v", key, err)
	}
	return c, secret
}

// grant binds (user, role_key) on a site.
func (f *fixture) grant(userID, siteID, roleKey string) {
	f.t.Helper()
	var roleID string
	if err := f.DB.QueryRow(`SELECT id FROM roles WHERE site_id = ? AND key = ?`, siteID, roleKey).Scan(&roleID); err != nil {
		f.t.Fatalf("look up role %s on site %s: %v", roleKey, siteID, err)
	}
	if _, err := f.DB.Exec(`INSERT INTO user_roles(user_id, role_id) VALUES (?, ?)`, userID, roleID); err != nil {
		f.t.Fatalf("grant: %v", err)
	}
}

// do issues an HTTP request against the router and returns the response.
// The caller owns closing the body (use t.Cleanup or read fully + close).
func (f *fixture) do(method, path string, body any) *http.Response {
	return f.doRaw(method, path, body, nil)
}

// doRaw is the variant that lets the caller add arbitrary headers
// (Authorization, Cookie, etc.) without forking the request-building code.
func (f *fixture) doRaw(method, path string, body any, headers map[string]string) *http.Response {
	f.t.Helper()
	var rdr io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			f.t.Fatalf("marshal: %v", err)
		}
		rdr = strings.NewReader(string(buf))
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.Router.ServeHTTP(rec, req)
	return rec.Result()
}

// decode reads body into v and closes it.
func decode(t *testing.T, resp *http.Response, v any) {
	t.Helper()
	defer resp.Body.Close()
	if v == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return
	}
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatalf("decode body: %v", err)
	}
}

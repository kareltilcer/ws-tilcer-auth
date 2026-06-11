// Package test holds cross-cutting integration tests that don't naturally belong
// to a single internal package. The OpenAPI conformance harness lives here
// because it spans the router, the handlers, and the spec at the repo root.
package test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers/gorillamux"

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

// TestOpenAPIConformance asserts that representative responses from the real
// router conform to backend/openapi.yaml. It drives every endpoint touched by a
// typical FE flow, plus the BE→BE endpoints, and validates the response shape
// + content-type + status against the spec.
//
// Coverage is intentionally a sample — full property-based fuzzing is overkill
// for a first pass. The aim is to catch drift the moment a handler stops
// matching the schema (typo'd field, missing required, wrong status).
func TestOpenAPIConformance(t *testing.T) {
	doc := loadSpec(t)
	router, err := gorillamux.NewRouter(doc)
	if err != nil {
		t.Fatalf("build openapi router: %v", err)
	}

	srv := newServer(t)

	// Each step asserts the response against the spec. Order matters — later
	// steps reuse data created earlier (a verified user, a JWT, an mfa flow).
	type step struct {
		name         string
		req          func(t *testing.T) *http.Request
		expect       int
		validateBody bool // many endpoints return empty bodies; only check JSON-bearing ones
	}

	access := ""        // populated after /login
	serviceSecret := "" // V2: populated when the blog service client is seeded below
	writerID := ""      // V2: populated after the writer single_site user is seeded

	steps := []step{
		{
			name:   "GET /healthz",
			req:    func(*testing.T) *http.Request { return mustReq(t, "GET", "/healthz", nil) },
			expect: 200, validateBody: true,
		},
		{
			name:   "GET /readyz",
			req:    func(*testing.T) *http.Request { return mustReq(t, "GET", "/readyz", nil) },
			expect: 200, validateBody: true,
		},
		{
			name: "POST /signup invalid (422)",
			req: func(*testing.T) *http.Request {
				return mustReq(t, "POST", "/signup", map[string]any{
					"site": "blog", "email": "", "password": "", "display_name": "",
				})
			},
			expect: 422, validateBody: true,
		},
		{
			name: "POST /signup 404 unknown site",
			req: func(*testing.T) *http.Request {
				return mustReq(t, "POST", "/signup", map[string]any{
					"site": "no-such-site", "email": "a@b.co", "password": "supersecret-12",
					"display_name": "A",
				})
			},
			expect: 404, validateBody: true,
		},
		{
			name: "POST /login (200 — token response)",
			req: func(*testing.T) *http.Request {
				return mustReq(t, "POST", "/login", map[string]any{
					"site": "blog", "email": "writer@example.com", "password": "correct-horse-battery",
				})
			},
			expect: 200, validateBody: true,
		},
		{
			name: "POST /login 401 wrong password",
			req: func(*testing.T) *http.Request {
				return mustReq(t, "POST", "/login", map[string]any{
					"site": "blog", "email": "writer@example.com", "password": "bad",
				})
			},
			expect: 401, validateBody: true,
		},
		{
			name: "GET /me (200) — requires bearer",
			req: func(t *testing.T) *http.Request {
				if access == "" {
					t.Skip("no access token captured yet")
				}
				r := mustReq(t, "GET", "/me", nil)
				r.Header.Set("Authorization", "Bearer "+access)
				return r
			},
			expect: 200, validateBody: true,
		},
		{
			name: "GET /me 401 without bearer",
			req: func(*testing.T) *http.Request {
				return mustReq(t, "GET", "/me", nil)
			},
			expect: 401, validateBody: true,
		},
		{
			name: "GET /admin/users 403 (non-superuser bearer)",
			req: func(t *testing.T) *http.Request {
				if access == "" {
					t.Skip("no access token captured yet")
				}
				r := mustReq(t, "GET", "/admin/users", nil)
				r.Header.Set("Authorization", "Bearer "+access)
				return r
			},
			expect: 403, validateBody: true,
		},
		{
			name: "POST /introspect (BE→BE)",
			req: func(*testing.T) *http.Request {
				r := mustReq(t, "POST", "/introspect", map[string]any{"token": "nope"})
				r.Header.Set("X-Service-Secret", serviceSecret)
				return r
			},
			expect: 200, validateBody: true,
		},
		{
			name: "POST /introspect 401 (missing secret)",
			req: func(*testing.T) *http.Request {
				return mustReq(t, "POST", "/introspect", map[string]any{"token": "nope"})
			},
			expect: 401, validateBody: true,
		},

		// ---- V2 BE→BE login (FR-21) ----
		{
			name: "POST /internal/login (200 happy)",
			req: func(*testing.T) *http.Request {
				r := mustReq(t, "POST", "/internal/login", map[string]any{
					"email": "writer@example.com", "password": "correct-horse-battery",
				})
				r.Header.Set("X-Service-Secret", serviceSecret)
				return r
			},
			expect: 200, validateBody: true,
		},
		{
			name: "POST /internal/login 401 bad password",
			req: func(*testing.T) *http.Request {
				r := mustReq(t, "POST", "/internal/login", map[string]any{
					"email": "writer@example.com", "password": "bad",
				})
				r.Header.Set("X-Service-Secret", serviceSecret)
				return r
			},
			expect: 401, validateBody: true,
		},
		{
			name: "POST /internal/login 403 body.site != caller's bound site",
			req: func(*testing.T) *http.Request {
				r := mustReq(t, "POST", "/internal/login", map[string]any{
					"email": "writer@example.com", "password": "correct-horse-battery",
					"site": "notes",
				})
				r.Header.Set("X-Service-Secret", serviceSecret)
				return r
			},
			expect: 403, validateBody: true,
		},
		{
			name: "POST /internal/login/mfa 401 invalid challenge",
			req: func(*testing.T) *http.Request {
				r := mustReq(t, "POST", "/internal/login/mfa", map[string]any{
					"mfa_token": "nope", "code": "123456",
				})
				r.Header.Set("X-Service-Secret", serviceSecret)
				return r
			},
			expect: 401, validateBody: true,
		},

		// ---- V2 BE→BE token mint (FR-22) ----
		{
			name: "POST /internal/token/mint (200 happy)",
			req: func(t *testing.T) *http.Request {
				if writerID == "" {
					t.Skip("writer id not captured")
				}
				r := mustReq(t, "POST", "/internal/token/mint", map[string]any{
					"user_id": writerID, "site": "blog",
				})
				r.Header.Set("X-Service-Secret", serviceSecret)
				return r
			},
			expect: 200, validateBody: true,
		},
		{
			name: "POST /internal/token/mint 404 unknown user",
			req: func(*testing.T) *http.Request {
				r := mustReq(t, "POST", "/internal/token/mint", map[string]any{
					"user_id": "00000000-0000-0000-0000-000000000000",
					"site":    "blog",
				})
				r.Header.Set("X-Service-Secret", serviceSecret)
				return r
			},
			expect: 404, validateBody: true,
		},
		{
			name: "POST /internal/token/mint 403 body.site != caller's bound site",
			req: func(t *testing.T) *http.Request {
				if writerID == "" {
					t.Skip("writer id not captured")
				}
				r := mustReq(t, "POST", "/internal/token/mint", map[string]any{
					"user_id": writerID, "site": "notes",
				})
				r.Header.Set("X-Service-Secret", serviceSecret)
				return r
			},
			expect: 403, validateBody: true,
		},

		// ---- V2 admin service-client registry (FR-20) ----
		// 403 via the existing non-superuser bearer is the cheapest spec-shape
		// check for these admin routes; the 200/201/204/409 paths are exercised
		// in internal_v2_test.go::TestAdminServiceClients_CRUD.
		{
			name: "GET /admin/service-clients 403 (non-superuser bearer)",
			req: func(t *testing.T) *http.Request {
				if access == "" {
					t.Skip("no access token captured yet")
				}
				r := mustReq(t, "GET", "/admin/service-clients", nil)
				r.Header.Set("Authorization", "Bearer "+access)
				return r
			},
			expect: 403, validateBody: true,
		},
		{
			name: "POST /admin/service-clients 403 (non-superuser bearer)",
			req: func(t *testing.T) *http.Request {
				if access == "" {
					t.Skip("no access token captured yet")
				}
				r := mustReq(t, "POST", "/admin/service-clients", map[string]any{
					"key": "xyz", "name": "Xyz", "site_key": "blog",
				})
				r.Header.Set("Authorization", "Bearer "+access)
				return r
			},
			expect: 403, validateBody: true,
		},
	}

	// First seed: an active single_site user on a blog site.
	blogSite := srv.seedSite("blog", "Blog")
	writerID = srv.seedUser("writer@example.com", "correct-horse-battery", users.SingleSite, "blog", users.StatusActive, true)
	// V2: BE→BE callers authenticate as a service client bound to a site.
	serviceSecret = srv.seedServiceClient("blog", blogSite.ID)

	for _, s := range steps {
		t.Run(s.name, func(t *testing.T) {
			req := s.req(t)
			rec := httptest.NewRecorder()
			srv.router.ServeHTTP(rec, req)
			resp := rec.Result()

			if resp.StatusCode != s.expect {
				body, _ := io.ReadAll(resp.Body)
				t.Fatalf("status = %d (want %d); body = %s", resp.StatusCode, s.expect, string(body))
			}

			// Capture the JWT once we see a successful login so dependent
			// steps (GET /me, /admin/users 403) can run.
			if s.name == "POST /login (200 — token response)" {
				body, _ := io.ReadAll(resp.Body)
				resp.Body = io.NopCloser(bytes.NewReader(body))
				var tok struct {
					AccessToken string `json:"access_token"`
				}
				if err := json.Unmarshal(body, &tok); err == nil {
					access = tok.AccessToken
				}
			}

			if !s.validateBody {
				return
			}

			// Validate request + response against the spec. Body needs to be
			// re-readable for the response validator.
			body, _ := io.ReadAll(resp.Body)
			resp.Body = io.NopCloser(bytes.NewReader(body))

			route, pathParams, err := router.FindRoute(req)
			if err != nil {
				t.Fatalf("spec FindRoute(%s %s): %v", req.Method, req.URL.Path, err)
			}

			// Authentication is enforced by middleware, not by the spec, so
			// short-circuit security checks here (otherwise we'd need to mock
			// every securityScheme).
			rvi := &openapi3filter.RequestValidationInput{
				Request:    req,
				PathParams: pathParams,
				Route:      route,
				Options: &openapi3filter.Options{
					AuthenticationFunc: openapi3filter.NoopAuthenticationFunc,
				},
			}

			// We deliberately do NOT re-validate the request body here: by the
			// time the handler ran, req.Body is drained. The response contract
			// is the one that matters for catching handler drift.

			if err := openapi3filter.ValidateResponse(context.Background(), &openapi3filter.ResponseValidationInput{
				RequestValidationInput: rvi,
				Status:                 resp.StatusCode,
				Header:                 resp.Header,
				Body:                   io.NopCloser(bytes.NewReader(body)),
				Options: &openapi3filter.Options{
					AuthenticationFunc: openapi3filter.NoopAuthenticationFunc,
				},
			}); err != nil {
				t.Fatalf("response does not conform to spec: %v\nbody = %s", err, string(body))
			}
		})
	}
}

// --- fixtures --------------------------------------------------------------

// server is an in-process router + db pair used by the conformance harness.
type server struct {
	t      *testing.T
	cfg    *config.Config
	db     *sql.DB
	hasher *password.Hasher
	router http.Handler
}

func newServer(t *testing.T) *server {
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

	hasher := password.New(password.Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1})
	cfg := &config.Config{
		Addr:            ":0",
		JWTSecret:       []byte("test-jwt-secret-32-bytes-padding!"),
		TOTPEncKey:      []byte("test-totp-aesgcm-key-32-bytes!!!"),
		BaseURL:         "http://test",
		AllowedOrigins:  []string{"http://test"},
		DBPath:          dbPath,
		DefaultRoles:    []string{"admin", "editor", "reader"},
		SessionTTLDays:  30,
		JWTAccessTTLSec: 900,
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	signer := authjwt.New(cfg.JWTSecret, cfg.BaseURL, time.Duration(cfg.JWTAccessTTLSec)*time.Second)
	sessions := session.New(database, time.Duration(cfg.SessionTTLDays)*24*time.Hour)
	mfaStore := mfachallenge.New(database, 5*time.Minute)
	mailer := &mail.LogMailer{From: "auth@test", Logger: logger}

	router := httpx.NewRouter(&httpx.Deps{
		Cfg: cfg, DB: database, Logger: logger, Hasher: hasher,
		JWTSigner: signer, Sessions: sessions, MFA: mfaStore, Mailer: mailer,
	})
	return &server{t: t, cfg: cfg, db: database, hasher: hasher, router: router}
}

func (s *server) seedSite(key, name string) *sites.Site {
	s.t.Helper()
	site, err := sites.Create(context.Background(), s.db, sites.CreateInput{Key: key, Name: name}, s.cfg.DefaultRoles)
	if err != nil {
		s.t.Fatalf("seed site: %v", err)
	}
	return site
}

// seedServiceClient creates a BE→BE client bound to siteID and returns the
// plaintext secret (which only exists at creation time per FR-20).
func (s *server) seedServiceClient(key, siteID string) string {
	s.t.Helper()
	_, secret, err := serviceclients.Create(context.Background(), s.db, serviceclients.CreateInput{
		Key:    key,
		Name:   key,
		SiteID: siteID,
	})
	if err != nil {
		s.t.Fatalf("seed service client: %v", err)
	}
	return secret
}

// seedUser inserts a user and returns its UUID — the V2 BE→BE conformance
// steps need the id to drive /internal/token/mint without a second DB lookup
// in the test body.
func (s *server) seedUser(email, pw string, typ users.Type, siteKey string, status users.Status, verified bool) string {
	s.t.Helper()
	hash, err := s.hasher.Encode(pw)
	if err != nil {
		s.t.Fatalf("hash: %v", err)
	}
	var siteID any
	if typ == users.SingleSite {
		site, err := sites.FindByKey(context.Background(), s.db, siteKey)
		if err != nil {
			s.t.Fatalf("site by key: %v", err)
		}
		siteID = site.ID
	} else {
		siteID = nil
	}
	v := 0
	if verified {
		v = 1
	}
	id := ids.New()
	if _, err := s.db.Exec(`
		INSERT INTO users (id, email, email_verified, password_hash, display_name, type, site_id, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		id, strings.ToLower(email), v, hash, "Test User", typ, siteID, status); err != nil {
		s.t.Fatalf("seed user: %v", err)
	}
	return id
}

// --- spec loading + helpers ------------------------------------------------

func loadSpec(t *testing.T) *openapi3.T {
	t.Helper()
	// Resolve the spec path relative to this test file so the harness keeps
	// working regardless of go-test working directory.
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatalf("caller info missing")
	}
	specPath := filepath.Join(filepath.Dir(thisFile), "..", "openapi.yaml")

	loader := openapi3.NewLoader()
	loader.IsExternalRefsAllowed = true
	doc, err := loader.LoadFromFile(specPath)
	if err != nil {
		t.Fatalf("load openapi.yaml: %v", err)
	}
	// Clear servers so gorillamux matches relative paths from the test client
	// (the prod server URL is https://auth.tilcer.cz; we serve over httptest).
	doc.Servers = nil
	// Our spec is OpenAPI 3.1 and uses the (3.1-only) `examples` plural on
	// schemas. kin-openapi targets 3.0 and rejects it as an extra sibling
	// field. Allow it explicitly — the rest of the validation rules still
	// apply, just not the examples metadata.
	if err := doc.Validate(context.Background(),
		openapi3.AllowExtraSiblingFields("examples"),
	); err != nil {
		t.Fatalf("validate spec: %v", err)
	}
	return doc
}

func mustReq(t *testing.T, method, path string, body any) *http.Request {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(buf)
	}
	req := httptest.NewRequest(method, path, rdr)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req
}

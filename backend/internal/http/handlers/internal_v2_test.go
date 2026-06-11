package handlers_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	authjwt "github.com/tilcer/auth/backend/internal/auth/jwt"
	authtotp "github.com/tilcer/auth/backend/internal/auth/totp"
	httpx "github.com/tilcer/auth/backend/internal/http"
	"github.com/tilcer/auth/backend/internal/ids"
	"github.com/tilcer/auth/backend/internal/mail"
	"github.com/tilcer/auth/backend/internal/sites"
	"github.com/tilcer/auth/backend/internal/users"
)

// --- /introspect + /internal/sites/{key}/users scope (V2) ------------------

func TestIntrospect_ScopedToCallerSite(t *testing.T) {
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	notes := f.createSite("notes", "Notes")
	_, blogSecret := f.createServiceClient("blog", blog.ID)
	_, notesSecret := f.createServiceClient("notes", notes.ID)

	tok, _, err := f.Signer.Mint(authjwt.MintInput{
		UserID: "u1", SiteKey: "blog", Type: authjwt.TypeSingleSite, Roles: []string{"editor"},
	})
	if err != nil {
		t.Fatalf("mint: %v", err)
	}

	resp := f.doRaw(http.MethodPost, "/introspect", map[string]any{"token": tok},
		map[string]string{"X-Service-Secret": blogSecret})
	body := readIntrospect(t, resp)
	if !body.Active {
		t.Fatalf("blog client should see active token for blog; got %+v", body)
	}

	resp = f.doRaw(http.MethodPost, "/introspect", map[string]any{"token": tok},
		map[string]string{"X-Service-Secret": notesSecret})
	body = readIntrospect(t, resp)
	if body.Active {
		t.Fatalf("notes client must see active=false for a blog-scoped token; got %+v", body)
	}

	resp = f.do(http.MethodPost, "/introspect", map[string]any{"token": tok})
	assertStatus(t, resp, http.StatusUnauthorized)
}

func TestInternalSiteUsers_RejectsForeignKey(t *testing.T) {
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	f.createSite("notes", "Notes")
	_, blogSecret := f.createServiceClient("blog", blog.ID)

	resp := f.doRaw(http.MethodGet, "/internal/sites/notes/users", nil,
		map[string]string{"X-Service-Secret": blogSecret})
	assertStatus(t, resp, http.StatusForbidden)

	resp = f.doRaw(http.MethodGet, "/internal/sites/blog/users", nil,
		map[string]string{"X-Service-Secret": blogSecret})
	assertStatus(t, resp, http.StatusOK)
}

// --- middleware behaviour (V2) ---------------------------------------------

func TestServiceClientMiddleware(t *testing.T) {
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	client, plain := f.createServiceClient("blog", blog.ID)

	resp := f.doRaw(http.MethodPost, "/introspect", map[string]any{"token": "x"},
		map[string]string{"X-Service-Secret": "not-a-real-secret"})
	assertStatus(t, resp, http.StatusUnauthorized)

	if _, err := f.DB.Exec(`UPDATE service_clients SET status = 'disabled' WHERE id = ?`, client.ID); err != nil {
		t.Fatalf("disable: %v", err)
	}
	resp = f.doRaw(http.MethodPost, "/introspect", map[string]any{"token": "x"},
		map[string]string{"X-Service-Secret": plain})
	assertStatus(t, resp, http.StatusUnauthorized)

	if _, err := f.DB.Exec(`UPDATE service_clients SET status = 'active', last_used_at = NULL WHERE id = ?`, client.ID); err != nil {
		t.Fatalf("re-enable: %v", err)
	}
	resp = f.doRaw(http.MethodPost, "/introspect", map[string]any{"token": "x"},
		map[string]string{"X-Service-Secret": plain})
	assertStatus(t, resp, http.StatusOK)

	// last_used_at is fire-and-forget; poll briefly.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var s string
		if err := f.DB.QueryRow(`SELECT COALESCE(last_used_at, '') FROM service_clients WHERE id = ?`, client.ID).Scan(&s); err == nil && s != "" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("last_used_at never populated")
}

// --- /internal/token/mint matrix (FR-22) -----------------------------------

func TestInternalTokenMint_Matrix(t *testing.T) {
	type setup struct {
		desc       string
		userType   users.Type
		userSite   string
		grantSite  string
		status     users.Status
		verified   bool
		callerSite string
		bodySite   string
		expectCode int
	}
	cases := []setup{
		{"single_site happy", users.SingleSite, "blog", "", users.StatusActive, true, "blog", "blog", 200},
		{"multi_site with grant happy", users.MultiSite, "", "blog", users.StatusActive, true, "blog", "blog", 200},
		{"superuser happy", users.Superuser, "", "", users.StatusActive, true, "blog", "blog", 200},
		{"single_site bound to other site", users.SingleSite, "notes", "", users.StatusActive, true, "blog", "blog", 403},
		{"multi_site without grant", users.MultiSite, "", "", users.StatusActive, true, "blog", "blog", 403},
		{"disabled user", users.SingleSite, "blog", "", users.StatusDisabled, true, "blog", "blog", 403},
		{"unverified user", users.SingleSite, "blog", "", users.StatusPending, false, "blog", "blog", 403},
		{"body site != caller's", users.SingleSite, "blog", "", users.StatusActive, true, "blog", "notes", 403},
	}
	for _, c := range cases {
		t.Run(c.desc, func(t *testing.T) {
			f := newFixture(t)
			blog := f.createSite("blog", "Blog")
			notes := f.createSite("notes", "Notes")
			_, secret := f.createServiceClient(c.callerSite, siteIDByKey(t, c.callerSite, blog, notes))

			var u *users.User
			switch c.userType {
			case users.SingleSite:
				u = f.createUser(userSpec{Email: "u@example.com", Type: users.SingleSite, SiteID: siteIDByKey(t, c.userSite, blog, notes), Status: c.status, Verified: c.verified})
			case users.MultiSite:
				u = f.createUser(userSpec{Email: "u@example.com", Type: users.MultiSite, Status: c.status, Verified: c.verified})
				if c.grantSite != "" {
					f.grant(u.ID, siteIDByKey(t, c.grantSite, blog, notes), "editor")
				}
			case users.Superuser:
				u = f.createUser(userSpec{Email: "u@example.com", Type: users.Superuser, Status: c.status, Verified: c.verified})
			}

			resp := f.doRaw(http.MethodPost, "/internal/token/mint",
				map[string]any{"user_id": u.ID, "site": c.bodySite},
				map[string]string{"X-Service-Secret": secret})
			assertStatus(t, resp, c.expectCode)
		})
	}
}

func TestInternalTokenMint_Errors(t *testing.T) {
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	_, secret := f.createServiceClient("blog", blog.ID)

	resp := f.doRaw(http.MethodPost, "/internal/token/mint", map[string]any{},
		map[string]string{"X-Service-Secret": secret})
	assertStatus(t, resp, http.StatusUnprocessableEntity)

	resp = f.doRaw(http.MethodPost, "/internal/token/mint", "not-json",
		map[string]string{"X-Service-Secret": secret, "Content-Type": "application/json"})
	assertStatus(t, resp, http.StatusBadRequest)

	resp = f.doRaw(http.MethodPost, "/internal/token/mint",
		map[string]any{"user_id": "00000000-0000-0000-0000-000000000000", "site": "blog"},
		map[string]string{"X-Service-Secret": secret})
	assertStatus(t, resp, http.StatusNotFound)

	u := f.createUser(userSpec{Email: "gone@example.com", Type: users.SingleSite, SiteID: blog.ID})
	if _, err := f.DB.Exec(`UPDATE users SET status = 'deleted' WHERE id = ?`, u.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	resp = f.doRaw(http.MethodPost, "/internal/token/mint",
		map[string]any{"user_id": u.ID, "site": "blog"},
		map[string]string{"X-Service-Secret": secret})
	assertStatus(t, resp, http.StatusNotFound)

	resp = f.do(http.MethodPost, "/internal/token/mint",
		map[string]any{"user_id": u.ID, "site": "blog"})
	assertStatus(t, resp, http.StatusUnauthorized)
}

func TestInternalTokenMint_WritesAuditRow(t *testing.T) {
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	_, secret := f.createServiceClient("blog", blog.ID)
	u := f.createUser(userSpec{Email: "u@example.com", Type: users.SingleSite, SiteID: blog.ID})

	resp := f.doRaw(http.MethodPost, "/internal/token/mint",
		map[string]any{"user_id": u.ID, "site": "blog"},
		map[string]string{"X-Service-Secret": secret})
	assertStatus(t, resp, http.StatusOK)

	var action, meta string
	if err := f.DB.QueryRow(
		`SELECT action, meta FROM audit_log WHERE actor_user_id = ? AND action = 'auth.token_mint' ORDER BY created_at DESC LIMIT 1`,
		u.ID).Scan(&action, &meta); err != nil {
		t.Fatalf("audit row missing: %v", err)
	}
	if !strings.Contains(meta, `"client":"blog"`) || !strings.Contains(meta, `"site":"blog"`) || !strings.Contains(meta, `"via":"service"`) {
		t.Fatalf("audit meta = %s, missing client/site/via", meta)
	}
}

// --- /internal/login + /internal/login/mfa (FR-21) -------------------------

func TestInternalLogin_HappyPath(t *testing.T) {
	const password = "correct-horse-battery"
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	_, secret := f.createServiceClient("blog", blog.ID)
	f.createUser(userSpec{Email: "writer@example.com", Password: password, Type: users.SingleSite, SiteID: blog.ID})

	resp := f.doRaw(http.MethodPost, "/internal/login",
		map[string]any{"email": "writer@example.com", "password": password},
		map[string]string{"X-Service-Secret": secret})
	body := assertTokenResponse(t, resp, "blog")
	assertSessionCookie(t, resp, false)

	if _, err := f.Signer.VerifyForSite(body.AccessToken, "blog"); err != nil {
		t.Fatalf("VerifyForSite blog: %v", err)
	}
}

func TestInternalLogin_BodySiteMismatch(t *testing.T) {
	const password = "correct-horse-battery"
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	f.createSite("notes", "Notes")
	_, secret := f.createServiceClient("blog", blog.ID)
	f.createUser(userSpec{Email: "writer@example.com", Password: password, Type: users.SingleSite, SiteID: blog.ID})

	resp := f.doRaw(http.MethodPost, "/internal/login",
		map[string]any{"email": "writer@example.com", "password": password, "site": "notes"},
		map[string]string{"X-Service-Secret": secret})
	assertStatus(t, resp, http.StatusForbidden)
}

func TestInternalLogin_BadPassword(t *testing.T) {
	const password = "correct-horse-battery"
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	_, secret := f.createServiceClient("blog", blog.ID)
	f.createUser(userSpec{Email: "writer@example.com", Password: password, Type: users.SingleSite, SiteID: blog.ID})

	resp := f.doRaw(http.MethodPost, "/internal/login",
		map[string]any{"email": "writer@example.com", "password": "wrong"},
		map[string]string{"X-Service-Secret": secret})
	assertStatus(t, resp, http.StatusUnauthorized)
}

func TestInternalLogin_DisabledOrUnverified(t *testing.T) {
	const password = "correct-horse-battery"
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	_, secret := f.createServiceClient("blog", blog.ID)
	f.createUser(userSpec{Email: "off@example.com", Password: password, Type: users.SingleSite, SiteID: blog.ID, Status: users.StatusDisabled, Verified: true})
	f.createUser(userSpec{Email: "pending@example.com", Password: password, Type: users.SingleSite, SiteID: blog.ID, Status: users.StatusPending, Verified: false})

	for _, email := range []string{"off@example.com", "pending@example.com"} {
		resp := f.doRaw(http.MethodPost, "/internal/login",
			map[string]any{"email": email, "password": password},
			map[string]string{"X-Service-Secret": secret})
		assertStatus(t, resp, http.StatusForbidden)
	}
}

func TestInternalLogin_RateLimitedOnClientEmail(t *testing.T) {
	const password = "correct-horse-battery"
	f := newFixtureWith(t, func(c *fixtureCfg) {
		c.RateInternalLoginEvents = 2
	})

	blog := f.createSite("blog", "Blog")
	_, secret := f.createServiceClient("blog", blog.ID)
	f.createUser(userSpec{Email: "writer@example.com", Password: password, Type: users.SingleSite, SiteID: blog.ID})

	// Bucket of 2: two successes, then 429 even with a valid password.
	for i := 0; i < 2; i++ {
		resp := f.doRaw(http.MethodPost, "/internal/login",
			map[string]any{"email": "writer@example.com", "password": password},
			map[string]string{"X-Service-Secret": secret})
		assertStatus(t, resp, http.StatusOK)
	}
	resp := f.doRaw(http.MethodPost, "/internal/login",
		map[string]any{"email": "writer@example.com", "password": password},
		map[string]string{"X-Service-Secret": secret})
	assertStatus(t, resp, http.StatusTooManyRequests)
}

func TestInternalLoginMfa_HappyPath(t *testing.T) {
	const password = "correct-horse-battery"
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	_, secret := f.createServiceClient("blog", blog.ID)
	u := f.createUser(userSpec{Email: "mfa@example.com", Password: password, Type: users.SingleSite, SiteID: blog.ID})
	mustEnableTOTP(t, f, u.ID)

	resp := f.doRaw(http.MethodPost, "/internal/login",
		map[string]any{"email": "mfa@example.com", "password": password},
		map[string]string{"X-Service-Secret": secret})
	mfaTok := mustChallenge(t, resp)

	backup := seedBackupCode(t, f, u.ID)
	resp = f.doRaw(http.MethodPost, "/internal/login/mfa",
		map[string]any{"mfa_token": mfaTok, "backup_code": backup},
		map[string]string{"X-Service-Secret": secret})
	body := assertTokenResponse(t, resp, "blog")
	assertSessionCookie(t, resp, false)
	if _, err := f.Signer.VerifyForSite(body.AccessToken, "blog"); err != nil {
		t.Fatalf("VerifyForSite blog: %v", err)
	}
}

// --- admin /admin/service-clients CRUD -------------------------------------

func TestAdminServiceClients_CRUD(t *testing.T) {
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	su := f.createUser(userSpec{Email: "root@example.com", Type: users.Superuser})
	suBearer := mintBearer(t, f, su, "blog")

	// Create
	resp := f.doRaw(http.MethodPost, "/admin/service-clients",
		map[string]any{"key": "fin", "name": "Fin", "site_id": blog.ID},
		map[string]string{"Authorization": "Bearer " + suBearer})
	if resp.StatusCode != http.StatusCreated {
		buf, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create status = %d, body = %s", resp.StatusCode, string(buf))
	}
	var created struct {
		ID     string `json:"id"`
		Key    string `json:"key"`
		Secret string `json:"secret"`
	}
	decode(t, resp, &created)
	if len(created.Secret) < 32 {
		t.Fatalf("expected long plaintext secret, got %q", created.Secret)
	}
	if created.Key != "fin" {
		t.Fatalf("key = %q", created.Key)
	}

	// List — no secret in payload.
	resp = f.doRaw(http.MethodGet, "/admin/service-clients", nil,
		map[string]string{"Authorization": "Bearer " + suBearer})
	assertStatus(t, resp, http.StatusOK)
	listBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(listBody), "secret") || strings.Contains(string(listBody), created.Secret) {
		t.Fatalf("list response leaked secret: %s", string(listBody))
	}

	// Rotate — new secret; old one stops working.
	resp = f.doRaw(http.MethodPost, "/admin/service-clients/"+created.ID+"/rotate", nil,
		map[string]string{"Authorization": "Bearer " + suBearer})
	assertStatus(t, resp, http.StatusOK)
	var rotated struct {
		Secret string `json:"secret"`
	}
	decode(t, resp, &rotated)
	if rotated.Secret == "" || rotated.Secret == created.Secret {
		t.Fatalf("rotate didn't change the secret: old=%q new=%q", created.Secret, rotated.Secret)
	}
	resp = f.doRaw(http.MethodPost, "/introspect", map[string]any{"token": "x"},
		map[string]string{"X-Service-Secret": created.Secret})
	assertStatus(t, resp, http.StatusUnauthorized)
	resp = f.doRaw(http.MethodPost, "/introspect", map[string]any{"token": "x"},
		map[string]string{"X-Service-Secret": rotated.Secret})
	assertStatus(t, resp, http.StatusOK)

	// Duplicate key → 409.
	resp = f.doRaw(http.MethodPost, "/admin/service-clients",
		map[string]any{"key": "fin", "name": "Fin again", "site_id": blog.ID},
		map[string]string{"Authorization": "Bearer " + suBearer})
	assertStatus(t, resp, http.StatusConflict)

	// Delete.
	resp = f.doRaw(http.MethodDelete, "/admin/service-clients/"+created.ID, nil,
		map[string]string{"Authorization": "Bearer " + suBearer})
	assertStatus(t, resp, http.StatusNoContent)

	// Non-superuser → 403.
	plain := f.createUser(userSpec{Email: "u@example.com", Type: users.SingleSite, SiteID: blog.ID})
	plainBearer := mintBearer(t, f, plain, "blog")
	resp = f.doRaw(http.MethodGet, "/admin/service-clients", nil,
		map[string]string{"Authorization": "Bearer " + plainBearer})
	assertStatus(t, resp, http.StatusForbidden)
}

// --- cross-client isolation -------------------------------------------------

func TestCrossClientIsolation(t *testing.T) {
	const password = "correct-horse-battery"
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	fin := f.createSite("fin", "Fin")
	_, blogSecret := f.createServiceClient("blog", blog.ID)
	finUser := f.createUser(userSpec{Email: "f@example.com", Password: password, Type: users.SingleSite, SiteID: fin.ID})

	resp := f.doRaw(http.MethodPost, "/internal/token/mint",
		map[string]any{"user_id": finUser.ID, "site": "fin"},
		map[string]string{"X-Service-Secret": blogSecret})
	assertStatus(t, resp, http.StatusForbidden)

	resp = f.doRaw(http.MethodGet, "/internal/sites/fin/users", nil,
		map[string]string{"X-Service-Secret": blogSecret})
	assertStatus(t, resp, http.StatusForbidden)

	// /internal/login from the blog client with a fin single_site user's
	// credentials: resolveLogin only looks under (blog, email) for the
	// single_site case, so the user is unfindable → 401 'invalid credentials'.
	// This is the credential-resolution arm of cross-client isolation.
	resp = f.doRaw(http.MethodPost, "/internal/login",
		map[string]any{"email": "f@example.com", "password": password},
		map[string]string{"X-Service-Secret": blogSecret})
	assertStatus(t, resp, http.StatusUnauthorized)

	// And the explicit body.site = "fin" arm: 403 BEFORE any user lookup or
	// rate-limit consumption.
	resp = f.doRaw(http.MethodPost, "/internal/login",
		map[string]any{"email": "f@example.com", "password": password, "site": "fin"},
		map[string]string{"X-Service-Secret": blogSecret})
	assertStatus(t, resp, http.StatusForbidden)

	finTok, _, err := f.Signer.Mint(authjwt.MintInput{
		UserID: finUser.ID, SiteKey: "fin", Type: authjwt.TypeSingleSite, Roles: []string{"reader"},
	})
	if err != nil {
		t.Fatalf("mint fin tok: %v", err)
	}
	resp = f.doRaw(http.MethodPost, "/introspect", map[string]any{"token": finTok},
		map[string]string{"X-Service-Secret": blogSecret})
	body := readIntrospect(t, resp)
	if body.Active {
		t.Fatalf("blog client should see active=false for a fin-scoped token")
	}
}

// --- helpers ---------------------------------------------------------------

type introspectBody struct {
	Active bool   `json:"active"`
	Sub    string `json:"sub"`
	Site   string `json:"site"`
}

func readIntrospect(t *testing.T, resp *http.Response) introspectBody {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		buf, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, body = %s", resp.StatusCode, string(buf))
	}
	var b introspectBody
	if err := json.NewDecoder(resp.Body).Decode(&b); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return b
}

func siteIDByKey(t *testing.T, key string, options ...*sites.Site) string {
	t.Helper()
	for _, s := range options {
		if s.Key == key {
			return s.ID
		}
	}
	t.Fatalf("unknown site key in fixture: %s", key)
	return ""
}

// fixtureCfg is the subset of config.Config a test may want to tweak before
// building the router. Used by newFixtureWith.
type fixtureCfg struct {
	RateInternalLoginEvents int
}

// newFixtureWith is like newFixture but lets a test mutate the config before
// the router is built (needed when a test exercises a rate-limiter that's
// constructed inside NewRouter).
func newFixtureWith(t *testing.T, mutate func(*fixtureCfg)) *fixture {
	t.Helper()
	f := newFixture(t)
	overrides := &fixtureCfg{}
	mutate(overrides)
	if overrides.RateInternalLoginEvents > 0 {
		f.Cfg.RateInternalLoginEvents = overrides.RateInternalLoginEvents
	}
	// Rebuild the router so the new limiter takes effect.
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	f.Router = httpx.NewRouter(&httpx.Deps{
		Cfg: f.Cfg, DB: f.DB, Logger: logger,
		Hasher: f.Hasher, JWTSigner: f.Signer, Sessions: f.Sessions,
		MFA: f.MFA, Mailer: &mail.LogMailer{From: "auth@test", Logger: logger},
	})
	return f
}

// mintBearer signs a site-scoped JWT for u so a test can hit a JWT-gated route
// as that user. Mirrors completeLoginNoSession's MintInput shape.
func mintBearer(t *testing.T, f *fixture, u *users.User, siteKey string) string {
	t.Helper()
	tok, _, err := f.Signer.Mint(authjwt.MintInput{
		UserID:      u.ID,
		Email:       u.Email,
		DisplayName: u.DisplayName,
		Type:        authjwt.UserType(u.Type),
		SiteKey:     siteKey,
		Roles:       []string{},
	})
	if err != nil {
		t.Fatalf("mint bearer: %v", err)
	}
	return tok
}

func mustEnableTOTP(t *testing.T, f *fixture, userID string) {
	t.Helper()
	if err := users.SetTOTP(context.Background(), f.DB, userID, []byte("stub-enc")); err != nil {
		t.Fatalf("SetTOTP: %v", err)
	}
	if err := users.ConfirmTOTP(context.Background(), f.DB, userID); err != nil {
		t.Fatalf("ConfirmTOTP: %v", err)
	}
}

func mustChallenge(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		buf, _ := io.ReadAll(resp.Body)
		t.Fatalf("status = %d, body = %s", resp.StatusCode, string(buf))
	}
	var b struct {
		MfaRequired bool   `json:"mfa_required"`
		MfaToken    string `json:"mfa_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&b); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !b.MfaRequired || b.MfaToken == "" {
		t.Fatalf("expected mfa challenge, got %+v", b)
	}
	return b.MfaToken
}

func seedBackupCode(t *testing.T, f *fixture, userID string) string {
	t.Helper()
	code := "ABCDEF12"
	if _, err := f.DB.Exec(`INSERT INTO backup_codes(id, user_id, code_hash) VALUES (?, ?, ?)`,
		ids.New(), userID, authtotp.HashCode(code)); err != nil {
		t.Fatalf("seed backup code: %v", err)
	}
	return code
}

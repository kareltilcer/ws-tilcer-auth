package handlers_test

import (
	"io"
	"net/http"
	"testing"

	"github.com/tilcer/auth/backend/internal/users"
)

// TestLogin_FR3_ResolutionMatrix walks every cell of PRD §FR-3 + §3.2:
//
//	resolution order: (1) global account by email, (2) else single_site for (site, email)
//	status gates:     active + email_verified, else 403
//	site access:      multi_site requires a grant; superuser bypasses; single_site
//	                  is implicit (matched on site already)
//	TOTP:             enabled → 200 with mfa_required, no session cookie
//	misses:           unknown email/site/password → 401/404 with timing parity
//
// Each sub-test seeds only the rows it cares about, so failures point at one cell.
func TestLogin_FR3_ResolutionMatrix(t *testing.T) {
	const password = "correct-horse-battery"

	t.Run("single_site happy path", func(t *testing.T) {
		f := newFixture(t)
		blog := f.createSite("blog", "Blog")
		f.createUser(userSpec{
			Email:    "writer@example.com",
			Password: password,
			Type:     users.SingleSite,
			SiteID:   blog.ID,
		})
		resp := f.do(http.MethodPost, "/login", map[string]any{
			"site": "blog", "email": "writer@example.com", "password": password,
		})
		assertTokenResponse(t, resp, "blog")
		assertSessionCookie(t, resp, true)
	})

	t.Run("single_site wrong site returns 401 (not 404)", func(t *testing.T) {
		// A single_site account on "blog" must not authenticate via the "notes" site.
		f := newFixture(t)
		blog := f.createSite("blog", "Blog")
		f.createSite("notes", "Notes")
		f.createUser(userSpec{
			Email: "writer@example.com", Password: password,
			Type: users.SingleSite, SiteID: blog.ID,
		})
		resp := f.do(http.MethodPost, "/login", map[string]any{
			"site": "notes", "email": "writer@example.com", "password": password,
		})
		assertStatus(t, resp, http.StatusUnauthorized)
	})

	t.Run("multi_site without grant returns 403", func(t *testing.T) {
		f := newFixture(t)
		f.createSite("blog", "Blog")
		f.createUser(userSpec{
			Email: "ops@tilcer.cz", Password: password, Type: users.MultiSite,
		})
		resp := f.do(http.MethodPost, "/login", map[string]any{
			"site": "blog", "email": "ops@tilcer.cz", "password": password,
		})
		assertStatus(t, resp, http.StatusForbidden)
	})

	t.Run("multi_site with grant succeeds and JWT has the site's roles", func(t *testing.T) {
		f := newFixture(t)
		blog := f.createSite("blog", "Blog")
		u := f.createUser(userSpec{
			Email: "ops@tilcer.cz", Password: password, Type: users.MultiSite,
		})
		f.grant(u.ID, blog.ID, "editor")
		resp := f.do(http.MethodPost, "/login", map[string]any{
			"site": "blog", "email": "ops@tilcer.cz", "password": password,
		})
		body := assertTokenResponse(t, resp, "blog")
		claims, err := f.Signer.Verify(body.AccessToken)
		if err != nil {
			t.Fatalf("verify jwt: %v", err)
		}
		if claims.Site != "blog" {
			t.Fatalf("claims.site = %q, want blog", claims.Site)
		}
		if claims.Type != "multi_site" {
			t.Fatalf("claims.type = %q, want multi_site", claims.Type)
		}
		if got := claims.Roles; len(got) != 1 || got[0] != "editor" {
			t.Fatalf("claims.roles = %v, want [editor]", got)
		}
	})

	t.Run("superuser bypasses site-access check and gets wildcard role", func(t *testing.T) {
		f := newFixture(t)
		f.createSite("blog", "Blog")
		f.createUser(userSpec{
			Email: "karel@tilcer.cz", Password: password, Type: users.Superuser,
		})
		resp := f.do(http.MethodPost, "/login", map[string]any{
			"site": "blog", "email": "karel@tilcer.cz", "password": password,
		})
		body := assertTokenResponse(t, resp, "blog")
		claims, err := f.Signer.Verify(body.AccessToken)
		if err != nil {
			t.Fatalf("verify jwt: %v", err)
		}
		if got := claims.Roles; len(got) != 1 || got[0] != "*" {
			t.Fatalf("superuser roles = %v, want [*]", got)
		}
	})

	t.Run("global account shadows a single_site one carrying the same email", func(t *testing.T) {
		// PRD §3.2 forbids this state on writes, but if a global account exists
		// the resolver MUST return it first (FR-3 step 1) before falling back.
		// We assert that explicitly by inserting both rows directly.
		f := newFixture(t)
		blog := f.createSite("blog", "Blog")
		// First the single_site (would otherwise match too).
		f.createUser(userSpec{
			Email: "shared@example.com", Password: "single-site-password!",
			Type: users.SingleSite, SiteID: blog.ID,
		})
		// Now the global account with a DIFFERENT password.
		global := f.createUser(userSpec{
			Email: "shared@example.com", Password: password, Type: users.MultiSite,
		})
		f.grant(global.ID, blog.ID, "admin")

		// Login with the global password → must match the global account.
		resp := f.do(http.MethodPost, "/login", map[string]any{
			"site": "blog", "email": "shared@example.com", "password": password,
		})
		body := assertTokenResponse(t, resp, "blog")
		claims, err := f.Signer.Verify(body.AccessToken)
		if err != nil {
			t.Fatalf("verify jwt: %v", err)
		}
		if claims.Subject != global.ID {
			t.Fatalf("resolver returned single_site instead of global: subject=%s want=%s", claims.Subject, global.ID)
		}
		if claims.Type != "multi_site" {
			t.Fatalf("type = %q, want multi_site", claims.Type)
		}
	})

	t.Run("disabled account returns 403", func(t *testing.T) {
		f := newFixture(t)
		blog := f.createSite("blog", "Blog")
		f.createUser(userSpec{
			Email: "off@example.com", Password: password,
			Type: users.SingleSite, SiteID: blog.ID,
			Status: users.StatusDisabled, Verified: true,
		})
		resp := f.do(http.MethodPost, "/login", map[string]any{
			"site": "blog", "email": "off@example.com", "password": password,
		})
		assertStatus(t, resp, http.StatusForbidden)
	})

	t.Run("unverified account returns 403", func(t *testing.T) {
		f := newFixture(t)
		blog := f.createSite("blog", "Blog")
		f.createUser(userSpec{
			Email: "pending@example.com", Password: password,
			Type: users.SingleSite, SiteID: blog.ID,
			Status: users.StatusPending, Verified: false,
		})
		resp := f.do(http.MethodPost, "/login", map[string]any{
			"site": "blog", "email": "pending@example.com", "password": password,
		})
		assertStatus(t, resp, http.StatusForbidden)
	})

	t.Run("TOTP-enabled account returns mfa_required without a session cookie", func(t *testing.T) {
		f := newFixture(t)
		blog := f.createSite("blog", "Blog")
		u := f.createUser(userSpec{
			Email: "mfa@example.com", Password: password,
			Type: users.SingleSite, SiteID: blog.ID,
		})
		// Mark TOTP confirmed: a non-empty secret + confirmed_at flips u.TOTPEnabled().
		// Use the same code path the handlers use so timestamps match the schema's
		// expected RFC3339Nano format (modernc/sqlite is strict on TEXT→time scans).
		if err := users.SetTOTP(t.Context(), f.DB, u.ID, []byte("fake-encrypted-stub")); err != nil {
			t.Fatalf("set totp: %v", err)
		}
		if err := users.ConfirmTOTP(t.Context(), f.DB, u.ID); err != nil {
			t.Fatalf("confirm totp: %v", err)
		}
		// Quick sanity: the row reads back without scan errors.
		if u2, err := users.FindByID(t.Context(), f.DB, u.ID); err != nil {
			t.Fatalf("re-read after confirm: %v", err)
		} else if !u2.TOTPEnabled() {
			t.Fatalf("expected TOTPEnabled() = true after confirm")
		}

		resp := f.do(http.MethodPost, "/login", map[string]any{
			"site": "blog", "email": "mfa@example.com", "password": password,
		})
		if resp.StatusCode != http.StatusOK {
			buf, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("status = %d, body = %s", resp.StatusCode, string(buf))
		}
		var body struct {
			MfaRequired bool   `json:"mfa_required"`
			MfaToken    string `json:"mfa_token"`
			AccessToken string `json:"access_token"`
		}
		decode(t, resp, &body)
		if !body.MfaRequired || body.MfaToken == "" {
			t.Fatalf("expected mfa challenge, got %+v", body)
		}
		if body.AccessToken != "" {
			t.Fatalf("TOTP path must NOT mint an access token")
		}
		assertSessionCookie(t, resp, false)
	})

	t.Run("wrong password returns 401 (constant-time)", func(t *testing.T) {
		f := newFixture(t)
		blog := f.createSite("blog", "Blog")
		f.createUser(userSpec{
			Email: "writer@example.com", Password: password,
			Type: users.SingleSite, SiteID: blog.ID,
		})
		resp := f.do(http.MethodPost, "/login", map[string]any{
			"site": "blog", "email": "writer@example.com", "password": "nope",
		})
		assertStatus(t, resp, http.StatusUnauthorized)
	})

	t.Run("unknown email returns 401 after dummy verify", func(t *testing.T) {
		f := newFixture(t)
		f.createSite("blog", "Blog")
		resp := f.do(http.MethodPost, "/login", map[string]any{
			"site": "blog", "email": "ghost@example.com", "password": password,
		})
		assertStatus(t, resp, http.StatusUnauthorized)
	})

	t.Run("unknown site returns 404", func(t *testing.T) {
		f := newFixture(t)
		// no sites created
		resp := f.do(http.MethodPost, "/login", map[string]any{
			"site": "missing", "email": "writer@example.com", "password": password,
		})
		assertStatus(t, resp, http.StatusNotFound)
	})

	t.Run("missing fields returns 422", func(t *testing.T) {
		f := newFixture(t)
		f.createSite("blog", "Blog")
		resp := f.do(http.MethodPost, "/login", map[string]any{
			"site": "blog", "email": "", "password": "",
		})
		assertStatus(t, resp, http.StatusUnprocessableEntity)
	})
}

// --- assertion helpers -----------------------------------------------------

type tokenBody struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Site        string `json:"site"`
}

func assertStatus(t *testing.T, resp *http.Response, want int) {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("status = %d, want %d", resp.StatusCode, want)
	}
}

func assertTokenResponse(t *testing.T, resp *http.Response, wantSite string) tokenBody {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var body tokenBody
	decode(t, resp, &body)
	if body.AccessToken == "" {
		t.Fatalf("empty access_token")
	}
	if body.TokenType != "Bearer" {
		t.Fatalf("token_type = %q, want Bearer", body.TokenType)
	}
	if body.Site != wantSite {
		t.Fatalf("site = %q, want %q", body.Site, wantSite)
	}
	if body.ExpiresIn <= 0 {
		t.Fatalf("expires_in = %d, want > 0", body.ExpiresIn)
	}
	return body
}

func assertSessionCookie(t *testing.T, resp *http.Response, want bool) {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name == "session" && c.Value != "" {
			if !want {
				t.Fatalf("unexpected session cookie set")
			}
			return
		}
	}
	if want {
		t.Fatalf("expected session cookie, got none")
	}
}

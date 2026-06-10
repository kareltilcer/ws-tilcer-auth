package handlers_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	authtotp "github.com/tilcer/auth/backend/internal/auth/totp"
	"github.com/tilcer/auth/backend/internal/users"
)

// TestMeTOTP_EnrollConfirmDisable walks the full PRD §FR-4 / FR-5 / FR-6 lifecycle
// over real HTTP against an active single_site user:
//
//  1. POST /me/totp/start  → 200 with a base32 secret + otpauth_uri (AES-GCM stored)
//  2. POST /me/totp/confirm with the generated 6-digit code → 200 + backup codes
//  3. POST /login again    → 200 with mfa_required (TOTP is now gating login)
//  4. POST /login/mfa      → 200 with access token (and the backup code path)
//  5. POST /me/totp/disable with the current password → 200, TOTP cleared
//
// The AES-GCM round-trip is verified end-to-end by re-deriving codes from the
// returned base32 secret and matching them after persistence.
func TestMeTOTP_EnrollConfirmDisable(t *testing.T) {
	const pw = "correct-horse-battery"
	ctx := context.Background()

	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	u := f.createUser(userSpec{
		Email: "user@example.com", Password: pw,
		Type: users.SingleSite, SiteID: blog.ID,
	})

	access := loginForAccessToken(t, f, "user@example.com", pw, "blog")

	// 1. Start enrollment.
	startResp := f.doAuthed(http.MethodPost, "/me/totp/start", access, map[string]any{})
	assertStatus(t, startResp, http.StatusOK)
	var start struct {
		Secret     string `json:"secret"`
		OtpauthURI string `json:"otpauth_uri"`
	}
	decode(t, startResp, &start)
	if start.Secret == "" || start.OtpauthURI == "" {
		t.Fatalf("missing secret/uri: %+v", start)
	}

	// The secret on disk is encrypted; decrypting must round-trip back to the
	// plaintext returned above (guarantees AUTH_TOTP_ENC_KEY is used end-to-end).
	u2, err := users.FindByID(ctx, f.DB, u.ID)
	if err != nil {
		t.Fatalf("re-read: %v", err)
	}
	if len(u2.TOTPSecretEnc) == 0 {
		t.Fatalf("totp_secret_enc not stored")
	}
	if got, err := authtotp.DecryptSecret(u2.TOTPSecretEnc, f.Cfg.TOTPEncKey); err != nil {
		t.Fatalf("decrypt stored secret: %v", err)
	} else if got != start.Secret {
		t.Fatalf("decrypted secret mismatch: got=%q want=%q", got, start.Secret)
	}
	// Not yet confirmed → TOTPEnabled() must still be false.
	if u2.TOTPEnabled() {
		t.Fatalf("TOTPEnabled() = true before /confirm")
	}

	// 2. Confirm with a valid code derived from the secret.
	confirmResp := f.doAuthed(http.MethodPost, "/me/totp/confirm", access, map[string]any{
		"code": code(t, start.Secret),
	})
	assertStatus(t, confirmResp, http.StatusOK)
	var confirm struct {
		BackupCodes []string `json:"backup_codes"`
	}
	decode(t, confirmResp, &confirm)
	if len(confirm.BackupCodes) != 10 {
		t.Fatalf("expected 10 backup codes, got %d", len(confirm.BackupCodes))
	}

	// 2b. Replay protection: confirming twice with the same row is fine (idempotent
	//     no-op semantically) but a wrong code on a fresh enrollment must 422.
	bad := f.doAuthed(http.MethodPost, "/me/totp/confirm", access, map[string]any{
		"code": "000000",
	})
	// confirm without an enrollment-in-progress returns 422; with one but a wrong
	// code, also 422 — either way, never 200.
	if bad.StatusCode == http.StatusOK {
		t.Fatalf("a bogus follow-up confirm must not succeed")
	}
	bad.Body.Close()

	// 3. Login is now gated by TOTP.
	loginResp := f.do(http.MethodPost, "/login", map[string]any{
		"site": "blog", "email": "user@example.com", "password": pw,
	})
	assertStatus(t, loginResp, http.StatusOK)
	var mfa struct {
		MfaRequired bool   `json:"mfa_required"`
		MfaToken    string `json:"mfa_token"`
	}
	decode(t, loginResp, &mfa)
	if !mfa.MfaRequired || mfa.MfaToken == "" {
		t.Fatalf("expected mfa_required, got %+v", mfa)
	}

	// 4. Complete MFA — code path first.
	mfaResp := f.do(http.MethodPost, "/login/mfa", map[string]any{
		"mfa_token": mfa.MfaToken,
		"code":      code(t, start.Secret),
	})
	mfaBody := assertTokenResponse(t, mfaResp, "blog")
	if mfaBody.AccessToken == "" {
		t.Fatalf("empty access_token after mfa")
	}

	// 4b. A reused mfa_token must not authenticate twice (single-use guarantee).
	replay := f.do(http.MethodPost, "/login/mfa", map[string]any{
		"mfa_token": mfa.MfaToken,
		"code":      code(t, start.Secret),
	})
	assertStatus(t, replay, http.StatusUnauthorized)

	// 4c. Backup-code path: issue a fresh mfa challenge, redeem with backup code,
	//     then reusing that backup code must fail.
	login2 := f.do(http.MethodPost, "/login", map[string]any{
		"site": "blog", "email": "user@example.com", "password": pw,
	})
	var mfa2 struct {
		MfaToken string `json:"mfa_token"`
	}
	decode(t, login2, &mfa2)

	backup := confirm.BackupCodes[0]
	backupResp := f.do(http.MethodPost, "/login/mfa", map[string]any{
		"mfa_token":   mfa2.MfaToken,
		"backup_code": backup,
	})
	assertTokenResponse(t, backupResp, "blog")

	// And again — the same backup code is now consumed.
	login3 := f.do(http.MethodPost, "/login", map[string]any{
		"site": "blog", "email": "user@example.com", "password": pw,
	})
	var mfa3 struct {
		MfaToken string `json:"mfa_token"`
	}
	decode(t, login3, &mfa3)
	reuseResp := f.do(http.MethodPost, "/login/mfa", map[string]any{
		"mfa_token":   mfa3.MfaToken,
		"backup_code": backup,
	})
	assertStatus(t, reuseResp, http.StatusUnauthorized)

	// 5. Disable TOTP requires the password (FR-6 re-auth); a TOTP code alone
	// is rejected for password-set accounts because TOTP is replayable for the
	// ~90s skew window — see MeTotpDisable.
	access2 := loginAfterMFA(t, f, "user@example.com", pw, "blog", start.Secret)
	disableResp := f.doAuthed(http.MethodPost, "/me/totp/disable", access2, map[string]any{
		"password": pw,
	})
	assertStatus(t, disableResp, http.StatusOK)

	u3, err := users.FindByID(ctx, f.DB, u.ID)
	if err != nil {
		t.Fatalf("re-read after disable: %v", err)
	}
	if u3.TOTPEnabled() {
		t.Fatalf("TOTP still enabled after /disable")
	}
	if len(u3.TOTPSecretEnc) != 0 {
		t.Fatalf("encrypted secret not cleared after disable")
	}
	// Backup codes must be gone too.
	var n int
	if err := f.DB.QueryRow(`SELECT COUNT(*) FROM backup_codes WHERE user_id = ?`, u.ID).Scan(&n); err != nil {
		t.Fatalf("count backup codes: %v", err)
	}
	if n != 0 {
		t.Fatalf("backup_codes not cleared: %d remaining", n)
	}

	// 6. Subsequent password login is no longer gated by TOTP.
	resp := f.do(http.MethodPost, "/login", map[string]any{
		"site": "blog", "email": "user@example.com", "password": pw,
	})
	assertTokenResponse(t, resp, "blog")
}

// TestMeTOTP_DisableWithPassword exercises the alternative re-auth path on
// /me/totp/disable: PRD §FR-6 accepts a fresh password OR a current TOTP code.
func TestMeTOTP_DisableWithPassword(t *testing.T) {
	const pw = "correct-horse-battery"
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")
	f.createUser(userSpec{
		Email: "pw@example.com", Password: pw,
		Type: users.SingleSite, SiteID: blog.ID,
	})

	// Enroll + confirm.
	access := loginForAccessToken(t, f, "pw@example.com", pw, "blog")
	startResp := f.doAuthed(http.MethodPost, "/me/totp/start", access, map[string]any{})
	var start struct {
		Secret string `json:"secret"`
	}
	decode(t, startResp, &start)
	confirmResp := f.doAuthed(http.MethodPost, "/me/totp/confirm", access, map[string]any{
		"code": code(t, start.Secret),
	})
	confirmResp.Body.Close()

	// Re-auth disable with password only.
	access2 := loginAfterMFA(t, f, "pw@example.com", pw, "blog", start.Secret)
	disableResp := f.doAuthed(http.MethodPost, "/me/totp/disable", access2, map[string]any{
		"password": pw,
	})
	assertStatus(t, disableResp, http.StatusOK)

	// Wrong re-auth → 422.
	access3 := loginForAccessToken(t, f, "pw@example.com", pw, "blog")
	startResp = f.doAuthed(http.MethodPost, "/me/totp/start", access3, map[string]any{})
	decode(t, startResp, &start)
	f.doAuthed(http.MethodPost, "/me/totp/confirm", access3, map[string]any{
		"code": code(t, start.Secret),
	}).Body.Close()
	access4 := loginAfterMFA(t, f, "pw@example.com", pw, "blog", start.Secret)
	bad := f.doAuthed(http.MethodPost, "/me/totp/disable", access4, map[string]any{
		"password": "wrong",
	})
	assertStatus(t, bad, http.StatusUnprocessableEntity)
}

// --- helpers ---------------------------------------------------------------

// doAuthed issues a request with an Authorization: Bearer <jwt> header.
func (f *fixture) doAuthed(method, path, jwt string, body any) *http.Response {
	f.t.Helper()
	return f.doRaw(method, path, body, map[string]string{"Authorization": "Bearer " + jwt})
}

// loginForAccessToken POSTs /login for a non-TOTP user and returns the JWT.
func loginForAccessToken(t *testing.T, f *fixture, email, pw, site string) string {
	t.Helper()
	resp := f.do(http.MethodPost, "/login", map[string]any{
		"site": site, "email": email, "password": pw,
	})
	body := assertTokenResponse(t, resp, site)
	return body.AccessToken
}

// loginAfterMFA runs the full FR-3 + FR-5 dance for a TOTP-enabled user and
// returns the resulting access token.
func loginAfterMFA(t *testing.T, f *fixture, email, pw, site, secret string) string {
	t.Helper()
	resp := f.do(http.MethodPost, "/login", map[string]any{
		"site": site, "email": email, "password": pw,
	})
	var chal struct {
		MfaToken string `json:"mfa_token"`
	}
	decode(t, resp, &chal)
	if chal.MfaToken == "" {
		t.Fatalf("expected mfa challenge")
	}
	final := f.do(http.MethodPost, "/login/mfa", map[string]any{
		"mfa_token": chal.MfaToken,
		"code":      code(t, secret),
	})
	body := assertTokenResponse(t, final, site)
	return body.AccessToken
}

// code derives a fresh 6-digit code from the base32 secret using the same
// parameters the server uses (period 30, digits 6, SHA1, default hash).
func code(t *testing.T, secret string) string {
	t.Helper()
	c, err := totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{
		Period: 30,
		Skew:   1,
		Digits: 6,
	})
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	return c
}

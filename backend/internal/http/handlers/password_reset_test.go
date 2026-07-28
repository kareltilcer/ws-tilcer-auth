package handlers_test

import (
	"net/http"
	"testing"

	"github.com/tilcer/auth/backend/internal/users"
)

// resetTokenCount returns how many reset tokens have been issued for a user.
// The reset-request endpoint always answers 200 (no-enumeration), so the token
// row — written synchronously before the async mail send — is the only
// observable signal of whether a target was actually resolved.
func resetTokenCount(t *testing.T, f *fixture, userID string) int {
	t.Helper()
	var n int
	err := f.DB.QueryRow(
		`SELECT COUNT(*) FROM email_tokens WHERE user_id = ? AND kind = ?`,
		userID, string(users.KindReset)).Scan(&n)
	if err != nil {
		t.Fatalf("count reset tokens: %v", err)
	}
	return n
}

// TestPasswordResetRequestStatusGuard covers the reset-path counterpart of the
// invite status guard: resolveResetTarget must only ever resolve an *active*
// single_site account. A disabled account resetting its password would regain
// access an admin revoked, and a pending_verification account can't be activated
// by reset-confirm (it only revokes sessions), so a token there sets a password
// the user still can't log in with. Both must be refused — silently, to keep the
// no-enumeration invariant — by never issuing a token.
func TestPasswordResetRequestStatusGuard(t *testing.T) {
	cases := []struct {
		name      string
		status    users.Status
		wantToken bool
	}{
		{"active account gets a reset token", users.StatusActive, true},
		{"disabled account gets no reset token", users.StatusDisabled, false},
		{"pending account gets no reset token", users.StatusPending, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			blog := f.createSite("blog", "Blog")
			u := f.createUser(userSpec{
				Email:    "member@example.com",
				Password: "an-existing-passphrase-99",
				Type:     users.SingleSite,
				SiteID:   blog.ID,
				Status:   tc.status,
				Verified: tc.status == users.StatusActive,
			})

			// Every branch returns the same 200 envelope regardless of outcome.
			resp := f.do(http.MethodPost, "/password/reset-request", map[string]any{
				"site": "blog", "email": "member@example.com",
			})
			assertStatus(t, resp, http.StatusOK)

			got := resetTokenCount(t, f, u.ID)
			if tc.wantToken && got == 0 {
				t.Fatalf("expected a reset token to be issued, got none")
			}
			if !tc.wantToken && got != 0 {
				t.Fatalf("expected no reset token for a %s account, got %d", tc.status, got)
			}
		})
	}
}

// TestPasswordResetRequestDisabledGlobalFallsThroughToSingle guards the
// interaction the global branch's comment promises: a disabled global account
// must not shadow an active single_site account at the same email + site. The
// active single_site user must still get its reset token.
func TestPasswordResetRequestDisabledGlobalFallsThroughToSingle(t *testing.T) {
	f := newFixture(t)
	blog := f.createSite("blog", "Blog")

	// A disabled global (multi_site) account owns the email...
	f.createUser(userSpec{
		Email:  "shared@example.com",
		Type:   users.MultiSite,
		Status: users.StatusDisabled,
	})
	// ...while an active single_site account at the same email + site is legit.
	single := f.createUser(userSpec{
		Email:    "shared@example.com",
		Password: "single-site-passphrase-77",
		Type:     users.SingleSite,
		SiteID:   blog.ID,
		Status:   users.StatusActive,
		Verified: true,
	})

	resp := f.do(http.MethodPost, "/password/reset-request", map[string]any{
		"site": "blog", "email": "shared@example.com",
	})
	assertStatus(t, resp, http.StatusOK)

	if got := resetTokenCount(t, f, single.ID); got == 0 {
		t.Fatalf("active single_site account got no reset token despite disabled global shadow")
	}
}

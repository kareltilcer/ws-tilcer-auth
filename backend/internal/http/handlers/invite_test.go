package handlers_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/tilcer/auth/backend/internal/users"
)

// TestInviteAccept covers issue #1: the invite email links to /invite, but there
// was no way to actually accept it. POST /invite/accept must set the recipient's
// first password AND verify+activate the account (invited accounts start
// pending_verification with no password), so the user can then log in.
func TestInviteAccept(t *testing.T) {
	const newPassword = "brand-new-passphrase-42"

	t.Run("happy path activates account and allows login", func(t *testing.T) {
		f := newFixture(t)
		blog := f.createSite("blog", "Blog")
		invited := f.createUser(userSpec{
			Email:       "invitee@example.com",
			DisplayName: "Invitee",
			Type:        users.SingleSite,
			SiteID:      blog.ID,
			Status:      users.StatusPending,
			Verified:    false,
		})
		_, plain, err := users.IssueEmailToken(context.Background(), f.DB, invited.ID, users.KindInvite, 72*time.Hour)
		if err != nil {
			t.Fatalf("issue invite token: %v", err)
		}

		resp := f.do(http.MethodPost, "/invite/accept", map[string]any{
			"token": plain, "new_password": newPassword,
		})
		assertStatus(t, resp, http.StatusOK)

		// The account must now be active + verified + password-bearing.
		got, err := users.FindByID(context.Background(), f.DB, invited.ID)
		if err != nil {
			t.Fatalf("re-read invited user: %v", err)
		}
		if got.Status != users.StatusActive {
			t.Fatalf("status = %q, want active", got.Status)
		}
		if !got.EmailVerified {
			t.Fatalf("email_verified = false, want true")
		}

		// End-to-end: the freshly set password logs in.
		login := f.do(http.MethodPost, "/login", map[string]any{
			"site": "blog", "email": "invitee@example.com", "password": newPassword,
		})
		assertTokenResponse(t, login, "blog")
	})

	t.Run("token is single-use", func(t *testing.T) {
		f := newFixture(t)
		blog := f.createSite("blog", "Blog")
		invited := f.createUser(userSpec{
			Email:  "once@example.com",
			Type:   users.SingleSite,
			SiteID: blog.ID,
			Status: users.StatusPending,
		})
		_, plain, err := users.IssueEmailToken(context.Background(), f.DB, invited.ID, users.KindInvite, 72*time.Hour)
		if err != nil {
			t.Fatalf("issue invite token: %v", err)
		}
		first := f.do(http.MethodPost, "/invite/accept", map[string]any{
			"token": plain, "new_password": newPassword,
		})
		assertStatus(t, first, http.StatusOK)
		second := f.do(http.MethodPost, "/invite/accept", map[string]any{
			"token": plain, "new_password": newPassword,
		})
		assertStatus(t, second, http.StatusUnprocessableEntity)
	})

	t.Run("unknown token is rejected", func(t *testing.T) {
		f := newFixture(t)
		resp := f.do(http.MethodPost, "/invite/accept", map[string]any{
			"token": "not-a-real-token", "new_password": newPassword,
		})
		assertStatus(t, resp, http.StatusUnprocessableEntity)
	})

	t.Run("short password is rejected before consuming the token", func(t *testing.T) {
		f := newFixture(t)
		blog := f.createSite("blog", "Blog")
		invited := f.createUser(userSpec{
			Email:  "short@example.com",
			Type:   users.SingleSite,
			SiteID: blog.ID,
			Status: users.StatusPending,
		})
		_, plain, err := users.IssueEmailToken(context.Background(), f.DB, invited.ID, users.KindInvite, 72*time.Hour)
		if err != nil {
			t.Fatalf("issue invite token: %v", err)
		}
		bad := f.do(http.MethodPost, "/invite/accept", map[string]any{
			"token": plain, "new_password": "tooshort",
		})
		assertStatus(t, bad, http.StatusUnprocessableEntity)
		// The token must survive a rejected attempt so the invitee can retry.
		ok := f.do(http.MethodPost, "/invite/accept", map[string]any{
			"token": plain, "new_password": newPassword,
		})
		assertStatus(t, ok, http.StatusOK)
	})

	t.Run("soft-deleted account cannot accept its invite", func(t *testing.T) {
		f := newFixture(t)
		blog := f.createSite("blog", "Blog")
		invited := f.createUser(userSpec{
			Email:  "gone@example.com",
			Type:   users.SingleSite,
			SiteID: blog.ID,
			Status: users.StatusPending,
		})
		_, plain, err := users.IssueEmailToken(context.Background(), f.DB, invited.ID, users.KindInvite, 72*time.Hour)
		if err != nil {
			t.Fatalf("issue invite token: %v", err)
		}
		// Admin soft-deletes the invitee before they get around to accepting.
		if err := users.SetStatus(context.Background(), f.DB, invited.ID, users.StatusDeleted); err != nil {
			t.Fatalf("soft-delete: %v", err)
		}
		resp := f.do(http.MethodPost, "/invite/accept", map[string]any{
			"token": plain, "new_password": newPassword,
		})
		// The invite must be refused cleanly, not silently 200 an account that can
		// never log in (SetEmailVerified would leave it 'deleted').
		assertStatus(t, resp, http.StatusUnprocessableEntity)
		// The tx must have rolled back: still deleted, still no password set.
		got, err := users.FindByID(context.Background(), f.DB, invited.ID)
		if err != nil {
			t.Fatalf("re-read user: %v", err)
		}
		if got.Status != users.StatusDeleted {
			t.Fatalf("status = %q, want deleted", got.Status)
		}
		if got.PasswordHash.Valid {
			t.Fatalf("password hash was set on a deleted account")
		}
	})

	t.Run("a reset token cannot accept an invite (kind isolation)", func(t *testing.T) {
		f := newFixture(t)
		blog := f.createSite("blog", "Blog")
		invited := f.createUser(userSpec{
			Email:  "wrongkind@example.com",
			Type:   users.SingleSite,
			SiteID: blog.ID,
			Status: users.StatusPending,
		})
		_, plain, err := users.IssueEmailToken(context.Background(), f.DB, invited.ID, users.KindReset, time.Hour)
		if err != nil {
			t.Fatalf("issue reset token: %v", err)
		}
		resp := f.do(http.MethodPost, "/invite/accept", map[string]any{
			"token": plain, "new_password": newPassword,
		})
		assertStatus(t, resp, http.StatusUnprocessableEntity)
	})
}

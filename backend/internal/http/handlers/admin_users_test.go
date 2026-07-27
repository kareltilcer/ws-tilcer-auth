package handlers_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tilcer/auth/backend/internal/users"
)

// adminUserBody is the JSON shape returned by the admin user endpoints we assert on.
type adminUserBody struct {
	ID     string `json:"id"`
	Email  string `json:"email"`
	Status string `json:"status"`
	Type   string `json:"type"`
}

// TestReinviteAfterSoftDelete covers the core of issue #2: an email that belonged
// to a soft-deleted user — including one that still carries an unconsumed invite
// token — can be invited again. Before the fix the outstanding-invite guard in
// EnsureNoEmailConflict reserved the email and this returned 409.
func TestReinviteAfterSoftDelete(t *testing.T) {
	f := newFixture(t)
	f.createSite("blog", "Blog")
	su := f.createUser(userSpec{Email: "root@example.com", Type: users.Superuser})
	bearer := mintBearer(t, f, su, "blog")
	auth := map[string]string{"Authorization": "Bearer " + bearer}

	// Seed an invited-but-never-accepted user with a live invite token.
	invited := f.createUser(userSpec{
		Email:  "invitee@example.com",
		Type:   users.MultiSite,
		Status: users.StatusPending,
	})
	if _, _, err := users.IssueEmailToken(context.Background(), f.DB, invited.ID, users.KindInvite, 72*time.Hour); err != nil {
		t.Fatalf("issue invite token: %v", err)
	}

	// Soft-delete it.
	resp := f.doRaw(http.MethodDelete, "/admin/users/"+invited.ID, nil, auth)
	assertStatus(t, resp, http.StatusNoContent)

	// Re-invite the same email — must succeed now.
	resp = f.doRaw(http.MethodPost, "/admin/users", map[string]any{
		"email":        "invitee@example.com",
		"display_name": "Invitee",
		"type":         "multi_site",
		"send_invite":  true,
	}, auth)
	assertStatus(t, resp, http.StatusCreated)

	// And the re-invited row is a fresh, non-deleted account.
	var got adminUserBody
	resp = f.doRaw(http.MethodPost, "/admin/users", map[string]any{
		"email":        "second@example.com",
		"display_name": "Second",
		"type":         "multi_site",
		"send_invite":  true,
	}, auth)
	decode(t, resp, &got)
	if got.ID == invited.ID {
		t.Fatalf("re-invite reused the deleted row id")
	}
}

// TestSoftDeleteThenRestore verifies the restore path: a soft-deleted account is
// hidden from the default list, surfaced by ?status=deleted, and comes back
// active on restore.
func TestSoftDeleteThenRestore(t *testing.T) {
	f := newFixture(t)
	f.createSite("blog", "Blog")
	su := f.createUser(userSpec{Email: "root@example.com", Type: users.Superuser})
	bearer := mintBearer(t, f, su, "blog")
	auth := map[string]string{"Authorization": "Bearer " + bearer}

	u := f.createUser(userSpec{Email: "gone@example.com", Type: users.MultiSite})

	resp := f.doRaw(http.MethodDelete, "/admin/users/"+u.ID, nil, auth)
	assertStatus(t, resp, http.StatusNoContent)

	// Default list hides deleted users.
	if bodyContainsEmail(t, f, "/admin/users?type=multi_site", auth, "gone@example.com") {
		t.Fatalf("default list leaked the soft-deleted user")
	}
	// Explicit status=deleted surfaces it.
	if !bodyContainsEmail(t, f, "/admin/users?status=deleted", auth, "gone@example.com") {
		t.Fatalf("status=deleted did not list the soft-deleted user")
	}

	// Restore → 200, active.
	var restored adminUserBody
	resp = f.doRaw(http.MethodPost, "/admin/users/"+u.ID+"/restore", nil, auth)
	decode(t, resp, &restored)
	if restored.Status != string(users.StatusActive) {
		t.Fatalf("restored status = %q, want active", restored.Status)
	}
	if restored.ID != u.ID {
		t.Fatalf("restore returned wrong user id")
	}

	// Now it shows up in the default list again.
	if !bodyContainsEmail(t, f, "/admin/users?type=multi_site", auth, "gone@example.com") {
		t.Fatalf("restored user missing from default list")
	}
}

// TestPatchStatusRejectedOnDeletedUser closes the second un-delete path: PATCH
// /admin/users/{id} must not resurrect a soft-deleted account by flipping its
// status to active, because that skips the §3.2 email-uniqueness recheck that
// /restore runs in-tx. Even after the freed email has been re-claimed by a live
// account, the PATCH is refused (409) instead of leaving two live accounts that
// share the email.
func TestPatchStatusRejectedOnDeletedUser(t *testing.T) {
	f := newFixture(t)
	f.createSite("blog", "Blog")
	su := f.createUser(userSpec{Email: "root@example.com", Type: users.Superuser})
	auth := map[string]string{"Authorization": "Bearer " + mintBearer(t, f, su, "blog")}

	old := f.createUser(userSpec{Email: "foo@example.com", Type: users.MultiSite})
	assertStatus(t, f.doRaw(http.MethodDelete, "/admin/users/"+old.ID, nil, auth), http.StatusNoContent)

	// Another live account claims the freed email.
	f.createUser(userSpec{Email: "foo@example.com", Type: users.MultiSite})

	// PATCH status=active on the deleted row must be refused, not resurrect it.
	resp := f.doRaw(http.MethodPatch, "/admin/users/"+old.ID, map[string]any{"status": "active"}, auth)
	assertStatus(t, resp, http.StatusConflict)

	// The old row is still deleted — the guard blocked the un-delete entirely.
	var got adminUserBody
	decode(t, f.doRaw(http.MethodGet, "/admin/users/"+old.ID, nil, auth), &got)
	if got.Status != string(users.StatusDeleted) {
		t.Fatalf("deleted user status = %q after rejected PATCH, want deleted", got.Status)
	}

	// The correct path (restore) still fails with 409 too, since the email is
	// genuinely taken — the two endpoints now agree instead of diverging.
	assertStatus(t, f.doRaw(http.MethodPost, "/admin/users/"+old.ID+"/restore", nil, auth), http.StatusConflict)
}

// TestRestoreUnverifiedReturnsPending checks that an invite that was never
// accepted comes back pending_verification rather than active.
func TestRestoreUnverifiedReturnsPending(t *testing.T) {
	f := newFixture(t)
	f.createSite("blog", "Blog")
	su := f.createUser(userSpec{Email: "root@example.com", Type: users.Superuser})
	auth := map[string]string{"Authorization": "Bearer " + mintBearer(t, f, su, "blog")}

	u := f.createUser(userSpec{Email: "pending@example.com", Type: users.MultiSite, Status: users.StatusPending})
	assertStatus(t, f.doRaw(http.MethodDelete, "/admin/users/"+u.ID, nil, auth), http.StatusNoContent)

	var restored adminUserBody
	decode(t, f.doRaw(http.MethodPost, "/admin/users/"+u.ID+"/restore", nil, auth), &restored)
	if restored.Status != string(users.StatusPending) {
		t.Fatalf("restored status = %q, want pending_verification", restored.Status)
	}
}

// TestRestorePreservesDisabled verifies a verified-but-disabled account survives a
// delete → restore round-trip as disabled, not silently re-activated. Restore keys
// off the status_before_delete stash rather than email_verified alone; without it a
// verified account always came back active, re-enabling login for an account an
// admin had intentionally disabled.
func TestRestorePreservesDisabled(t *testing.T) {
	f := newFixture(t)
	f.createSite("blog", "Blog")
	su := f.createUser(userSpec{Email: "root@example.com", Type: users.Superuser})
	auth := map[string]string{"Authorization": "Bearer " + mintBearer(t, f, su, "blog")}

	u := f.createUser(userSpec{Email: "banned@example.com", Type: users.MultiSite, Status: users.StatusDisabled, Verified: true})
	assertStatus(t, f.doRaw(http.MethodDelete, "/admin/users/"+u.ID, nil, auth), http.StatusNoContent)

	var restored adminUserBody
	decode(t, f.doRaw(http.MethodPost, "/admin/users/"+u.ID+"/restore", nil, auth), &restored)
	if restored.Status != string(users.StatusDisabled) {
		t.Fatalf("restored status = %q, want disabled", restored.Status)
	}
}

// TestRestoreConflict blocks restore when the email was re-claimed by another
// live account after the soft-delete.
func TestRestoreConflict(t *testing.T) {
	f := newFixture(t)
	f.createSite("blog", "Blog")
	su := f.createUser(userSpec{Email: "root@example.com", Type: users.Superuser})
	auth := map[string]string{"Authorization": "Bearer " + mintBearer(t, f, su, "blog")}

	old := f.createUser(userSpec{Email: "dup@example.com", Type: users.MultiSite})
	assertStatus(t, f.doRaw(http.MethodDelete, "/admin/users/"+old.ID, nil, auth), http.StatusNoContent)

	// A new live account grabs the freed email.
	f.createUser(userSpec{Email: "dup@example.com", Type: users.MultiSite})

	// Restoring the old one must 409, not create a second active dup@.
	assertStatus(t, f.doRaw(http.MethodPost, "/admin/users/"+old.ID+"/restore", nil, auth), http.StatusConflict)
}

// TestRestoreNonDeleted rejects restoring a user that isn't deleted.
func TestRestoreNonDeleted(t *testing.T) {
	f := newFixture(t)
	f.createSite("blog", "Blog")
	su := f.createUser(userSpec{Email: "root@example.com", Type: users.Superuser})
	auth := map[string]string{"Authorization": "Bearer " + mintBearer(t, f, su, "blog")}

	active := f.createUser(userSpec{Email: "live@example.com", Type: users.MultiSite})
	assertStatus(t, f.doRaw(http.MethodPost, "/admin/users/"+active.ID+"/restore", nil, auth), http.StatusUnprocessableEntity)
}

// bodyContainsEmail issues a GET and reports whether the raw response mentions email.
func bodyContainsEmail(t *testing.T, f *fixture, path string, headers map[string]string, email string) bool {
	t.Helper()
	resp := f.doRaw(http.MethodGet, path, nil, headers)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s status = %d", path, resp.StatusCode)
	}
	buf, _ := io.ReadAll(resp.Body)
	return strings.Contains(string(buf), email)
}

package handlers_test

import (
	"net/http"
	"testing"

	"github.com/tilcer/auth/backend/internal/users"
)

// TestSiteDeleteBlockedBySoftDeletedUser covers the site-delete guard reconciling
// with the (deleted-hiding) user list. A single_site user keeps its site_id after a
// soft-delete, and that FK is ON DELETE RESTRICT, so it still blocks DELETE
// /admin/sites/{id}. The 409 must surface deleted_user_count so the admin can tell
// the blocker is a hidden, soft-deleted row rather than a phantom that the default
// GET /admin/users list shows as zero.
func TestSiteDeleteBlockedBySoftDeletedUser(t *testing.T) {
	f := newFixture(t)
	s := f.createSite("blog", "Blog")
	su := f.createUser(userSpec{Email: "root@example.com", Type: users.Superuser})
	auth := map[string]string{"Authorization": "Bearer " + mintBearer(t, f, su, "blog")}

	member := f.createUser(userSpec{Email: "member@example.com", Type: users.SingleSite, SiteID: s.ID})
	assertStatus(t, f.doRaw(http.MethodDelete, "/admin/users/"+member.ID, nil, auth), http.StatusNoContent)

	// The default site-scoped user list hides the soft-deleted member...
	if bodyContainsEmail(t, f, "/admin/users?site=blog", auth, "member@example.com") {
		t.Fatalf("default list leaked the soft-deleted single_site user")
	}

	// ...yet the site delete is still blocked, and the 409 explains why.
	resp := f.doRaw(http.MethodDelete, "/admin/sites/"+s.ID, nil, auth)
	assertStatus(t, resp, http.StatusConflict)
	var body struct {
		Error            string `json:"error"`
		UserCount        int    `json:"user_count"`
		DeletedUserCount int    `json:"deleted_user_count"`
	}
	decode(t, resp, &body)
	if body.Error != "site_not_empty" {
		t.Fatalf("error = %q, want site_not_empty", body.Error)
	}
	if body.UserCount != 1 || body.DeletedUserCount != 1 {
		t.Fatalf("counts = user %d / deleted %d, want 1 / 1", body.UserCount, body.DeletedUserCount)
	}
}

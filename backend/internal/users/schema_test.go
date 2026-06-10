package users_test

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/tilcer/auth/backend/internal/auth/password"
	"github.com/tilcer/auth/backend/internal/db"
	"github.com/tilcer/auth/backend/internal/users"
)

// openMigrated opens a fresh, migrated SQLite DB in a tempdir.
func openMigrated(t *testing.T) *sql.DB {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	database, err := db.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = database.Close() })
	if err := db.Migrate(context.Background(), database); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return database
}

// TestSchema_PartialIndexes_AndChecks exercises the uniqueness matrix from
// PRD §3.2 at the schema layer (partial unique indexes + CHECK constraints).
// The cross-type case (global vs single_site sharing an email) is enforced at
// the application layer and lives in users_uniqueness_test.go.
func TestSchema_PartialIndexes_AndChecks(t *testing.T) {
	ctx := context.Background()
	d := openMigrated(t)

	must := func(label string, q string, args ...any) {
		t.Helper()
		if _, err := d.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: unexpected error: %v", label, err)
		}
	}
	mustFail := func(label string, q string, args ...any) {
		t.Helper()
		if _, err := d.ExecContext(ctx, q, args...); err == nil {
			t.Fatalf("%s: expected error, got nil", label)
		}
	}

	must("create blog", `INSERT INTO sites(id,key,name) VALUES('s1','blog','Blog')`)
	must("create notes", `INSERT INTO sites(id,key,name) VALUES('s2','notes','Notes')`)

	// single_site duplicate ACROSS sites: allowed.
	must("single blog",
		`INSERT INTO users(id,email,type,site_id,status) VALUES('u1','writer@example.com','single_site','s1','active')`)
	must("single notes (same email)",
		`INSERT INTO users(id,email,type,site_id,status) VALUES('u2','writer@example.com','single_site','s2','active')`)

	// single_site duplicate WITHIN same site: blocked by ux_users_site_email.
	mustFail("single blog dup",
		`INSERT INTO users(id,email,type,site_id,status) VALUES('u3','writer@example.com','single_site','s1','active')`)

	// multi_site email globally unique among globals.
	must("multi_site #1",
		`INSERT INTO users(id,email,type,site_id,status) VALUES('m1','ops@tilcer.cz','multi_site',NULL,'active')`)
	mustFail("multi_site dup",
		`INSERT INTO users(id,email,type,site_id,status) VALUES('m2','ops@tilcer.cz','multi_site',NULL,'active')`)
	mustFail("superuser dup of multi email",
		`INSERT INTO users(id,email,type,site_id,status) VALUES('m3','ops@tilcer.cz','superuser',NULL,'active')`)

	// CHECK: single_site requires site_id.
	mustFail("single without site",
		`INSERT INTO users(id,email,type,site_id,status) VALUES('x1','a@b.c','single_site',NULL,'active')`)
	// CHECK: global rows must NOT carry site_id.
	mustFail("multi with site",
		`INSERT INTO users(id,email,type,site_id,status) VALUES('x2','c@d.e','multi_site','s1','active')`)
	// CHECK: type whitelist.
	mustFail("bad type",
		`INSERT INTO users(id,email,type,site_id,status) VALUES('x3','d@e.f','admin',NULL,'active')`)
	// CHECK: status whitelist.
	mustFail("bad status",
		`INSERT INTO users(id,email,type,site_id,status) VALUES('x4','e@f.g','superuser',NULL,'invalid')`)

	// Soft-delete frees the per-site slot for single_site reuse.
	must("soft-delete u1", `UPDATE users SET status='deleted' WHERE id='u1'`)
	must("re-add after delete",
		`INSERT INTO users(id,email,type,site_id,status) VALUES('u4','writer@example.com','single_site','s1','active')`)

	// Site delete cascades to roles but is RESTRICTed by existing single_site users.
	must("role on blog", `INSERT INTO roles(id,site_id,key,name) VALUES('r1','s1','admin','Admin')`)
	mustFail("delete blog while users present", `DELETE FROM sites WHERE id='s1'`)
}

// TestBootstrap_SeedsOnce verifies idempotency of the bootstrap superuser seed.
func TestBootstrap_SeedsOnce(t *testing.T) {
	ctx := context.Background()
	d := openMigrated(t)

	h := password.New(password.Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1})
	cfg := users.BootstrapConfig{Email: "karel@tilcer.cz", Password: "bootstrap-password-12chars"}

	if err := users.EnsureBootstrapSuperuser(ctx, d, h, cfg); err != nil {
		t.Fatalf("first seed: %v", err)
	}
	// Second call is a no-op because the users table is no longer empty.
	if err := users.EnsureBootstrapSuperuser(ctx, d, h, cfg); err != nil {
		t.Fatalf("second seed: %v", err)
	}

	var count int
	if err := d.QueryRow(`SELECT count(*) FROM users WHERE type='superuser'`).Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Fatalf("want 1 superuser, got %d", count)
	}
}

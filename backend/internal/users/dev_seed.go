package users

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/tilcer/auth/backend/internal/auth/password"
	"github.com/tilcer/auth/backend/internal/db"
	"github.com/tilcer/auth/backend/internal/ids"
	"github.com/tilcer/auth/backend/internal/sites"
)

// DevSeed populates the HANDOFF "Local-dev seed data" set: blog + notes sites,
// two single_site users named writer@example.com (one per site), and a multi_site
// ops@tilcer.cz with grants on both. Idempotent: skips when blog already exists.
//
// Password for every seeded user is hardcoded to "dev-only-password-123" — gated
// behind AUTH_DEV_SEED=true so it cannot accidentally fire in production.
func DevSeed(ctx context.Context, database *sql.DB, hasher *password.Hasher) error {
	if _, err := sites.FindByKey(ctx, database, "blog"); err == nil {
		return nil // already seeded
	}

	const devPass = "dev-only-password-123"
	hash, err := hasher.Encode(devPass)
	if err != nil {
		return fmt.Errorf("dev seed hash: %w", err)
	}
	defaultRoles := []string{"admin", "editor", "reader"}

	blog, err := sites.Create(ctx, database, sites.CreateInput{Key: "blog", Name: "Blog", DefaultRoles: defaultRoles}, defaultRoles)
	if err != nil {
		return fmt.Errorf("dev seed blog: %w", err)
	}
	notes, err := sites.Create(ctx, database, sites.CreateInput{Key: "notes", Name: "Notes", DefaultRoles: defaultRoles}, defaultRoles)
	if err != nil {
		return fmt.Errorf("dev seed notes: %w", err)
	}

	// single_site users: same email on two different sites.
	for _, s := range []*sites.Site{blog, notes} {
		err := db.WithTx(ctx, database, func(tx *sql.Tx) error {
			if err := EnsureNoEmailConflict(ctx, tx, "writer@example.com", SingleSite, s.ID, ""); err != nil {
				return err
			}
			return Create(ctx, tx, &User{
				ID:            ids.New(),
				Email:         "writer@example.com",
				EmailVerified: true,
				DisplayName:   "Writer (" + s.Key + ")",
				Type:          SingleSite,
				SiteID:        sql.NullString{String: s.ID, Valid: true},
				Status:        StatusActive,
				PasswordHash:  sql.NullString{String: hash, Valid: true},
			})
		})
		if err != nil {
			return fmt.Errorf("dev seed writer on %s: %w", s.Key, err)
		}
	}

	// multi_site user with grants on both blog and notes.
	opsID := ids.New()
	err = db.WithTx(ctx, database, func(tx *sql.Tx) error {
		if err := EnsureNoEmailConflict(ctx, tx, "ops@tilcer.cz", MultiSite, "", ""); err != nil {
			return err
		}
		return Create(ctx, tx, &User{
			ID:            opsID,
			Email:         "ops@tilcer.cz",
			EmailVerified: true,
			DisplayName:   "Ops",
			Type:          MultiSite,
			Status:        StatusActive,
			PasswordHash:  sql.NullString{String: hash, Valid: true},
		})
	})
	if err != nil {
		return fmt.Errorf("dev seed ops: %w", err)
	}

	// Find the admin role on each site and grant.
	for _, s := range []*sites.Site{blog, notes} {
		row := database.QueryRowContext(ctx, `SELECT id FROM roles WHERE site_id = ? AND key = 'admin'`, s.ID)
		var roleID string
		if err := row.Scan(&roleID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return err
		}
		if _, err := database.ExecContext(ctx,
			`INSERT OR IGNORE INTO user_roles(user_id, role_id) VALUES (?, ?)`, opsID, roleID); err != nil {
			return err
		}
	}
	return nil
}

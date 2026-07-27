package sites

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/tilcer/auth/backend/internal/ids"
)

// List returns every site, alphabetical by key.
func List(ctx context.Context, q DBQ) ([]Site, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, key, name, COALESCE(description,''), created_at FROM sites ORDER BY key ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Site
	for rows.Next() {
		var s Site
		var created string
		if err := rows.Scan(&s.ID, &s.Key, &s.Name, &s.Description, &created); err != nil {
			return nil, err
		}
		s.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		out = append(out, s)
	}
	return out, rows.Err()
}

// CreateInput is the body of POST /admin/sites.
type CreateInput struct {
	Key          string
	Name         string
	Description  string
	DefaultRoles []string // optional; falls back to AUTH_DEFAULT_ROLES
}

// Create inserts the site row and seeds its default roles in one tx.
func Create(ctx context.Context, db *sql.DB, in CreateInput, fallbackRoles []string) (*Site, error) {
	if in.Key == "" || in.Name == "" {
		return nil, errors.New("key + name required")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	id := ids.New()
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO sites(id, key, name, description) VALUES (?,?,?,?)`,
		id, in.Key, in.Name, in.Description); err != nil {
		return nil, err
	}
	roles := in.DefaultRoles
	if len(roles) == 0 {
		roles = fallbackRoles
	}
	for _, key := range roles {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO roles(id, site_id, key, name) VALUES (?,?,?,?)`,
			ids.New(), id, key, key); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return FindByID(ctx, db, id)
}

// UpdateInput carries the patchable fields of a site.
type UpdateInput struct {
	Name        *string
	Description *string
}

// Update patches name/description on a site.
func Update(ctx context.Context, q DBQ, id string, in UpdateInput) (*Site, error) {
	if in.Name != nil {
		if _, err := q.ExecContext(ctx, `UPDATE sites SET name = ? WHERE id = ?`, *in.Name, id); err != nil {
			return nil, err
		}
	}
	if in.Description != nil {
		if _, err := q.ExecContext(ctx, `UPDATE sites SET description = ? WHERE id = ?`, *in.Description, id); err != nil {
			return nil, err
		}
	}
	return FindByID(ctx, q, id)
}

// NonEmpty reports the user, grant, and service-client counts referencing a
// site (FR-13 delete guard). service_clients also blocks delete: the row's FK
// is ON DELETE CASCADE, so a missed check here would silently destroy the bound
// consumer's credentials when the (otherwise empty) site is removed.
type NonEmpty struct {
	UserCount          int `json:"user_count"`
	DeletedUserCount   int `json:"deleted_user_count"`
	GrantCount         int `json:"grant_count"`
	ServiceClientCount int `json:"service_client_count"`
}

// CountReferences returns the counts used to block delete when the site is in use.
func CountReferences(ctx context.Context, q DBQ, siteID string) (NonEmpty, error) {
	var n NonEmpty
	// Count ALL users bound to the site, including soft-deleted ones: SoftDelete
	// leaves users.site_id set, and that FK is ON DELETE RESTRICT, so a deleted
	// single_site user still blocks DELETE FROM sites. Excluding them here would
	// pass the emptiness check only for the delete to fail at the DB with a 500
	// instead of a clean 409-with-counts. DeletedUserCount surfaces the soft-deleted
	// subset separately so the 409 reconciles with GET /admin/users, which hides
	// deleted rows by default — otherwise user_count looks like a phantom.
	if err := q.QueryRowContext(ctx,
		`SELECT COUNT(1),
		        COALESCE(SUM(CASE WHEN status = 'deleted' THEN 1 ELSE 0 END), 0)
		   FROM users WHERE site_id = ?`, siteID).Scan(&n.UserCount, &n.DeletedUserCount); err != nil {
		return n, err
	}
	if err := q.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE r.site_id = ?`, siteID).Scan(&n.GrantCount); err != nil {
		return n, err
	}
	if err := q.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM service_clients WHERE site_id = ?`, siteID).Scan(&n.ServiceClientCount); err != nil {
		return n, err
	}
	return n, nil
}

// Delete removes the site (only when CountReferences shows empty).
func Delete(ctx context.Context, q DBQ, siteID string) error {
	res, err := q.ExecContext(ctx, `DELETE FROM sites WHERE id = ?`, siteID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("site %s not found", siteID)
	}
	return nil
}

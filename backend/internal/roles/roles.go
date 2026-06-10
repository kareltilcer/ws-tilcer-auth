// Package roles handles per-site role CRUD and the user_role grant table.
package roles

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/tilcer/auth/backend/internal/ids"
)

// Role mirrors a row in `roles`.
type Role struct {
	ID        string
	SiteID    string
	Key       string
	Name      string
	CreatedAt time.Time
}

// ErrNotFound is returned when a role lookup misses.
var ErrNotFound = errors.New("role not found")

// DBQ matches *sql.DB and *sql.Tx.
type DBQ interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// FindByID returns the role row.
func FindByID(ctx context.Context, q DBQ, id string) (*Role, error) {
	row := q.QueryRowContext(ctx, `SELECT id, site_id, key, name, created_at FROM roles WHERE id = ?`, id)
	return scanOne(row)
}

// FindByKey resolves (site_id, key) to a Role.
func FindByKey(ctx context.Context, q DBQ, siteID, key string) (*Role, error) {
	row := q.QueryRowContext(ctx, `SELECT id, site_id, key, name, created_at FROM roles WHERE site_id = ? AND key = ?`, siteID, key)
	return scanOne(row)
}

// ListBySite returns the site's roles, ordered by key.
func ListBySite(ctx context.Context, q DBQ, siteID string) ([]Role, error) {
	rows, err := q.QueryContext(ctx, `SELECT id, site_id, key, name, created_at FROM roles WHERE site_id = ? ORDER BY key ASC`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Role
	for rows.Next() {
		var r Role
		var created string
		if err := rows.Scan(&r.ID, &r.SiteID, &r.Key, &r.Name, &created); err != nil {
			return nil, err
		}
		r.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Create adds a role to a site.
func Create(ctx context.Context, q DBQ, siteID, key, name string) (*Role, error) {
	id := ids.New()
	if _, err := q.ExecContext(ctx, `INSERT INTO roles(id, site_id, key, name) VALUES (?,?,?,?)`, id, siteID, key, name); err != nil {
		return nil, err
	}
	return FindByID(ctx, q, id)
}

// Update patches name (and optionally key) on a role.
func Update(ctx context.Context, q DBQ, id, key, name string) (*Role, error) {
	if _, err := q.ExecContext(ctx, `UPDATE roles SET key = ?, name = ? WHERE id = ?`, key, name, id); err != nil {
		return nil, err
	}
	return FindByID(ctx, q, id)
}

// Delete removes a role (cascades to user_roles via FK).
func Delete(ctx context.Context, q DBQ, id string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM roles WHERE id = ?`, id)
	return err
}

// CountGrants returns the number of user_roles rows referencing a role; used by
// the delete guard so we don't silently cascade away every admin grant.
func CountGrants(ctx context.Context, q DBQ, roleID string) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(1) FROM user_roles WHERE role_id = ?`, roleID).Scan(&n)
	return n, err
}

// Grant inserts a (user, role) pair. Idempotent via INSERT OR IGNORE.
func Grant(ctx context.Context, q DBQ, userID, roleID, grantedByUserID string) error {
	var grantedBy any
	if grantedByUserID == "" {
		grantedBy = nil
	} else {
		grantedBy = grantedByUserID
	}
	_, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO user_roles(user_id, role_id, granted_by) VALUES (?,?,?)`,
		userID, roleID, grantedBy)
	return err
}

// Revoke removes a (user, role) pair.
func Revoke(ctx context.Context, q DBQ, userID, roleID string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM user_roles WHERE user_id = ? AND role_id = ?`, userID, roleID)
	return err
}

func scanOne(row *sql.Row) (*Role, error) {
	var r Role
	var created string
	if err := row.Scan(&r.ID, &r.SiteID, &r.Key, &r.Name, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return &r, nil
}

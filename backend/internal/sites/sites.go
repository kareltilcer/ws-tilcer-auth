// Package sites owns the sites domain: lookup by key or id, CRUD, and the
// "is the site empty?" check used when deleting (FR-13).
package sites

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Site mirrors a row in `sites`.
type Site struct {
	ID          string
	Key         string
	Name        string
	Description string
	CreatedAt   time.Time
}

// ErrNotFound is returned when a site lookup misses.
var ErrNotFound = errors.New("site not found")

// FindByKey resolves a slug to a Site, ErrNotFound on miss.
func FindByKey(ctx context.Context, q DBQ, key string) (*Site, error) {
	row := q.QueryRowContext(ctx, `SELECT id, key, name, COALESCE(description,''), created_at FROM sites WHERE key = ?`, key)
	return scanOne(row)
}

// FindByID resolves a uuid to a Site, ErrNotFound on miss.
func FindByID(ctx context.Context, q DBQ, id string) (*Site, error) {
	row := q.QueryRowContext(ctx, `SELECT id, key, name, COALESCE(description,''), created_at FROM sites WHERE id = ?`, id)
	return scanOne(row)
}

// FindByKeyOrID resolves either a slug or a uuid identifier (handy for the
// public auth endpoints that accept "site" as a free string).
func FindByKeyOrID(ctx context.Context, q DBQ, s string) (*Site, error) {
	if site, err := FindByKey(ctx, q, s); err == nil {
		return site, nil
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	return FindByID(ctx, q, s)
}

func scanOne(row *sql.Row) (*Site, error) {
	var s Site
	var created string
	if err := row.Scan(&s.ID, &s.Key, &s.Name, &s.Description, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	s.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return &s, nil
}

// DBQ abstracts *sql.DB and *sql.Tx for queries.
type DBQ interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

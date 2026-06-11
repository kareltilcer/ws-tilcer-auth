// Package serviceclients owns the per-service BE→BE credential model (V2, PRD §3.5).
// Each client has a high-entropy secret bound to exactly one site; the plaintext
// is shown ONCE on create/rotate and only a SHA-256 hash is persisted.
package serviceclients

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// Status values stored in service_clients.status.
const (
	StatusActive   = "active"
	StatusDisabled = "disabled"
)

// ServiceClient mirrors a row in service_clients.
type ServiceClient struct {
	ID         string
	Key        string
	Name       string
	SecretHash string
	SiteID     string
	SiteKey    string // joined from sites.key when available (otherwise empty).
	Status     string
	LastUsedAt sql.NullTime
	CreatedAt  time.Time
}

// Active reports whether the client may authenticate.
func (c *ServiceClient) Active() bool { return c != nil && c.Status == StatusActive }

// ErrNotFound is returned by FindByID / FindBySecretHash on a miss.
var ErrNotFound = errors.New("service client not found")

// ErrDuplicateKey is returned by Create / Seed when the slug collides.
var ErrDuplicateKey = errors.New("service client key already exists")

// DBQ abstracts *sql.DB and *sql.Tx so callers can compose with WithTx.
type DBQ interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

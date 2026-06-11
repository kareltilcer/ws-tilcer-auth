package serviceclients

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/tilcer/auth/backend/internal/db"
	"github.com/tilcer/auth/backend/internal/ids"
)

const baseSelect = `
SELECT sc.id, sc.key, sc.name, sc.secret_hash, sc.site_id,
       COALESCE(s.key, '') AS site_key,
       sc.status, sc.last_used_at, sc.created_at
  FROM service_clients sc
  LEFT JOIN sites s ON s.id = sc.site_id`

// CreateInput is the payload for FR-20 create.
type CreateInput struct {
	Key    string
	Name   string
	SiteID string
}

// Create inserts a new client with a freshly generated secret and returns the
// stored row plus the plaintext (shown once to the operator).
func Create(ctx context.Context, database *sql.DB, in CreateInput) (*ServiceClient, string, error) {
	if in.Key == "" || in.Name == "" || in.SiteID == "" {
		return nil, "", errors.New("key, name, site_id required")
	}
	plain, err := GenerateSecret()
	if err != nil {
		return nil, "", err
	}
	hash := HashSecret(plain)
	id := ids.New()
	_, err = database.ExecContext(ctx,
		`INSERT INTO service_clients(id, key, name, secret_hash, site_id, status) VALUES (?,?,?,?,?, 'active')`,
		id, in.Key, in.Name, hash, in.SiteID)
	if err != nil {
		if db.IsUniqueViolation(err) {
			return nil, "", ErrDuplicateKey
		}
		return nil, "", err
	}
	got, err := FindByID(ctx, database, id)
	if err != nil {
		return nil, "", err
	}
	return got, plain, nil
}

// Seed inserts a pre-determined (key, site, plaintext-secret) tuple — used for
// AUTH_SERVICE_CLIENTS_SEED on first boot. Caller must guarantee the table is
// empty (we still surface ErrDuplicateKey if the slug collides).
func Seed(ctx context.Context, database *sql.DB, key, name, siteID, plainSecret string) (*ServiceClient, error) {
	if key == "" || siteID == "" || plainSecret == "" {
		return nil, errors.New("key, siteID, plainSecret required")
	}
	if name == "" {
		name = key
	}
	id := ids.New()
	_, err := database.ExecContext(ctx,
		`INSERT INTO service_clients(id, key, name, secret_hash, site_id, status) VALUES (?,?,?,?,?, 'active')`,
		id, key, name, HashSecret(plainSecret), siteID)
	if err != nil {
		if db.IsUniqueViolation(err) {
			return nil, ErrDuplicateKey
		}
		return nil, err
	}
	return FindByID(ctx, database, id)
}

// IsEmpty reports whether service_clients has zero rows (for first-run seed guard).
func IsEmpty(ctx context.Context, q DBQ) (bool, error) {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT COUNT(1) FROM service_clients`).Scan(&n); err != nil {
		return false, err
	}
	return n == 0, nil
}

// List returns every client (no plaintext secrets), oldest first.
func List(ctx context.Context, q DBQ) ([]ServiceClient, error) {
	rows, err := q.QueryContext(ctx, baseSelect+` ORDER BY sc.created_at ASC, sc.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ServiceClient, 0)
	for rows.Next() {
		c, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// FindByID resolves a client by primary key.
func FindByID(ctx context.Context, q DBQ, id string) (*ServiceClient, error) {
	row := q.QueryRowContext(ctx, baseSelect+` WHERE sc.id = ?`, id)
	return scanOne(row)
}

// FindBySecretHash resolves a client by the SHA-256 of its presented secret.
// Returns ErrNotFound when no row matches. Disabled clients are returned (status
// included on the model) so the caller can distinguish "wrong secret" from
// "disabled secret" if needed — currently the middleware treats both as 401.
func FindBySecretHash(ctx context.Context, q DBQ, secretHash string) (*ServiceClient, error) {
	row := q.QueryRowContext(ctx, baseSelect+` WHERE sc.secret_hash = ?`, secretHash)
	return scanOne(row)
}

// RotateSecret generates a fresh secret, overwrites secret_hash, and returns the
// plaintext once. The old secret stops working immediately. The existence check
// happens before the CSPRNG call so a stale ID from the admin UI doesn't burn a
// rand.Read syscall for nothing.
func RotateSecret(ctx context.Context, database *sql.DB, id string) (*ServiceClient, string, error) {
	if _, err := FindByID(ctx, database, id); err != nil {
		return nil, "", err
	}
	plain, err := GenerateSecret()
	if err != nil {
		return nil, "", err
	}
	if _, err := database.ExecContext(ctx,
		`UPDATE service_clients SET secret_hash = ? WHERE id = ?`, HashSecret(plain), id); err != nil {
		return nil, "", err
	}
	got, err := FindByID(ctx, database, id)
	if err != nil {
		return nil, "", err
	}
	return got, plain, nil
}

// Delete removes a client. ErrNotFound when the id is unknown.
func Delete(ctx context.Context, q DBQ, id string) error {
	res, err := q.ExecContext(ctx, `DELETE FROM service_clients WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// TouchLastUsed bumps last_used_at to "now" (used by middleware after a successful
// auth). Best-effort: callers fire-and-forget; errors are non-fatal.
func TouchLastUsed(ctx context.Context, q DBQ, id string) error {
	_, err := q.ExecContext(ctx,
		`UPDATE service_clients SET last_used_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?`, id)
	return err
}

// rowScanner abstracts *sql.Row vs *sql.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

func scanOne(row *sql.Row) (*ServiceClient, error) {
	c, err := scanRow(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return c, nil
}

func scanRow(row rowScanner) (*ServiceClient, error) {
	var c ServiceClient
	var lastUsed sql.NullString
	var created string
	if err := row.Scan(&c.ID, &c.Key, &c.Name, &c.SecretHash, &c.SiteID, &c.SiteKey, &c.Status, &lastUsed, &created); err != nil {
		return nil, err
	}
	if lastUsed.Valid {
		if t, err := time.Parse(time.RFC3339Nano, lastUsed.String); err == nil {
			c.LastUsedAt = sql.NullTime{Time: t, Valid: true}
		}
	}
	c.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return &c, nil
}

// ParseSeedSpec parses AUTH_SERVICE_CLIENTS_SEED ("key:site_key:secret[,…]") into
// {key, siteKey, secret} entries, ignoring empty fields. Returns an error on a
// malformed entry so misconfiguration never silently boots without seeding.
func ParseSeedSpec(spec string) ([]SeedEntry, error) {
	out := make([]SeedEntry, 0)
	for _, raw := range strings.Split(spec, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		parts := strings.SplitN(raw, ":", 3)
		if len(parts) != 3 {
			return nil, errors.New("seed entry must be key:site_key:secret")
		}
		k, s, p := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2])
		if k == "" || s == "" || p == "" {
			return nil, errors.New("seed entry has empty field")
		}
		out = append(out, SeedEntry{Key: k, SiteKey: s, Secret: p})
	}
	return out, nil
}

// SeedEntry is one parsed AUTH_SERVICE_CLIENTS_SEED tuple.
type SeedEntry struct {
	Key     string
	SiteKey string
	Secret  string
}

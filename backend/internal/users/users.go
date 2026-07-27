package users

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Type is the user account type enum (mirrors PRD §3.1).
type Type string

const (
	Superuser  Type = "superuser"
	MultiSite  Type = "multi_site"
	SingleSite Type = "single_site"
)

// Status mirrors the schema status column.
type Status string

const (
	StatusPending  Status = "pending_verification"
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
	StatusDeleted  Status = "deleted"
)

// User mirrors a row in `users` (with the columns the handlers care about).
type User struct {
	ID              string
	Email           string
	EmailVerified   bool
	PasswordHash    sql.NullString
	DisplayName     string
	Type            Type
	SiteID          sql.NullString
	SiteKey         sql.NullString
	Status          Status
	TOTPSecretEnc   []byte
	TOTPConfirmedAt sql.NullTime
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

// TOTPEnabled reports whether the user has confirmed TOTP enrollment.
func (u *User) TOTPEnabled() bool { return u.TOTPConfirmedAt.Valid }

// ErrNotFound is returned when no user matches the lookup criteria.
var ErrNotFound = errors.New("user not found")

// DBQ matches *sql.DB and *sql.Tx — handlers pass whichever they have.
type DBQ interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// baseCols always reads site_key via a correlated subquery so callers never
// have to JOIN themselves; for non-single_site rows it's NULL.
const baseCols = `id, email, email_verified, password_hash, display_name, type, site_id, status, totp_secret_enc, totp_confirmed_at, created_at, updated_at, (SELECT key FROM sites WHERE sites.id = users.site_id) AS site_key`

// FindByID returns the row matching id.
func FindByID(ctx context.Context, q DBQ, id string) (*User, error) {
	return scanOne(q.QueryRowContext(ctx, `SELECT `+baseCols+` FROM users WHERE id = ?`, id))
}

// FindGlobalByEmail returns an active superuser/multi_site account by email, or
// ErrNotFound if no global account exists for it.
func FindGlobalByEmail(ctx context.Context, q DBQ, email string) (*User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	return scanOne(q.QueryRowContext(ctx, `
		SELECT `+baseCols+` FROM users
		 WHERE email = ? AND type IN ('multi_site','superuser') AND status <> 'deleted'`, email))
}

// FindSingleByEmail returns the single_site account for (siteID, email).
func FindSingleByEmail(ctx context.Context, q DBQ, siteID, email string) (*User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	return scanOne(q.QueryRowContext(ctx, `
		SELECT `+baseCols+` FROM users
		 WHERE site_id = ? AND email = ? AND type = 'single_site' AND status <> 'deleted'`, siteID, email))
}

// AnyByEmail returns every non-deleted user (any type) carrying the email. Used by
// the promotion conflict check (FR-18) and the cross-type uniqueness guard.
func AnyByEmail(ctx context.Context, q DBQ, email string) ([]User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	rows, err := q.QueryContext(ctx, `SELECT `+baseCols+` FROM users WHERE email = ? AND status <> 'deleted'`, email)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

// Create inserts a row. Uniqueness is enforced inside the caller's tx via
// EnsureNoEmailConflict — this function trusts that check has already passed.
func Create(ctx context.Context, q DBQ, u *User) error {
	if u.ID == "" || u.Email == "" || u.Type == "" || u.Status == "" {
		return errors.New("users.Create: missing required field")
	}
	u.Email = strings.ToLower(strings.TrimSpace(u.Email))
	_, err := q.ExecContext(ctx, `
		INSERT INTO users (id, email, email_verified, password_hash, display_name, type, site_id, status)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Email, boolInt(u.EmailVerified), u.PasswordHash, u.DisplayName, u.Type, u.SiteID, u.Status)
	return err
}

// UpdatePassword sets a new Argon2id hash on a user.
func UpdatePassword(ctx context.Context, q DBQ, userID, hash string) error {
	_, err := q.ExecContext(ctx, `UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`,
		hash, time.Now().UTC().Format(time.RFC3339Nano), userID)
	return err
}

// SetStatus updates the status column.
func SetStatus(ctx context.Context, q DBQ, userID string, status Status) error {
	_, err := q.ExecContext(ctx, `UPDATE users SET status = ?, updated_at = ? WHERE id = ?`,
		status, time.Now().UTC().Format(time.RFC3339Nano), userID)
	return err
}

// SetEmailVerified flips email_verified and (when status was pending) flips to active.
func SetEmailVerified(ctx context.Context, q DBQ, userID string) error {
	_, err := q.ExecContext(ctx, `
		UPDATE users
		   SET email_verified = 1,
		       status = CASE WHEN status = 'pending_verification' THEN 'active' ELSE status END,
		       updated_at = ?
		 WHERE id = ?`,
		time.Now().UTC().Format(time.RFC3339Nano), userID)
	return err
}

// UpdateProfile changes display_name (and optionally email, which re-triggers
// verification — the caller is responsible for the side effects).
func UpdateProfile(ctx context.Context, q DBQ, userID, displayName, email string) error {
	if email == "" {
		_, err := q.ExecContext(ctx, `UPDATE users SET display_name = ?, updated_at = ? WHERE id = ?`,
			displayName, time.Now().UTC().Format(time.RFC3339Nano), userID)
		return err
	}
	_, err := q.ExecContext(ctx, `UPDATE users SET display_name = ?, email = ?, email_verified = 0, updated_at = ? WHERE id = ?`,
		displayName, strings.ToLower(strings.TrimSpace(email)),
		time.Now().UTC().Format(time.RFC3339Nano), userID)
	return err
}

// SetTOTP stores an encrypted TOTP secret and marks the user as enrolled-but-not-confirmed.
func SetTOTP(ctx context.Context, q DBQ, userID string, secretEnc []byte) error {
	_, err := q.ExecContext(ctx, `UPDATE users SET totp_secret_enc = ?, totp_confirmed_at = NULL, updated_at = ? WHERE id = ?`,
		secretEnc, time.Now().UTC().Format(time.RFC3339Nano), userID)
	return err
}

// ConfirmTOTP marks confirmation time after the first successful 6-digit code.
func ConfirmTOTP(ctx context.Context, q DBQ, userID string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := q.ExecContext(ctx, `UPDATE users SET totp_confirmed_at = ?, updated_at = ? WHERE id = ?`, now, now, userID)
	return err
}

// ClearTOTP removes the encrypted secret + confirmation (used by /me/totp/disable).
func ClearTOTP(ctx context.Context, q DBQ, userID string) error {
	_, err := q.ExecContext(ctx, `UPDATE users SET totp_secret_enc = NULL, totp_confirmed_at = NULL, updated_at = ? WHERE id = ?`,
		time.Now().UTC().Format(time.RFC3339Nano), userID)
	return err
}

// ErrSuperuserFloor is returned by EnsureSuperuserFloor when an operation would
// leave zero active superusers — PRD §3.3 invariant.
var ErrSuperuserFloor = errors.New("at least one active superuser is required")

// CountActiveSuperusers returns the count of superusers in active status.
// Excludes pending/disabled/deleted rows so the floor reflects who can actually
// reach /admin/*.
func CountActiveSuperusers(ctx context.Context, q DBQ) (int, error) {
	var n int
	err := q.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM users WHERE type = 'superuser' AND status = 'active'`).Scan(&n)
	return n, err
}

// EnsureSuperuserFloor blocks an operation that would leave the system without
// any active superuser. Pass the userID being modified and what its post-op
// status would be (active vs anything else). Safe to call inside a tx — the
// SELECT sees the same snapshot as subsequent writes inside the tx.
func EnsureSuperuserFloor(ctx context.Context, q DBQ, modifyUserID string, willStillBeActiveSuperuser bool) error {
	if willStillBeActiveSuperuser {
		return nil
	}
	var n int
	if err := q.QueryRowContext(ctx, `
		SELECT COUNT(1) FROM users
		 WHERE type = 'superuser' AND status = 'active' AND id <> ?`,
		modifyUserID).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrSuperuserFloor
	}
	return nil
}

// SetType implements promotion/demotion (FR-18). The caller has already verified
// the conflict-check passes and clears site_id appropriately.
func SetType(ctx context.Context, q DBQ, userID string, newType Type, newSiteID *string) error {
	var site any
	if newSiteID != nil {
		site = *newSiteID
	} else {
		site = nil
	}
	_, err := q.ExecContext(ctx, `UPDATE users SET type = ?, site_id = ?, updated_at = ? WHERE id = ?`,
		newType, site, time.Now().UTC().Format(time.RFC3339Nano), userID)
	return err
}

// SoftDelete sets status=deleted (PRD §FR-12; D9 default). It stashes the status
// the account held immediately before deletion into status_before_delete so
// Restore can return it to exactly that status — a disabled account must not come
// back active. The `status <> 'deleted'` guard makes a repeated delete a no-op
// instead of clobbering the stashed value with 'deleted'.
func SoftDelete(ctx context.Context, q DBQ, userID string) error {
	_, err := q.ExecContext(ctx, `
		UPDATE users
		   SET status_before_delete = status,
		       status = 'deleted',
		       updated_at = ?
		 WHERE id = ? AND status <> 'deleted'`,
		time.Now().UTC().Format(time.RFC3339Nano), userID)
	return err
}

// Restore reverses a SoftDelete (PRD §FR-12). It returns the account to the status
// it held immediately before deletion, captured by SoftDelete in
// status_before_delete: a disabled account comes back disabled, an active one
// active, an unverified invite pending_verification. Rows soft-deleted before that
// column existed carry NULL and fall back to the verified→active /
// unverified→pending_verification heuristic. The caller MUST run
// EnsureNoEmailConflict in the same tx first, since the email may have been re-used
// by another live account since deletion.
func Restore(ctx context.Context, q DBQ, userID string, emailVerified bool) error {
	status := StatusActive
	if !emailVerified {
		status = StatusPending
	}
	var prior sql.NullString
	if err := q.QueryRowContext(ctx,
		`SELECT status_before_delete FROM users WHERE id = ?`, userID).Scan(&prior); err != nil {
		return err
	}
	if prior.Valid {
		// Only trust a genuine pre-deletion status; a stray 'deleted' (or anything
		// unexpected) leaves the heuristic in place rather than restoring to deleted.
		switch Status(prior.String) {
		case StatusActive, StatusDisabled, StatusPending:
			status = Status(prior.String)
		}
	}
	_, err := q.ExecContext(ctx,
		`UPDATE users SET status = ?, status_before_delete = NULL, updated_at = ? WHERE id = ?`,
		status, time.Now().UTC().Format(time.RFC3339Nano), userID)
	return err
}

// HardDelete fully removes the row.
func HardDelete(ctx context.Context, q DBQ, userID string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, userID)
	return err
}

// fillTimestamps parses the TEXT timestamp columns into u's time.Time fields.
// modernc.org/sqlite returns TEXT as a Go string, so we cannot scan directly into
// sql.NullTime / time.Time and must round-trip via a string holder.
func fillTimestamps(u *User, confirmed sql.NullString, created, updated string) {
	if confirmed.Valid {
		t, _ := time.Parse(time.RFC3339Nano, confirmed.String)
		u.TOTPConfirmedAt = sql.NullTime{Time: t, Valid: true}
	}
	u.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	u.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
}

func scanOne(row *sql.Row) (*User, error) {
	var u User
	var confirmed sql.NullString
	var created, updated string
	if err := row.Scan(&u.ID, &u.Email, &u.EmailVerified, &u.PasswordHash, &u.DisplayName, &u.Type, &u.SiteID, &u.Status, &u.TOTPSecretEnc, &confirmed, &created, &updated, &u.SiteKey); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	fillTimestamps(&u, confirmed, created, updated)
	return &u, nil
}

func scan(rows *sql.Rows) (*User, error) {
	var u User
	var confirmed sql.NullString
	var created, updated string
	if err := rows.Scan(&u.ID, &u.Email, &u.EmailVerified, &u.PasswordHash, &u.DisplayName, &u.Type, &u.SiteID, &u.Status, &u.TOTPSecretEnc, &confirmed, &created, &updated, &u.SiteKey); err != nil {
		return nil, err
	}
	fillTimestamps(&u, confirmed, created, updated)
	return &u, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

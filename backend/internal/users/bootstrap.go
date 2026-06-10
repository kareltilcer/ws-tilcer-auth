// Package users owns the users domain — creation, lookup, the cross-type uniqueness
// rules from PRD §3.2, and the bootstrap-superuser seed run at startup.
package users

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/tilcer/auth/backend/internal/auth/password"
	"github.com/tilcer/auth/backend/internal/ids"
)

// BootstrapConfig carries the env-driven seed for the very first superuser.
type BootstrapConfig struct {
	Email    string
	Password string // optional; if empty the user is created in pending_verification with no password (must use invite/reset)
}

// EnsureBootstrapSuperuser inserts the env-seeded superuser ONLY when the users
// table is empty. Idempotent across restarts and Litestream restores.
func EnsureBootstrapSuperuser(ctx context.Context, db *sql.DB, hasher *password.Hasher, cfg BootstrapConfig) error {
	if cfg.Email == "" {
		return errors.New("bootstrap: AUTH_BOOTSTRAP_EMAIL is required")
	}
	email := strings.ToLower(strings.TrimSpace(cfg.Email))

	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return fmt.Errorf("count users: %w", err)
	}
	if count > 0 {
		return nil
	}

	var pwHash sql.NullString
	if cfg.Password != "" {
		if len(cfg.Password) < 12 {
			return errors.New("bootstrap: AUTH_BOOTSTRAP_PASSWORD must be at least 12 characters")
		}
		h, err := hasher.Encode(cfg.Password)
		if err != nil {
			return fmt.Errorf("bootstrap: hash password: %w", err)
		}
		pwHash = sql.NullString{String: h, Valid: true}
	}

	id := ids.New()
	displayName := "Bootstrap superuser"
	status := "active"
	if !pwHash.Valid {
		// No password supplied → user must complete via invite/reset.
		status = "pending_verification"
	}
	_, err := db.ExecContext(ctx, `
		INSERT INTO users (id, email, email_verified, password_hash, display_name, type, site_id, status)
		VALUES (?, ?, 1, ?, ?, 'superuser', NULL, ?)
	`, id, email, pwHash, displayName, status)
	if err != nil {
		return fmt.Errorf("insert bootstrap superuser: %w", err)
	}
	return nil
}

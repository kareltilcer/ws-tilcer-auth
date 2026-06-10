package db

import (
	"context"
	"database/sql"
	"fmt"
)

// WithTx runs fn inside a transaction. The tx is rolled back on error or panic,
// committed otherwise. Callers should treat any error from fn as fatal for the tx.
func WithTx(ctx context.Context, db *sql.DB, fn func(*sql.Tx) error) (err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback()
			return
		}
		err = tx.Commit()
	}()
	if err = fn(tx); err != nil {
		return err
	}
	return nil
}

// IsUniqueViolation reports whether err is a SQLite unique-constraint violation.
// Useful when a partial unique index conclusively answers a uniqueness question
// the app-level check might race on.
func IsUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	// modernc.org/sqlite surfaces extended result codes in the error string.
	// SQLITE_CONSTRAINT_UNIQUE = 2067; SQLITE_CONSTRAINT_PRIMARYKEY = 1555.
	s := err.Error()
	return contains(s, "constraint failed: UNIQUE") ||
		contains(s, "UNIQUE constraint failed") ||
		contains(s, "(2067)") || contains(s, "(1555)")
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && indexOf(s, sub) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// PingCtx pings the DB with the provided context (for readiness probes).
func PingCtx(ctx context.Context, db *sql.DB) error {
	return db.PingContext(ctx)
}

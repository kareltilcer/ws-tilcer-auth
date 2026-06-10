// Package mfachallenge issues and validates short-lived single-use login challenges
// that bridge `POST /login` and `POST /login/mfa` for TOTP-enabled accounts (FR-5).
package mfachallenge

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/tilcer/auth/backend/internal/ids"
)

// MaxAttempts is the per-challenge cap from PRD §8: a single mfa_token may be
// re-submitted up to MaxAttempts times. Reaching the cap burns the challenge.
const MaxAttempts = 5

// ErrInvalid is returned when the challenge token is unknown, expired, or has
// already been consumed (either by success or by exhausting MaxAttempts).
var ErrInvalid = errors.New("challenge invalid")

// ErrConsumed is returned by Consume when the challenge was already marked
// consumed by a concurrent request — used by the handler to detect a lost race.
var ErrConsumed = errors.New("challenge already consumed")

// Store persists challenges keyed by sha256 of the plain token.
type Store struct {
	db  *sql.DB
	ttl time.Duration
}

// New returns a Store with the configured challenge TTL (~5 min).
func New(db *sql.DB, ttl time.Duration) *Store { return &Store{db: db, ttl: ttl} }

// TTL exposes the configured challenge TTL (used by handlers setting cookie Max-Age).
func (s *Store) TTL() time.Duration { return s.ttl }

// Issue creates a new challenge for (user, site) and returns (id, plain).
func (s *Store) Issue(ctx context.Context, userID, siteID string) (string, string, error) {
	tok, err := rand32()
	if err != nil {
		return "", "", err
	}
	id := ids.New()
	exp := time.Now().UTC().Add(s.ttl).Format(time.RFC3339Nano)
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO mfa_challenges(id, user_id, site_id, token_hash, expires_at)
		VALUES (?, ?, ?, ?, ?)`,
		id, userID, siteID, hashHex(tok), exp)
	if err != nil {
		return "", "", err
	}
	return id, tok, nil
}

// Resolved is what Resolve returns: the unconsumed challenge row.
type Resolved struct {
	ID     string
	UserID string
	SiteID string
}

// Resolve looks up an unconsumed, unexpired challenge by plain token. It does
// NOT consume the row — the caller verifies the code first and then either
// Consume()s on success or RegisterFailure()s on a wrong code. ErrInvalid covers
// unknown / expired / already-consumed in one bucket so handlers can't probe.
func (s *Store) Resolve(ctx context.Context, plain string) (*Resolved, error) {
	if plain == "" {
		return nil, ErrInvalid
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	row := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, site_id
		  FROM mfa_challenges
		 WHERE token_hash = ?
		   AND consumed_at IS NULL
		   AND expires_at > ?`,
		hashHex(plain), now)
	r := &Resolved{}
	if err := row.Scan(&r.ID, &r.UserID, &r.SiteID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrInvalid
		}
		return nil, err
	}
	return r, nil
}

// Consume atomically marks the challenge consumed. Returns ErrConsumed when a
// concurrent request beat us to it (the WHERE clause filters consumed_at IS NULL).
func (s *Store) Consume(ctx context.Context, id string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	res, err := s.db.ExecContext(ctx,
		`UPDATE mfa_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL`,
		now, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrConsumed
	}
	return nil
}

// RegisterFailure increments the attempt counter on a wrong code. When the new
// count reaches MaxAttempts the challenge is also burned (consumed_at = now) so
// further submissions hit ErrInvalid. Returns the new count and whether the
// challenge is now burned. Single round-trip via UPDATE ... RETURNING.
func (s *Store) RegisterFailure(ctx context.Context, id string) (int, bool, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	var attempts int
	var consumed sql.NullString
	err := s.db.QueryRowContext(ctx, `
		UPDATE mfa_challenges
		   SET attempts = attempts + 1,
		       consumed_at = CASE WHEN attempts + 1 >= ? THEN ? ELSE consumed_at END
		 WHERE id = ? AND consumed_at IS NULL
		RETURNING attempts, consumed_at`,
		MaxAttempts, now, id).Scan(&attempts, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		// Already consumed/expired between Resolve and RegisterFailure.
		return MaxAttempts, true, nil
	}
	if err != nil {
		return 0, false, err
	}
	return attempts, consumed.Valid, nil
}

func rand32() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

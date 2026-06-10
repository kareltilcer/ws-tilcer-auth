// Package session manages long-term server-side sessions. The cookie value is a
// 256-bit random token; only its SHA-256 hash is persisted (PRD §8). TTL is a
// 90-day sliding window: every successful refresh extends expires_at.
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/tilcer/auth/backend/internal/ids"
)

// CookieName is the HttpOnly session cookie that every browser carries.
const CookieName = "session"

// Session is the in-memory view of a row in `sessions`.
type Session struct {
	ID         string
	UserID     string
	LastSiteID sql.NullString
	UserAgent  string
	IP         string
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
	RevokedAt  sql.NullTime
}

// Store persists sessions and looks them up by cookie token.
type Store struct {
	db  *sql.DB
	ttl time.Duration
}

// New returns a Store with the given sliding TTL.
func New(db *sql.DB, ttl time.Duration) *Store { return &Store{db: db, ttl: ttl} }

// TTL exposes the configured sliding TTL (used by handlers setting Max-Age).
func (s *Store) TTL() time.Duration { return s.ttl }

// Create inserts a new session and returns (id, plain token).
// The plain token is the cookie value; only its hash is stored.
func (s *Store) Create(ctx context.Context, userID, userAgent, ip, lastSiteID string) (string, string, error) {
	tok, err := randomToken()
	if err != nil {
		return "", "", err
	}
	id := ids.New()
	now := time.Now().UTC()
	exp := now.Add(s.ttl)
	var siteParam any
	if lastSiteID == "" {
		siteParam = nil
	} else {
		siteParam = lastSiteID
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO sessions(id,user_id,token_hash,last_site_id,user_agent,ip,created_at,last_seen_at,expires_at)
		VALUES (?,?,?,?,?,?,?,?,?)`,
		id, userID, hash(tok), siteParam, userAgent, ip,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), exp.Format(time.RFC3339Nano),
	)
	if err != nil {
		return "", "", fmt.Errorf("insert session: %w", err)
	}
	return id, tok, nil
}

// LookupActive resolves a cookie value to its active session, sliding the expiry.
// Returns (nil, nil) for unknown tokens; an error only for I/O failures.
func (s *Store) LookupActive(ctx context.Context, tok string) (*Session, error) {
	if tok == "" {
		return nil, nil
	}
	row := s.db.QueryRowContext(ctx, `
		SELECT id, user_id, last_site_id, user_agent, ip, created_at, last_seen_at, expires_at, revoked_at
		  FROM sessions WHERE token_hash = ?`, hash(tok))

	var sess Session
	var created, lastSeen, expires string
	var revoked sql.NullString
	if err := row.Scan(&sess.ID, &sess.UserID, &sess.LastSiteID, &sess.UserAgent, &sess.IP, &created, &lastSeen, &expires, &revoked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	sess.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	sess.LastSeenAt, _ = time.Parse(time.RFC3339Nano, lastSeen)
	sess.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expires)
	if revoked.Valid {
		t, _ := time.Parse(time.RFC3339Nano, revoked.String)
		sess.RevokedAt = sql.NullTime{Time: t, Valid: true}
		return nil, nil
	}
	if time.Now().UTC().After(sess.ExpiresAt) {
		return nil, nil
	}
	return &sess, nil
}

// Touch slides the expiry on a session row and updates last_site_id when a
// non-empty value is supplied. Refuses to extend rows that are already revoked
// or past their previous expiry, so an attacker who captured an expired cookie
// cannot resurrect it by tickling /token/refresh just after expiry.
func (s *Store) Touch(ctx context.Context, sessionID, lastSiteID string) error {
	now := time.Now().UTC()
	exp := now.Add(s.ttl)
	if lastSiteID == "" {
		_, err := s.db.ExecContext(ctx, `
			UPDATE sessions SET last_seen_at = ?, expires_at = ?
			 WHERE id = ? AND revoked_at IS NULL AND expires_at > ?`,
			now.Format(time.RFC3339Nano), exp.Format(time.RFC3339Nano), sessionID, now.Format(time.RFC3339Nano),
		)
		return err
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions SET last_seen_at = ?, expires_at = ?, last_site_id = ?
		 WHERE id = ? AND revoked_at IS NULL AND expires_at > ?`,
		now.Format(time.RFC3339Nano), exp.Format(time.RFC3339Nano), lastSiteID, sessionID, now.Format(time.RFC3339Nano),
	)
	return err
}

// ErrRotateRaced is returned by Rotate when the old session was already revoked
// (typically by a concurrent /token/refresh — replay-detection signal).
var ErrRotateRaced = errors.New("session: rotation lost a race; old token already revoked")

// Rotate revokes oldID and inserts a fresh session for the same user in a
// single transaction. Returns (newID, plain). The old session's token_hash is
// invalidated atomically with the new row being created — so a leaked cookie
// stops working the moment the legitimate user refreshes (PRD §5), and a
// concurrent attacker who tries to refresh the same old token will hit
// ErrRotateRaced because the WHERE revoked_at IS NULL filter fails.
//
// The new session inherits user_agent / ip from the request-time inputs (so
// the row continues to reflect where requests are coming from) and starts a
// fresh sliding TTL window.
func (s *Store) Rotate(ctx context.Context, oldID, userID, userAgent, ip, lastSiteID string) (newID, plain string, err error) {
	tok, err := randomToken()
	if err != nil {
		return "", "", err
	}
	newID = ids.New()
	now := time.Now().UTC()
	exp := now.Add(s.ttl)
	var siteParam any
	if lastSiteID != "" {
		siteParam = lastSiteID
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	// Named returns let the defer see the final `err` regardless of how callers
	// wrap or re-assign it on return paths below — a future edit that returns
	// `fmt.Errorf(...)` without leaving the named `err` set still triggers
	// rollback because Go writes the wrapped value into `err` before the defer
	// fires.
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	res, err := tx.ExecContext(ctx, `
		UPDATE sessions SET revoked_at = ?
		 WHERE id = ? AND revoked_at IS NULL`,
		now.Format(time.RFC3339Nano), oldID)
	if err != nil {
		return "", "", err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return "", "", err
	}
	if n == 0 {
		err = ErrRotateRaced
		return "", "", err
	}
	if _, err = tx.ExecContext(ctx, `
		INSERT INTO sessions(id, user_id, token_hash, last_site_id, user_agent, ip, created_at, last_seen_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		newID, userID, hash(tok), siteParam, userAgent, ip,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), exp.Format(time.RFC3339Nano),
	); err != nil {
		err = fmt.Errorf("insert new session: %w", err)
		return "", "", err
	}
	if err = tx.Commit(); err != nil {
		return "", "", err
	}
	return newID, tok, nil
}

// Revoke marks a single session revoked.
func (s *Store) Revoke(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE id = ?`,
		time.Now().UTC().Format(time.RFC3339Nano), sessionID)
	return err
}

// RevokeAll marks every session for a user revoked (used by password reset).
func (s *Store) RevokeAll(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`,
		time.Now().UTC().Format(time.RFC3339Nano), userID)
	return err
}

// List returns the user's active (not revoked, not expired) sessions, newest first.
func (s *Store) List(ctx context.Context, userID string) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, user_id, last_site_id, user_agent, ip, created_at, last_seen_at, expires_at, revoked_at
		  FROM sessions
		 WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
		 ORDER BY last_seen_at DESC`,
		userID, time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		var sess Session
		var created, lastSeen, expires string
		var revoked sql.NullString
		if err := rows.Scan(&sess.ID, &sess.UserID, &sess.LastSiteID, &sess.UserAgent, &sess.IP, &created, &lastSeen, &expires, &revoked); err != nil {
			return nil, err
		}
		sess.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		sess.LastSeenAt, _ = time.Parse(time.RFC3339Nano, lastSeen)
		sess.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expires)
		out = append(out, sess)
	}
	return out, rows.Err()
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hash(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

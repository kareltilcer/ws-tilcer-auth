package users

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/tilcer/auth/backend/internal/ids"
)

// ErrTokenInvalid is returned by ConsumeEmailToken when the token is unknown,
// expired, or has already been consumed. Callers branch 4xx vs 5xx on this
// sentinel instead of string-matching error messages.
var ErrTokenInvalid = errors.New("email token invalid, expired, or already consumed")

// EmailTokenKind enumerates email_tokens.kind values.
type EmailTokenKind string

const (
	KindVerify EmailTokenKind = "verify"
	KindReset  EmailTokenKind = "reset"
	KindInvite EmailTokenKind = "invite"
)

// IssueEmailToken creates a fresh token row for user/kind, returns (id, plain).
// Only the SHA-256 hash is persisted. The plain string goes into the email link.
func IssueEmailToken(ctx context.Context, q DBQ, userID string, kind EmailTokenKind, ttl time.Duration) (string, string, error) {
	tok, err := randURLSafe(32)
	if err != nil {
		return "", "", err
	}
	id := ids.New()
	exp := time.Now().UTC().Add(ttl).Format(time.RFC3339Nano)
	_, err = q.ExecContext(ctx, `
		INSERT INTO email_tokens(id, user_id, kind, token_hash, expires_at)
		VALUES (?, ?, ?, ?, ?)`,
		id, userID, kind, hashHex(tok), exp)
	if err != nil {
		return "", "", err
	}
	return id, tok, nil
}

// ConsumeEmailToken atomically validates a plain token for kind and marks it
// consumed. Returns the user_id on success, or ErrTokenInvalid if no matching
// unconsumed/unexpired row exists. Race-safe and single-round-trip via
// UPDATE ... RETURNING — the WHERE predicate is mutually exclusive across
// concurrent attempts, and the RETURNING clause hands back the winning row's
// user_id without a follow-up SELECT.
func ConsumeEmailToken(ctx context.Context, q DBQ, kind EmailTokenKind, plain string) (string, error) {
	plain = strings.TrimSpace(plain)
	if plain == "" {
		return "", ErrTokenInvalid
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	var userID string
	err := q.QueryRowContext(ctx, `
		UPDATE email_tokens
		   SET consumed_at = ?
		 WHERE token_hash = ?
		   AND kind = ?
		   AND consumed_at IS NULL
		   AND expires_at > ?
		RETURNING user_id`,
		now, hashHex(plain), kind, now).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrTokenInvalid
	}
	if err != nil {
		return "", err
	}
	return userID, nil
}

func randURLSafe(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

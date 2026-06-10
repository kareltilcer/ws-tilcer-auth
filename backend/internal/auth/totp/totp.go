// Package totp wraps github.com/pquerna/otp/totp + AES-GCM secret encryption +
// hashed backup codes. The plaintext secret is never persisted; we round-trip via
// EncryptSecret/DecryptSecret using AUTH_TOTP_ENC_KEY.
package totp

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/tilcer/auth/backend/internal/ids"
)

// Enroll produces a fresh base32-encoded TOTP secret + provisioning URI.
func Enroll(issuer, accountName string) (secret, uri string, err error) {
	k, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: accountName,
		Period:      30,
		SecretSize:  20,
	})
	if err != nil {
		return "", "", err
	}
	return k.Secret(), k.URL(), nil
}

// Verify checks a 6-digit TOTP code (±1 step).
func Verify(secret, code string) bool {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false
	}
	ok, err := totp.ValidateCustom(code, secret, time.Now(), totp.ValidateOpts{
		Period: 30,
		Skew:   1,
		Digits: 6,
	})
	if err != nil {
		return false
	}
	return ok
}

// EncryptSecret seals the base32 secret with AES-GCM using a 32-byte key.
func EncryptSecret(secret string, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("totp enc key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, []byte(secret), nil)
	out := make([]byte, 0, len(nonce)+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

// DecryptSecret reverses EncryptSecret.
func DecryptSecret(enc, key []byte) (string, error) {
	if len(key) != 32 {
		return "", errors.New("totp enc key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(enc) < gcm.NonceSize() {
		return "", errors.New("ciphertext too short")
	}
	nonce, ct := enc[:gcm.NonceSize()], enc[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("gcm open: %w", err)
	}
	return string(pt), nil
}

// IssueBackupCodes generates n random codes, stores their hashes for the user,
// and returns the plaintext set (shown to the user exactly once).
func IssueBackupCodes(ctx context.Context, db *sql.DB, userID string, n int) ([]string, error) {
	if n <= 0 {
		n = 10
	}
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		code := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
		if _, err := db.ExecContext(ctx,
			`INSERT INTO backup_codes(id,user_id,code_hash) VALUES (?,?,?)`,
			ids.New(), userID, hashHex(code)); err != nil {
			return nil, err
		}
		out = append(out, code)
	}
	return out, nil
}

// ClearBackupCodes deletes every backup code for the user (used on disable / reset).
func ClearBackupCodes(ctx context.Context, db *sql.DB, userID string) error {
	_, err := db.ExecContext(ctx, `DELETE FROM backup_codes WHERE user_id = ?`, userID)
	return err
}

// ErrBackupNotFound signals no matching code (so callers can distinguish from I/O errors).
var ErrBackupNotFound = errors.New("backup code not found")

// ConsumeBackupCode atomically finds and marks an unused matching code as used.
// A single conditional UPDATE avoids the TOCTOU race between a SELECT and a
// separate UPDATE that two concurrent requests could both win. Returns true on
// success; ErrBackupNotFound when no matching unused code exists.
func ConsumeBackupCode(ctx context.Context, db *sql.DB, userID, plain string) (bool, error) {
	plain = strings.ToLower(strings.TrimSpace(plain))
	if plain == "" {
		return false, ErrBackupNotFound
	}
	res, err := db.ExecContext(ctx,
		`UPDATE backup_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
		time.Now().UTC().Format(time.RFC3339Nano), userID, hashHex(plain))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 0 {
		return false, ErrBackupNotFound
	}
	return true, nil
}

func hashHex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// HashCode returns the storage hash of a backup code. Exposed so callers that
// want to look up a code without atomically consuming it (e.g. the MFA verify
// path that defers the consume until after the challenge is consumed) can
// match the column we persist.
func HashCode(plain string) string {
	plain = strings.ToLower(strings.TrimSpace(plain))
	return hashHex(plain)
}

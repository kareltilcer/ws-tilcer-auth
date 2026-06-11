package serviceclients

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// GenerateSecret returns a fresh 32-byte random secret encoded as URL-safe base64
// without padding (~43 chars). The plaintext is shown ONCE to the operator.
func GenerateSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// HashSecret returns the lowercase hex SHA-256 of plain. The hash is what we
// store and index in service_clients.secret_hash. The cleartext only ever leaves
// memory through the create/rotate response.
func HashSecret(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

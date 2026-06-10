// Package password hashes and verifies user passwords using Argon2id with parameters
// drawn from config. The encoded form is the standard PHC string so we can detect
// when stored hashes were produced with stale parameters and trigger a transparent
// rehash on next successful login.
package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	saltLen = 16
	keyLen  = 32
)

// Params controls the Argon2id cost. Defaults come from config (PRD §8).
type Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
}

// Hasher binds a Params instance for repeated use.
type Hasher struct {
	P Params
}

// New returns a Hasher with the given parameters.
func New(p Params) *Hasher { return &Hasher{P: p} }

// Encode hashes pw and returns the PHC-formatted string.
func (h *Hasher) Encode(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("salt rand: %w", err)
	}
	key := argon2.IDKey([]byte(pw), salt, h.P.Time, h.P.MemoryKiB, h.P.Threads, keyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		h.P.MemoryKiB, h.P.Time, h.P.Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// Verify checks pw against an encoded PHC string. needsRehash is true when the stored
// params differ from the hasher's current params, signaling that a rehash on next
// login would upgrade the user's hash to current cost.
func (h *Hasher) Verify(pw, encoded string) (ok bool, needsRehash bool, err error) {
	p, salt, key, err := decode(encoded)
	if err != nil {
		return false, false, err
	}
	got := argon2.IDKey([]byte(pw), salt, p.Time, p.MemoryKiB, p.Threads, uint32(len(key)))
	if subtle.ConstantTimeCompare(got, key) != 1 {
		return false, false, nil
	}
	if p != h.P {
		needsRehash = true
	}
	return true, needsRehash, nil
}

// VerifyDummy runs Argon2id once over a known dummy hash to keep wall-clock parity
// with a real verify for unknown-email lookups (PRD §8 "no enumeration").
func (h *Hasher) VerifyDummy() {
	// We don't care about the result; this exists purely for timing parity.
	_, _, _ = h.Verify("dummy-password-not-real", dummyEncoded(h.P))
}

func decode(encoded string) (Params, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return Params{}, nil, nil, errors.New("not an argon2id phc string")
	}
	if parts[2] != "v=19" {
		return Params{}, nil, nil, errors.New("unsupported argon2 version")
	}
	var p Params
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.MemoryKiB, &p.Time, &p.Threads); err != nil {
		return Params{}, nil, nil, fmt.Errorf("argon2 params: %w", err)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return Params{}, nil, nil, fmt.Errorf("salt b64: %w", err)
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return Params{}, nil, nil, fmt.Errorf("key b64: %w", err)
	}
	return p, salt, key, nil
}

// dummyEncoded returns a fixed argon2id PHC string with given params. The "hash"
// is a constant; verify with any password will fail but spend the same compute as a
// real verify.
func dummyEncoded(p Params) string {
	return fmt.Sprintf(
		"$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		p.MemoryKiB, p.Time, p.Threads,
		// 16-byte zero salt + 32-byte zero key, both base64 raw-std encoded.
		base64.RawStdEncoding.EncodeToString(make([]byte, saltLen)),
		base64.RawStdEncoding.EncodeToString(make([]byte, keyLen)),
	)
}

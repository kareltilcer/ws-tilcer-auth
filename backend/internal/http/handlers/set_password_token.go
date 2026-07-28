package handlers

import (
	"context"
	"database/sql"

	"github.com/tilcer/auth/backend/internal/db"
	"github.com/tilcer/auth/backend/internal/users"
)

// setPasswordFromToken is the shared tail of the two token-gated "set a password"
// flows: accept-invite and reset-confirm. In one transaction it consumes an email
// token of the given kind, hashes newPassword and stores it, then runs finalStep —
// the flow-specific step (verify+activate for invite, revoke-all-sessions for
// reset). It returns the affected user id (empty when the tx failed).
//
// Ordering is a security invariant, not a style choice: the Argon2id Encode runs
// only AFTER ConsumeEmailToken succeeds. If it ran first, an unauthenticated
// attacker could submit bogus tokens and force ~100–250 ms of hashing per request
// — a cheap DoS amplifier against a per-IP budget sized for cheap requests. Keep
// Encode below the consume, and keep both flows going through here so the ordering
// lives in exactly one place.
//
// finalStep runs inside the same tx: if it errors, the whole thing rolls back and
// the token is not consumed, so the link stays usable until it expires.
func (h *Deps) setPasswordFromToken(
	ctx context.Context,
	kind users.EmailTokenKind,
	token, newPassword string,
	finalStep func(tx *sql.Tx, uid string) error,
) (string, error) {
	var userID string
	err := db.WithTx(ctx, h.DB, func(tx *sql.Tx) error {
		uid, err := users.ConsumeEmailToken(ctx, tx, kind, token)
		if err != nil {
			return err
		}
		hash, err := h.Hasher.Encode(newPassword)
		if err != nil {
			return err
		}
		if err := users.UpdatePassword(ctx, tx, uid, hash); err != nil {
			return err
		}
		if err := finalStep(tx, uid); err != nil {
			return err
		}
		userID = uid
		return nil
	})
	return userID, err
}

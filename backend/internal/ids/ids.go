// Package ids generates UUIDv7 strings used as primary keys throughout the schema.
// UUIDv7 is sortable by time-of-creation, making it a natural opaque pagination
// cursor (PRD §6 list endpoints).
package ids

import (
	"fmt"

	"github.com/gofrs/uuid/v5"
)

// New returns a fresh UUIDv7 as a canonical-hyphenated string.
func New() string {
	u, err := uuid.NewV7()
	if err != nil {
		// uuid.NewV7 only fails on rand-source failure, which is fatal everywhere else.
		panic(fmt.Errorf("uuidv7: %w", err))
	}
	return u.String()
}

// Valid reports whether s parses as any UUID variant (used to validate path params).
func Valid(s string) bool {
	_, err := uuid.FromString(s)
	return err == nil
}

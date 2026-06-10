// Package audit appends rows to the audit_log table for admin actions.
package audit

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/tilcer/auth/backend/internal/ids"
)

// Log appends one row. Errors are silently swallowed by the caller (audit writes
// must never block user-facing operations); we still return them for the rare
// case a caller wants to react.
func Log(ctx context.Context, db *sql.DB, actorUserID, action, target string, meta map[string]any) error {
	metaJSON := "{}"
	if len(meta) > 0 {
		if b, err := json.Marshal(meta); err == nil {
			metaJSON = string(b)
		}
	}
	var actor any
	if actorUserID == "" {
		actor = nil
	} else {
		actor = actorUserID
	}
	_, err := db.ExecContext(ctx, `INSERT INTO audit_log(id, actor_user_id, action, target, meta) VALUES (?,?,?,?,?)`,
		ids.New(), actor, action, target, metaJSON)
	return err
}

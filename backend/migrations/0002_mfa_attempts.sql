-- +goose Up
-- +goose StatementBegin
ALTER TABLE mfa_challenges ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
-- SQLite cannot DROP COLUMN before 3.35; the no-op down here matches our
-- forward-only migration policy (HANDOFF: rollbacks are best-effort).
-- +goose StatementEnd

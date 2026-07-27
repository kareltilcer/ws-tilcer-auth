-- +goose Up
-- +goose StatementBegin

-- status_before_delete remembers the status an account held immediately before a
-- soft-delete, so Restore (PRD §FR-12) can return it to exactly that status rather
-- than guessing from email_verified alone. Without this, a verified-but-disabled
-- account round-tripped through delete → restore came back 'active', silently
-- re-enabling login for an account an admin had intentionally disabled.
--
-- Nullable: it is only meaningful while status = 'deleted'. SoftDelete sets it,
-- Restore consumes it and clears it back to NULL. Rows soft-deleted before this
-- column existed have NULL and fall back to the verified→active heuristic.
ALTER TABLE users
    ADD COLUMN status_before_delete TEXT
        CHECK (status_before_delete IS NULL
               OR status_before_delete IN ('pending_verification','active','disabled'));

-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
ALTER TABLE users DROP COLUMN status_before_delete;
-- +goose StatementEnd

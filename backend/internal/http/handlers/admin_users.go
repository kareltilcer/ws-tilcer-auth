package handlers

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/tilcer/auth/backend/internal/audit"
	authjwt "github.com/tilcer/auth/backend/internal/auth/jwt"
	"github.com/tilcer/auth/backend/internal/db"
	authmw "github.com/tilcer/auth/backend/internal/http/middleware"
	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/ids"
	"github.com/tilcer/auth/backend/internal/mail"
	"github.com/tilcer/auth/backend/internal/roles"
	"github.com/tilcer/auth/backend/internal/sites"
	"github.com/tilcer/auth/backend/internal/users"
)

// AdminListUsers implements GET /admin/users (FR-12) with cursor pagination.
func (h *Deps) AdminListUsers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := parseLimit(q.Get("limit"))
	cursor := q.Get("cursor")
	typeFilter := q.Get("type")
	statusFilter := q.Get("status")
	siteFilter := q.Get("site")
	prefix := normEmail(q.Get("q"))

	sb := strings.Builder{}
	sb.WriteString(`SELECT id, email, email_verified, password_hash, display_name, type, site_id, status, totp_secret_enc, totp_confirmed_at, created_at, updated_at, (SELECT key FROM sites WHERE sites.id = users.site_id) AS site_key FROM users WHERE 1=1`)
	args := []any{}
	if typeFilter != "" {
		sb.WriteString(` AND type = ?`)
		args = append(args, typeFilter)
	}
	// Soft-deleted users are hidden by default, but an admin can list them with
	// an explicit ?status=deleted so they can restore or re-provision (FR-12).
	if statusFilter != "" {
		sb.WriteString(` AND status = ?`)
		args = append(args, statusFilter)
	} else {
		sb.WriteString(` AND status <> 'deleted'`)
	}
	if siteFilter != "" {
		s, err := sites.FindByKeyOrID(r.Context(), h.DB, siteFilter)
		if err != nil {
			respond.NotFound(w, "unknown site")
			return
		}
		// Bound single_site to the site, OR has a grant on the site.
		sb.WriteString(` AND (site_id = ? OR id IN (SELECT user_id FROM user_roles ur JOIN roles ro ON ro.id = ur.role_id WHERE ro.site_id = ?))`)
		args = append(args, s.ID, s.ID)
	}
	if prefix != "" {
		// Escape SQLite LIKE metacharacters in the user-supplied prefix so a
		// search like q=alice_admin doesn't silently match aliceXadmin via the
		// `_` single-char wildcard (and q=% doesn't match every user).
		escaped := likeEscape(prefix)
		sb.WriteString(` AND email LIKE ? ESCAPE '\'`)
		args = append(args, escaped+"%")
	}
	if cursor != "" {
		sb.WriteString(` AND id > ?`)
		args = append(args, cursor)
	}
	sb.WriteString(` ORDER BY id ASC LIMIT ?`)
	args = append(args, limit+1)

	rows, err := h.DB.QueryContext(r.Context(), sb.String(), args...)
	if err != nil {
		respond.Internal(w, "list query")
		return
	}
	defer rows.Close()

	// Read up to limit+1 rows so we can detect "there's another page". The
	// (limit+1)th row, if present, becomes the next cursor — it is NOT
	// included in this page, and the next page filter `id > cursor` (strict)
	// resumes correctly because cursor is the next-page's first item's id minus
	// one row of overhang.
	items := make([]publicUser, 0, limit+1)
	for rows.Next() {
		u := users.User{}
		var confirmed sql.NullString
		var created, updated string
		if err := rows.Scan(&u.ID, &u.Email, &u.EmailVerified, &u.PasswordHash, &u.DisplayName, &u.Type, &u.SiteID, &u.Status, &u.TOTPSecretEnc, &confirmed, &created, &updated, &u.SiteKey); err != nil {
			respond.Internal(w, "scan")
			return
		}
		if confirmed.Valid {
			t, _ := time.Parse(time.RFC3339Nano, confirmed.String)
			u.TOTPConfirmedAt = sql.NullTime{Time: t, Valid: true}
		}
		u.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		u.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		items = append(items, toPublic(&u))
	}
	var nextCursor *string
	if len(items) > limit {
		// Use the LAST included item's id as the cursor; the next page filter
		// `id > cursor` then begins with the row we just trimmed.
		cursorID := items[limit-1].ID
		nextCursor = &cursorID
		items = items[:limit]
	}
	respond.WriteJSON(w, http.StatusOK, map[string]any{
		"items":       items,
		"next_cursor": nextCursor,
	})
}

type adminCreateUserReq struct {
	Email       string           `json:"email"`
	DisplayName string           `json:"display_name"`
	Type        string           `json:"type"`
	SiteID      string           `json:"site_id,omitempty"`
	Password    string           `json:"password,omitempty"`
	SendInvite  *bool            `json:"send_invite,omitempty"`
	Grants      []grantRequestIn `json:"grants,omitempty"`
}

type grantRequestIn struct {
	RoleID  string `json:"role_id,omitempty"`
	SiteKey string `json:"site_key,omitempty"`
	RoleKey string `json:"role_key,omitempty"`
}

// AdminCreateUser implements POST /admin/users (FR-12). Either set a temp password
// or send an invite (defaults to invite — D5).
func (h *Deps) AdminCreateUser(w http.ResponseWriter, r *http.Request) {
	actor := authmw.ClaimsFromCtx(r.Context())
	var req adminCreateUserReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	req.Email = normEmail(req.Email)
	if req.Email == "" || req.DisplayName == "" || req.Type == "" {
		respond.Validation(w, "email, display_name, type required")
		return
	}
	t := users.Type(req.Type)
	if t != users.Superuser && t != users.MultiSite && t != users.SingleSite {
		respond.Validation(w, "invalid type")
		return
	}
	var siteID, siteKey string
	if t == users.SingleSite {
		if req.SiteID == "" {
			respond.Validation(w, "site_id required for single_site")
			return
		}
		s, err := sites.FindByKeyOrID(r.Context(), h.DB, req.SiteID)
		if err != nil {
			respond.NotFound(w, "unknown site")
			return
		}
		siteID = s.ID
		siteKey = s.Key
	}

	var passwordHash sql.NullString
	if req.Password != "" {
		if len(req.Password) < 12 {
			respond.Validation(w, "password must be at least 12 characters")
			return
		}
		hash, err := h.Hasher.Encode(req.Password)
		if err != nil {
			respond.Internal(w, "hash")
			return
		}
		passwordHash = sql.NullString{String: hash, Valid: true}
	}

	var created *users.User
	txErr := db.WithTx(r.Context(), h.DB, func(tx *sql.Tx) error {
		if err := users.EnsureNoEmailConflict(r.Context(), tx, req.Email, t, siteID, ""); err != nil {
			return err
		}
		u := &users.User{
			ID:            ids.New(),
			Email:         req.Email,
			EmailVerified: passwordHash.Valid, // temp-password creates an immediately usable account
			DisplayName:   req.DisplayName,
			Type:          t,
			Status:        users.StatusActive,
			PasswordHash:  passwordHash,
		}
		if t == users.SingleSite {
			u.SiteID = sql.NullString{String: siteID, Valid: true}
		}
		if !passwordHash.Valid {
			u.Status = users.StatusPending
			u.EmailVerified = false
		}
		if err := users.Create(r.Context(), tx, u); err != nil {
			return err
		}
		for _, g := range req.Grants {
			role, err := h.resolveRole(r, tx, g)
			if err != nil {
				return err
			}
			if u.Type == users.SingleSite && u.SiteID.Valid && role.SiteID != u.SiteID.String {
				return errors.New("single_site grant must target the user's bound site")
			}
			if err := roles.Grant(r.Context(), tx, u.ID, role.ID, claimSubject(actor)); err != nil {
				return err
			}
		}
		created = u
		return nil
	})
	if txErr != nil {
		if users.IsConflict(txErr) {
			respond.Conflict(w, "email already in use")
			return
		}
		respond.Validation(w, txErr.Error())
		return
	}

	// Default to invite when no password supplied (D5).
	sendInvite := req.SendInvite == nil || *req.SendInvite
	invited := false
	if !passwordHash.Valid && sendInvite {
		// Detached from the request context: the account is already committed, so
		// the invite token must still be issued if the client disconnects.
		_, plain, err := users.IssueEmailToken(context.Background(), h.DB, created.ID, users.KindInvite, 72*time.Hour)
		if err != nil {
			h.Logger.Error("invite token issue failed",
				slog.String("user_id", created.ID),
				slog.String("err", err.Error()),
			)
		} else {
			invited = true
			go h.sendInvite(created.Email, plain, siteKey)
		}
	}

	full, err := users.FindByID(r.Context(), h.DB, created.ID)
	if err != nil {
		respond.Internal(w, "read after create")
		return
	}
	grants, _ := users.AllGrants(r.Context(), h.DB, created.ID)
	_ = audit.Log(r.Context(), h.DB, claimSubject(actor), "user.create", created.ID, map[string]any{
		"type": string(created.Type), "invited": invited,
	})
	respond.WriteJSON(w, http.StatusCreated, struct {
		publicUser
		Roles map[string][]string `json:"roles"`
	}{toPublic(full), grants})
}

// resolveRole turns a GrantRequest (either role_id or site_key + role_key) into a Role.
func (h *Deps) resolveRole(r *http.Request, q roles.DBQ, g grantRequestIn) (*roles.Role, error) {
	if g.RoleID != "" {
		return roles.FindByID(r.Context(), q, g.RoleID)
	}
	if g.SiteKey == "" || g.RoleKey == "" {
		return nil, errors.New("role_id or (site_key, role_key) required")
	}
	site, err := sites.FindByKey(r.Context(), txQuery{q}, g.SiteKey)
	if err != nil {
		return nil, err
	}
	return roles.FindByKey(r.Context(), q, site.ID, g.RoleKey)
}

// txQuery adapts roles.DBQ to sites.DBQ (same shape).
type txQuery struct{ q roles.DBQ }

func (t txQuery) QueryRowContext(ctx context.Context, qry string, args ...any) *sql.Row {
	return t.q.QueryRowContext(ctx, qry, args...)
}
func (t txQuery) QueryContext(ctx context.Context, qry string, args ...any) (*sql.Rows, error) {
	return t.q.QueryContext(ctx, qry, args...)
}
func (t txQuery) ExecContext(ctx context.Context, qry string, args ...any) (sql.Result, error) {
	return t.q.ExecContext(ctx, qry, args...)
}

// AdminGetUser implements GET /admin/users/{id} (FR-12).
func (h *Deps) AdminGetUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	u, err := users.FindByID(r.Context(), h.DB, id)
	if err != nil {
		respond.NotFound(w, "user not found")
		return
	}
	grants, _ := users.AllGrants(r.Context(), h.DB, id)
	respond.WriteJSON(w, http.StatusOK, struct {
		publicUser
		Roles map[string][]string `json:"roles"`
	}{toPublic(u), grants})
}

type adminPatchUserReq struct {
	DisplayName *string `json:"display_name,omitempty"`
	Status      *string `json:"status,omitempty"`
}

// AdminPatchUser implements PATCH /admin/users/{id} (FR-12).
func (h *Deps) AdminPatchUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var req adminPatchUserReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	u, err := users.FindByID(r.Context(), h.DB, id)
	if err != nil {
		respond.NotFound(w, "user not found")
		return
	}
	if req.DisplayName != nil {
		if err := users.UpdateProfile(r.Context(), h.DB, id, *req.DisplayName, ""); err != nil {
			respond.Internal(w, "update")
			return
		}
	}
	if req.Status != nil {
		s := users.Status(*req.Status)
		if s != users.StatusActive && s != users.StatusDisabled && s != users.StatusPending {
			respond.Validation(w, "invalid status")
			return
		}
		// A soft-deleted account may only be brought back via
		// POST /admin/users/{id}/restore, which rechecks §3.2 email uniqueness
		// in the same tx. Flipping status here would resurrect the row without
		// that recheck, letting two live accounts share an email (the exact
		// invariant AdminRestoreUser exists to protect).
		if u.Status == users.StatusDeleted {
			respond.Conflict(w, "restore a deleted user via POST /admin/users/{id}/restore")
			return
		}
		// PRD §3.3: disabling / un-activating an active superuser requires
		// another active superuser to exist. Floor check and status write run
		// in one tx so two concurrent admins can't each see the other still
		// active and both commit (leaving zero active superusers).
		needFloor := u.Type == users.Superuser && u.Status == users.StatusActive && s != users.StatusActive
		txErr := db.WithTx(r.Context(), h.DB, func(tx *sql.Tx) error {
			if needFloor {
				if err := users.EnsureSuperuserFloor(r.Context(), tx, id, false); err != nil {
					return err
				}
			}
			return users.SetStatus(r.Context(), tx, id, s)
		})
		if txErr != nil {
			if errors.Is(txErr, users.ErrSuperuserFloor) {
				respond.WriteError(w, http.StatusConflict, "superuser_floor", "at least one active superuser must remain")
				return
			}
			respond.Internal(w, "update status")
			return
		}
		if s == users.StatusDisabled {
			_ = h.Sessions.RevokeAll(r.Context(), id)
		}
		actor := authmw.ClaimsFromCtx(r.Context())
		_ = audit.Log(r.Context(), h.DB, claimSubject(actor), "user.status_change", id, map[string]any{
			"from": string(u.Status), "to": string(s),
		})
	}
	full, err := users.FindByID(r.Context(), h.DB, id)
	if err != nil {
		respond.Internal(w, "read after update")
		return
	}
	respond.WriteJSON(w, http.StatusOK, toPublic(full))
}

// AdminDeleteUser implements DELETE /admin/users/{id} (FR-12). Soft by default.
func (h *Deps) AdminDeleteUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	hard, _ := strconv.ParseBool(r.URL.Query().Get("hard"))
	u, err := users.FindByID(r.Context(), h.DB, id)
	if err != nil {
		respond.NotFound(w, "user not found")
		return
	}
	// PRD §3.3 floor check + delete in one tx so two concurrent deletes can't
	// each see the other superuser active and both proceed.
	needFloor := u.Type == users.Superuser && u.Status == users.StatusActive
	txErr := db.WithTx(r.Context(), h.DB, func(tx *sql.Tx) error {
		if needFloor {
			if err := users.EnsureSuperuserFloor(r.Context(), tx, id, false); err != nil {
				return err
			}
		}
		if hard {
			return users.HardDelete(r.Context(), tx, id)
		}
		return users.SoftDelete(r.Context(), tx, id)
	})
	if txErr != nil {
		if errors.Is(txErr, users.ErrSuperuserFloor) {
			respond.WriteError(w, http.StatusConflict, "superuser_floor", "at least one active superuser must remain")
			return
		}
		respond.Internal(w, "delete")
		return
	}
	_ = h.Sessions.RevokeAll(r.Context(), id)
	actor := authmw.ClaimsFromCtx(r.Context())
	_ = audit.Log(r.Context(), h.DB, claimSubject(actor), "user.delete", id, map[string]any{"hard": hard})
	w.WriteHeader(http.StatusNoContent)
}

// AdminRestoreUser implements POST /admin/users/{id}/restore (FR-12). It reverses
// a soft-delete: a verified account comes back active, an unverified one comes
// back pending_verification. The email-conflict check runs in the same tx as the
// status write so a restore can't resurrect an account whose email another live
// account has since claimed — that returns 409 with the same code as create.
func (h *Deps) AdminRestoreUser(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	u, err := users.FindByID(r.Context(), h.DB, id)
	if err != nil {
		respond.NotFound(w, "user not found")
		return
	}
	if u.Status != users.StatusDeleted {
		respond.Validation(w, "user is not deleted")
		return
	}
	var siteID string
	if u.SiteID.Valid {
		siteID = u.SiteID.String
	}
	txErr := db.WithTx(r.Context(), h.DB, func(tx *sql.Tx) error {
		if err := users.EnsureNoEmailConflict(r.Context(), tx, u.Email, u.Type, siteID, u.ID); err != nil {
			return err
		}
		return users.Restore(r.Context(), tx, u.ID, u.EmailVerified)
	})
	if txErr != nil {
		if users.IsConflict(txErr) {
			respond.Conflict(w, "email already in use by another account")
			return
		}
		respond.Internal(w, "restore")
		return
	}
	actor := authmw.ClaimsFromCtx(r.Context())
	_ = audit.Log(r.Context(), h.DB, claimSubject(actor), "user.restore", id, nil)

	full, err := users.FindByID(r.Context(), h.DB, id)
	if err != nil {
		respond.Internal(w, "read after restore")
		return
	}
	grants, _ := users.AllGrants(r.Context(), h.DB, id)
	respond.WriteJSON(w, http.StatusOK, struct {
		publicUser
		Roles map[string][]string `json:"roles"`
	}{toPublic(full), grants})
}

// sendInvite emails the invite link. siteKey is threaded through for single_site
// invitees: login is site-scoped and a single_site user has no way to learn their
// internal site key otherwise, so without it they could set a password but never
// log in. Empty for multi_site/superuser (no bound site), who pick a site at login.
func (h *Deps) sendInvite(to, plain, siteKey string) {
	link := h.buildEmailLink("/invite", plain, siteKey)
	_ = h.Mailer.Send(context.Background(), mail.Message{
		To:      to,
		Subject: "You've been invited",
		Text:    "An admin invited you. Set your password here:\n\n" + link + "\n\nThis link expires in 72 hours.",
	})
}

// claimSubject returns the actor's user id from JWT claims (empty when nil).
func claimSubject(c *authjwt.Claims) string {
	if c == nil {
		return ""
	}
	return c.Subject
}

func parseLimit(s string) int {
	if s == "" {
		return 25
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return 25
	}
	if n > 100 {
		return 100
	}
	return n
}

// _ helps gofmt notice strings is imported (it's used in admin_users.go body).
var _ = strings.TrimSpace

package handlers

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"time"

	"github.com/tilcer/auth/backend/internal/http/respond"

	"github.com/tilcer/auth/backend/internal/db"
	"github.com/tilcer/auth/backend/internal/ids"
	"github.com/tilcer/auth/backend/internal/mail"
	"github.com/tilcer/auth/backend/internal/sites"
	"github.com/tilcer/auth/backend/internal/users"
)

type signupReq struct {
	Site        string `json:"site"`
	Email       string `json:"email"`
	Password    string `json:"password"`
	DisplayName string `json:"display_name"`
}

// Signup implements POST /signup (FR-1). Always creates a single_site account in
// pending_verification. Email uniqueness is enforced cross-type inside the tx.
func (h *Deps) Signup(w http.ResponseWriter, r *http.Request) {
	var req signupReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	req.Email = normEmail(req.Email)
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	if req.Email == "" || req.Password == "" || req.Site == "" || req.DisplayName == "" {
		respond.Validation(w, "site, email, password, display_name are required")
		return
	}
	if len(req.Password) < 12 {
		respond.Validation(w, "password must be at least 12 characters")
		return
	}

	site, err := sites.FindByKeyOrID(r.Context(), h.DB, req.Site)
	if err != nil {
		respond.NotFound(w, "unknown site")
		return
	}

	pwHash, err := h.Hasher.Encode(req.Password)
	if err != nil {
		respond.Internal(w, "hash failure")
		return
	}

	var created *users.User
	var tokenPlain string
	txErr := db.WithTx(r.Context(), h.DB, func(tx *sql.Tx) error {
		if err := users.EnsureNoEmailConflict(r.Context(), tx, req.Email, users.SingleSite, site.ID, ""); err != nil {
			return err
		}
		u := &users.User{
			ID:           ids.New(),
			Email:        req.Email,
			DisplayName:  req.DisplayName,
			Type:         users.SingleSite,
			SiteID:       sql.NullString{String: site.ID, Valid: true},
			Status:       users.StatusPending,
			PasswordHash: sql.NullString{String: pwHash, Valid: true},
		}
		if err := users.Create(r.Context(), tx, u); err != nil {
			return err
		}
		created = u
		// Issue the verification token inside the same transaction so a failure
		// rolls back the user row — no orphaned pending_verification users.
		_, plain, err := users.IssueEmailToken(r.Context(), tx, created.ID, users.KindVerify, 24*time.Hour)
		if err != nil {
			return err
		}
		tokenPlain = plain
		return nil
	})
	if txErr != nil {
		if users.IsConflict(txErr) {
			respond.Conflict(w, "email already in use")
			return
		}
		respond.Internal(w, "insert failed")
		return
	}

	go h.sendVerification(req.Email, tokenPlain, site.Key)

	// Re-read to capture created/updated timestamps assigned by the DB.
	full, _ := users.FindByID(r.Context(), h.DB, created.ID)
	if full != nil {
		respond.WriteJSON(w, http.StatusCreated, toPublic(full))
		return
	}
	respond.WriteJSON(w, http.StatusCreated, toPublic(created))
}

func (h *Deps) sendVerification(to, plain, siteKey string) {
	link := h.Cfg.BaseURL + "/verify-email?token=" + plain + "&site=" + siteKey
	_ = h.Mailer.Send(context.Background(), mail.Message{
		To:      to,
		Subject: "Verify your email",
		Text:    "Welcome — please verify your email by clicking:\n\n" + link + "\n\nThe link expires in 24 hours.",
	})
}

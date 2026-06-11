package handlers

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/tilcer/auth/backend/internal/http/respond"
	"github.com/tilcer/auth/backend/internal/serviceclients"
	"github.com/tilcer/auth/backend/internal/sites"
)

type serviceClientDTO struct {
	ID         string  `json:"id"`
	Key        string  `json:"key"`
	Name       string  `json:"name"`
	SiteID     string  `json:"site_id"`
	SiteKey    string  `json:"site_key,omitempty"`
	Status     string  `json:"status"`
	LastUsedAt *string `json:"last_used_at"`
	CreatedAt  string  `json:"created_at"`
}

type serviceClientWithSecretDTO struct {
	serviceClientDTO
	Secret string `json:"secret"`
}

func toServiceClientDTO(c *serviceclients.ServiceClient) serviceClientDTO {
	var lastUsed *string
	if c.LastUsedAt.Valid {
		s := c.LastUsedAt.Time.Format(time.RFC3339Nano)
		lastUsed = &s
	}
	return serviceClientDTO{
		ID:         c.ID,
		Key:        c.Key,
		Name:       c.Name,
		SiteID:     c.SiteID,
		SiteKey:    c.SiteKey,
		Status:     c.Status,
		LastUsedAt: lastUsed,
		CreatedAt:  c.CreatedAt.Format(time.RFC3339Nano),
	}
}

// AdminListServiceClients implements GET /admin/service-clients (FR-20).
func (h *Deps) AdminListServiceClients(w http.ResponseWriter, r *http.Request) {
	list, err := serviceclients.List(r.Context(), h.DB)
	if err != nil {
		respond.Internal(w, "list service clients")
		return
	}
	out := make([]serviceClientDTO, 0, len(list))
	for i := range list {
		out = append(out, toServiceClientDTO(&list[i]))
	}
	respond.WriteJSON(w, http.StatusOK, out)
}

type serviceClientCreateReq struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	// SiteID is the canonical UUID binding. SiteKey is accepted as an
	// alternative so operators using the same site keys as in
	// AUTH_SERVICE_CLIENTS_SEED (e.g. `fin`) don't have to look up UUIDs
	// out-of-band. Exactly one of the two must be set.
	SiteID  string `json:"site_id,omitempty"`
	SiteKey string `json:"site_key,omitempty"`
}

// AdminCreateServiceClient implements POST /admin/service-clients (FR-20). The
// generated plaintext secret is returned ONCE and never persisted (only its hash
// goes to the DB). The site is validated up front — by id or key — so callers
// get a 404 for an unknown site rather than an opaque FK violation.
func (h *Deps) AdminCreateServiceClient(w http.ResponseWriter, r *http.Request) {
	var req serviceClientCreateReq
	if err := decodeJSON(r, &req); err != nil {
		respond.BadRequest(w, "invalid json")
		return
	}
	if req.Key == "" || req.Name == "" {
		respond.Validation(w, "key and name required")
		return
	}
	if (req.SiteID == "") == (req.SiteKey == "") {
		respond.Validation(w, "exactly one of site_id or site_key required")
		return
	}
	siteID := req.SiteID
	if siteID == "" {
		site, err := sites.FindByKey(r.Context(), h.DB, req.SiteKey)
		if err != nil {
			respond.NotFound(w, "unknown site")
			return
		}
		siteID = site.ID
	} else if _, err := sites.FindByID(r.Context(), h.DB, siteID); err != nil {
		respond.NotFound(w, "unknown site")
		return
	}
	client, plain, err := serviceclients.Create(r.Context(), h.DB, serviceclients.CreateInput{
		Key:    req.Key,
		Name:   req.Name,
		SiteID: siteID,
	})
	if err != nil {
		if errors.Is(err, serviceclients.ErrDuplicateKey) {
			respond.Conflict(w, "service client key already exists")
			return
		}
		respond.Internal(w, "create service client")
		return
	}
	respond.WriteJSON(w, http.StatusCreated, serviceClientWithSecretDTO{
		serviceClientDTO: toServiceClientDTO(client),
		Secret:           plain,
	})
}

// AdminDeleteServiceClient implements DELETE /admin/service-clients/{id} (FR-20).
// Revocation is immediate — the old secret stops working as soon as the row goes.
func (h *Deps) AdminDeleteServiceClient(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if err := serviceclients.Delete(r.Context(), h.DB, id); err != nil {
		if errors.Is(err, serviceclients.ErrNotFound) {
			respond.NotFound(w, "service client not found")
			return
		}
		respond.Internal(w, "delete service client")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// AdminRotateServiceClient implements POST /admin/service-clients/{id}/rotate
// (FR-20). A fresh secret is generated and stored (the old one is invalid as
// soon as the UPDATE commits); the new plaintext is returned once.
func (h *Deps) AdminRotateServiceClient(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	client, plain, err := serviceclients.RotateSecret(r.Context(), h.DB, id)
	if err != nil {
		if errors.Is(err, serviceclients.ErrNotFound) {
			respond.NotFound(w, "service client not found")
			return
		}
		respond.Internal(w, "rotate service client")
		return
	}
	respond.WriteJSON(w, http.StatusOK, serviceClientWithSecretDTO{
		serviceClientDTO: toServiceClientDTO(client),
		Secret:           plain,
	})
}

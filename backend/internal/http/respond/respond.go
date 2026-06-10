// Package respond holds the shared {error, detail} renderer that every handler
// uses so responses match the OpenAPI `Error` schema. It is its own package so
// both internal/http (the router) and internal/http/handlers can depend on it
// without creating a cycle.
package respond

import (
	"encoding/json"
	"net/http"
)

// ErrorBody mirrors components.schemas.Error in openapi.yaml.
type ErrorBody struct {
	Error  string `json:"error"`
	Detail string `json:"detail,omitempty"`
}

// WriteJSON writes body as JSON with the given status code.
func WriteJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	if body == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(body)
}

// WriteError renders an OpenAPI-shaped error response.
func WriteError(w http.ResponseWriter, code int, errCode, detail string) {
	WriteJSON(w, code, ErrorBody{Error: errCode, Detail: detail})
}

// Convenience wrappers for the most common codes.
func BadRequest(w http.ResponseWriter, detail string) {
	WriteError(w, http.StatusBadRequest, "bad_request", detail)
}
func Unauthorized(w http.ResponseWriter, detail string) {
	WriteError(w, http.StatusUnauthorized, "unauthorized", detail)
}
func Forbidden(w http.ResponseWriter, detail string) {
	WriteError(w, http.StatusForbidden, "forbidden", detail)
}
func NotFound(w http.ResponseWriter, detail string) {
	WriteError(w, http.StatusNotFound, "not_found", detail)
}
func Conflict(w http.ResponseWriter, detail string) {
	WriteError(w, http.StatusConflict, "conflict", detail)
}
func Validation(w http.ResponseWriter, detail string) {
	WriteError(w, http.StatusUnprocessableEntity, "validation_failed", detail)
}
func Internal(w http.ResponseWriter, detail string) {
	WriteError(w, http.StatusInternalServerError, "internal", detail)
}

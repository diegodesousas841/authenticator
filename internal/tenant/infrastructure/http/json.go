package http

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/diegodesousas841/authenticator/internal/tenant/application"
	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

// maxBodyBytes limita o corpo das requisições, que são sempre pequenas.
const maxBodyBytes = 64 << 10

var (
	errMalformedJSON       = errors.New("corpo da requisição precisa ser um objeto JSON válido, só com os campos esperados")
	errMalformedPagination = fmt.Errorf("limit precisa ser inteiro: %w", application.ErrInvalidPagination)
)

type createTenantRequest struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type renameTenantRequest struct {
	Name string `json:"name"`
}

type tenantResponse struct {
	ID        string    `json:"id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// listTenantsResponse omite next na última página.
type listTenantsResponse struct {
	Tenants []tenantResponse `json:"tenants"`
	Next    string           `json:"next,omitempty"`
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func toTenantResponse(t application.TenantOutput) tenantResponse {
	return tenantResponse{
		ID: t.ID, Slug: t.Slug, Name: t.Name, Status: t.Status, CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt,
	}
}

// errorStatuses liga cada erro conhecido ao status e ao código da resposta.
// Um erro novo é uma linha nova aqui.
var errorStatuses = []struct {
	err    error
	status int
	code   string
}{
	{errMalformedJSON, http.StatusBadRequest, "invalid_json"},
	{domain.ErrInvalidSlug, http.StatusBadRequest, "invalid_slug"},
	{domain.ErrInvalidName, http.StatusBadRequest, "invalid_name"},
	{application.ErrInvalidPagination, http.StatusBadRequest, "invalid_pagination"},
	{application.ErrSlugTaken, http.StatusConflict, "slug_taken"},
	{application.ErrTenantNotFound, http.StatusNotFound, "tenant_not_found"},
	{application.ErrTenantConflict, http.StatusConflict, "tenant_conflict"},
	// Um ID malformado na URL nunca identificou um tenant.
	{domain.ErrInvalidID, http.StatusNotFound, "tenant_not_found"},
}

// decodeJSON lê exatamente um objeto JSON com os campos de dst.
func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%w: %w", errMalformedJSON, err)
	}
	if dec.More() {
		return errMalformedJSON
	}
	return nil
}

// writeError responde o erro com o status do seu tipo. Um erro desconhecido
// vira 500 com mensagem genérica, e o detalhe vai só para o log.
func (h *Handlers) writeError(w http.ResponseWriter, r *http.Request, err error) {
	for _, known := range errorStatuses {
		if errors.Is(err, known.err) {
			h.writeJSON(w, r, known.status, errorResponse{Error: known.code, Message: err.Error()})
			return
		}
	}
	h.logger.ErrorContext(r.Context(), "erro interno na API de tenants", "erro", err, "rota", r.URL.Path)
	h.writeJSON(w, r, http.StatusInternalServerError, errorResponse{Error: "internal_error", Message: "erro interno"})
}

func (h *Handlers) writeJSON(w http.ResponseWriter, r *http.Request, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.logger.WarnContext(r.Context(), "escrevendo resposta", "erro", err)
	}
}

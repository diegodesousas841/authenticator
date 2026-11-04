package http

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

// maxBodyBytes limita o corpo das requisições, que são sempre pequenas.
const maxBodyBytes = 64 << 10

var (
	errMalformedJSON       = errors.New("corpo da requisição precisa ser um objeto JSON válido, só com os campos esperados")
	errMalformedPagination = fmt.Errorf("limit precisa ser inteiro: %w", application.ErrInvalidPagination)
)

type createClientRequest struct {
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	GrantTypes   []string `json:"grant_types"`
	RedirectURIs []string `json:"redirect_uris"`
}

// clientResponse não tem segredos nem hashes. O id é o client_id do OAuth.
type clientResponse struct {
	ID           string    `json:"id"`
	TenantID     string    `json:"tenant_id"`
	Name         string    `json:"name"`
	Type         string    `json:"type"`
	GrantTypes   []string  `json:"grant_types"`
	RedirectURIs []string  `json:"redirect_uris"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// withSecretResponse é o client com o segredo em texto, que só sai na
// resposta que o gerou. Um client do tipo public não tem o campo.
type withSecretResponse struct {
	clientResponse
	Secret string `json:"client_secret,omitempty"`
}

// listClientsResponse omite next na última página.
type listClientsResponse struct {
	Clients []clientResponse `json:"clients"`
	Next    string           `json:"next,omitempty"`
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func toClientResponse(c application.ClientOutput) clientResponse {
	return clientResponse{
		ID: c.ID, TenantID: c.TenantID, Name: c.Name, Type: c.Type,
		GrantTypes: c.GrantTypes, RedirectURIs: c.RedirectURIs, CreatedAt: c.CreatedAt, UpdatedAt: c.UpdatedAt,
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
	{domain.ErrInvalidName, http.StatusBadRequest, "invalid_name"},
	{domain.ErrInvalidClientType, http.StatusBadRequest, "invalid_client_type"},
	{domain.ErrInvalidGrantTypes, http.StatusBadRequest, "invalid_grant_types"},
	{domain.ErrInvalidRedirectURI, http.StatusBadRequest, "invalid_redirect_uri"},
	{domain.ErrInvalidSettings, http.StatusBadRequest, "invalid_client_settings"},
	{application.ErrInvalidPagination, http.StatusBadRequest, "invalid_pagination"},
	{application.ErrTenantNotFound, http.StatusNotFound, "tenant_not_found"},
	{application.ErrClientNotFound, http.StatusNotFound, "client_not_found"},
	// IDs malformados na URL nunca identificaram um tenant ou um client.
	{domain.ErrInvalidTenantID, http.StatusNotFound, "tenant_not_found"},
	{domain.ErrInvalidClientID, http.StatusNotFound, "client_not_found"},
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
	h.logger.ErrorContext(r.Context(), "erro interno na API de clients", "erro", err, "rota", r.URL.Path)
	h.writeJSON(w, r, http.StatusInternalServerError, errorResponse{Error: "internal_error", Message: "erro interno"})
}

func (h *Handlers) writeJSON(w http.ResponseWriter, r *http.Request, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.logger.WarnContext(r.Context(), "escrevendo resposta", "erro", err)
	}
}

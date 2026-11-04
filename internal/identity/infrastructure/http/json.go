package http

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/identity/domain"
)

// maxBodyBytes limita o corpo das requisições, que são sempre pequenas.
const maxBodyBytes = 64 << 10

var (
	errMalformedJSON       = errors.New("corpo da requisição precisa ser um objeto JSON válido, só com os campos esperados")
	errMalformedPagination = fmt.Errorf("limit precisa ser inteiro: %w", application.ErrInvalidPagination)
)

type registerUserRequest struct {
	Email    string `json:"email"`
	Name     string `json:"name"`
	Password string `json:"password"`
}

// userResponse não tem senha nem hash, que nunca saem da API.
type userResponse struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// listUsersResponse omite next na última página.
type listUsersResponse struct {
	Users []userResponse `json:"users"`
	Next  string         `json:"next,omitempty"`
}

type errorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func toUserResponse(u application.UserOutput) userResponse {
	return userResponse{
		ID: u.ID, TenantID: u.TenantID, Email: u.Email, Name: u.Name, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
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
	{domain.ErrInvalidEmail, http.StatusBadRequest, "invalid_email"},
	{domain.ErrInvalidName, http.StatusBadRequest, "invalid_name"},
	{domain.ErrInvalidPassword, http.StatusBadRequest, "invalid_password"},
	{application.ErrInvalidPagination, http.StatusBadRequest, "invalid_pagination"},
	{application.ErrEmailTaken, http.StatusConflict, "email_taken"},
	{application.ErrTenantNotFound, http.StatusNotFound, "tenant_not_found"},
	{application.ErrUserNotFound, http.StatusNotFound, "user_not_found"},
	// IDs malformados na URL nunca identificaram um tenant ou um usuário.
	{domain.ErrInvalidTenantID, http.StatusNotFound, "tenant_not_found"},
	{domain.ErrInvalidUserID, http.StatusNotFound, "user_not_found"},
}

// decodeJSON lê exatamente um objeto JSON com os campos de dst. O erro do
// decoder não repete valores, então a senha do corpo não vaza nele.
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
	h.logger.ErrorContext(r.Context(), "erro interno na API de usuários", "erro", err, "rota", r.URL.Path)
	h.writeJSON(w, r, http.StatusInternalServerError, errorResponse{Error: "internal_error", Message: "erro interno"})
}

func (h *Handlers) writeJSON(w http.ResponseWriter, r *http.Request, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.logger.WarnContext(r.Context(), "escrevendo resposta", "erro", err)
	}
}

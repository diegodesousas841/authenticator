package http

import (
	"fmt"
	"net/http"
	"time"

	"github.com/diegodesousas841/authenticator/internal/identity/application"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

var errMalformedPagination = fmt.Errorf("limit precisa ser inteiro: %w", application.ErrInvalidPagination)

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

func toUserResponse(u application.UserOutput) userResponse {
	return userResponse{
		ID: u.ID, TenantID: u.TenantID, Email: u.Email, Name: u.Name, CreatedAt: u.CreatedAt, UpdatedAt: u.UpdatedAt,
	}
}

// errorStatuses lista os erros com status diferente de 400, o padrão.
var errorStatuses = []httpserver.ErrorStatus{
	{Err: application.ErrEmailTaken, Status: http.StatusConflict},
	{Err: application.ErrTenantNotFound, Status: http.StatusNotFound},
	{Err: application.ErrUserNotFound, Status: http.StatusNotFound},
}

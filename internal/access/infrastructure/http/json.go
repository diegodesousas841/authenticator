package http

import (
	"net/http"
	"time"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

type createAPIRequest struct {
	Audience    string   `json:"audience"`
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
}

type addPermissionsRequest struct {
	Permissions []string `json:"permissions"`
}

type apiResponse struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	Audience    string    `json:"audience"`
	Name        string    `json:"name"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// listAPIsResponse omite next na última página.
type listAPIsResponse struct {
	APIs []apiResponse `json:"apis"`
	Next string        `json:"next,omitempty"`
}

func toAPIResponse(api application.APIOutput) apiResponse {
	return apiResponse{
		ID: api.ID, TenantID: api.TenantID, Audience: api.Audience, Name: api.Name, Permissions: api.Permissions,
		CreatedAt: api.CreatedAt, UpdatedAt: api.UpdatedAt,
	}
}

// errorStatuses lista os erros com status diferente de 400, o padrão.
var errorStatuses = []httpserver.ErrorStatus{
	{Err: application.ErrTenantNotFound, Status: http.StatusNotFound},
	{Err: application.ErrAPINotFound, Status: http.StatusNotFound},
	{Err: application.ErrAudienceTaken, Status: http.StatusConflict},
	{Err: application.ErrAPIConflict, Status: http.StatusConflict},
	{Err: domain.ErrPermissionTaken, Status: http.StatusConflict},
}

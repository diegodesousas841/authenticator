package http

import (
	"fmt"
	"net/http"
	"time"

	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
	"github.com/diegodesousas841/authenticator/internal/tenant/application"
)

var errMalformedPagination = fmt.Errorf("limit precisa ser inteiro: %w", application.ErrInvalidPagination)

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

func toTenantResponse(t application.TenantOutput) tenantResponse {
	return tenantResponse{
		ID: t.ID, Slug: t.Slug, Name: t.Name, Status: t.Status, CreatedAt: t.CreatedAt, UpdatedAt: t.UpdatedAt,
	}
}

// errorStatuses lista os erros com status diferente de 400, o padrão.
var errorStatuses = []httpserver.ErrorStatus{
	{Err: application.ErrSlugTaken, Status: http.StatusConflict},
	{Err: application.ErrTenantNotFound, Status: http.StatusNotFound},
	{Err: application.ErrTenantConflict, Status: http.StatusConflict},
}

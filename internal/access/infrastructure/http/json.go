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

type rolePermissionJSON struct {
	APIID      string `json:"api_id"`
	Permission string `json:"permission"`
}

type roleRequest struct {
	Name        string               `json:"name"`
	Permissions []rolePermissionJSON `json:"permissions"`
}

func (req roleRequest) permissions() []application.RolePermissionInput {
	list := make([]application.RolePermissionInput, 0, len(req.Permissions))
	for _, item := range req.Permissions {
		list = append(list, application.RolePermissionInput{APIID: item.APIID, Permission: item.Permission})
	}
	return list
}

type roleResponse struct {
	ID          string               `json:"id"`
	TenantID    string               `json:"tenant_id"`
	Name        string               `json:"name"`
	Permissions []rolePermissionJSON `json:"permissions"`
	CreatedAt   time.Time            `json:"created_at"`
	UpdatedAt   time.Time            `json:"updated_at"`
}

// listRolesResponse omite next na última página e nas listas sem paginação.
type listRolesResponse struct {
	Roles []roleResponse `json:"roles"`
	Next  string         `json:"next,omitempty"`
}

func toRoleResponse(role application.RoleOutput) roleResponse {
	permissions := make([]rolePermissionJSON, 0, len(role.Permissions))
	for _, item := range role.Permissions {
		permissions = append(permissions, rolePermissionJSON{APIID: item.APIID, Permission: item.Permission})
	}
	return roleResponse{
		ID: role.ID, TenantID: role.TenantID, Name: role.Name, Permissions: permissions,
		CreatedAt: role.CreatedAt, UpdatedAt: role.UpdatedAt,
	}
}

func toRolesResponse(roles []application.RoleOutput, next string) listRolesResponse {
	page := listRolesResponse{Roles: make([]roleResponse, 0, len(roles)), Next: next}
	for _, role := range roles {
		page.Roles = append(page.Roles, toRoleResponse(role))
	}
	return page
}

// errorStatuses lista os erros com status diferente de 400, o padrão.
var errorStatuses = []httpserver.ErrorStatus{
	{Err: application.ErrTenantNotFound, Status: http.StatusNotFound},
	{Err: application.ErrAPINotFound, Status: http.StatusNotFound},
	{Err: application.ErrAudienceTaken, Status: http.StatusConflict},
	{Err: application.ErrAPIConflict, Status: http.StatusConflict},
	{Err: domain.ErrPermissionTaken, Status: http.StatusConflict},
	{Err: application.ErrRoleNotFound, Status: http.StatusNotFound},
	{Err: application.ErrRoleNameTaken, Status: http.StatusConflict},
	{Err: application.ErrRoleConflict, Status: http.StatusConflict},
	{Err: application.ErrSubjectNotFound, Status: http.StatusNotFound},
}

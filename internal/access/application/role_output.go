package application

import (
	"context"
	"fmt"
	"time"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// RolePermissionInput é uma permissão de uma API, como um papel a pede.
type RolePermissionInput struct {
	APIID      string
	Permission string
}

// RolePermissionOutput é uma permissão de uma API, como um papel a concede.
type RolePermissionOutput struct {
	APIID      string
	Permission string
}

// RoleOutput é um papel como os casos de uso o devolvem.
type RoleOutput struct {
	ID          string
	TenantID    string
	Name        string
	Permissions []RolePermissionOutput
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

func toRoleOutput(role domain.Role) RoleOutput {
	permissions := make([]RolePermissionOutput, 0, len(role.Permissions))
	for _, item := range role.Permissions {
		permissions = append(permissions, RolePermissionOutput{APIID: item.APIID.String(), Permission: item.Permission.String()})
	}
	return RoleOutput{
		ID: role.ID.String(), TenantID: role.TenantID.String(), Name: role.Name.String(), Permissions: permissions,
		CreatedAt: role.CreatedAt, UpdatedAt: role.UpdatedAt,
	}
}

// parseRolePermissions valida a lista e confere se cada API do tenant declara a
// permissão. Devolve os erros de validação do domínio, ErrAPINotFound ou
// ErrUnknownPermission.
func parseRolePermissions(
	ctx context.Context, apis APIFinder, tenantID domain.TenantID, in []RolePermissionInput,
) (domain.RolePermissions, error) {
	list := make([]domain.RolePermission, 0, len(in))
	known := make(map[domain.APIID]domain.API)
	for _, item := range in {
		apiID, err := domain.ParseAPIID(item.APIID)
		if err != nil {
			return nil, err
		}
		permission, err := domain.NewPermission(item.Permission)
		if err != nil {
			return nil, err
		}
		api, ok := known[apiID]
		if !ok {
			if api, err = apis.FindByID(ctx, tenantID, apiID); err != nil {
				return nil, err
			}
			known[apiID] = api
		}
		if !api.Permissions.Has(permission) {
			return nil, fmt.Errorf("%w: %s em %s", ErrUnknownPermission, permission, apiID)
		}
		list = append(list, domain.RolePermission{APIID: apiID, Permission: permission})
	}
	return domain.NewRolePermissions(list)
}

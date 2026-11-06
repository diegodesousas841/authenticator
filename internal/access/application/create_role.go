package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// CreateRoleInput pede um papel novo num tenant.
type CreateRoleInput struct {
	TenantID    string
	Name        string
	Permissions []RolePermissionInput
}

// CreateRole cria um papel no tenant.
type CreateRole struct {
	roles RoleCreator
	apis  APIFinder
	ids   RoleIDGenerator
	clock Clock
}

// NewCreateRole monta o caso de uso.
func NewCreateRole(roles RoleCreator, apis APIFinder, ids RoleIDGenerator, clock Clock) *CreateRole {
	return &CreateRole{roles: roles, apis: apis, ids: ids, clock: clock}
}

// Execute valida a entrada e grava o papel. Devolve os erros de validação do
// domínio, ErrAPINotFound, ErrUnknownPermission, ErrRoleNameTaken ou
// ErrTenantNotFound, embrulhados.
func (uc *CreateRole) Execute(ctx context.Context, in CreateRoleInput) (RoleOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return RoleOutput{}, fmt.Errorf("criando papel: %w: %w", ErrTenantNotFound, err)
	}
	name, err := domain.NewName(in.Name)
	if err != nil {
		return RoleOutput{}, fmt.Errorf("criando papel no tenant %s: %w", tenantID, err)
	}
	permissions, err := parseRolePermissions(ctx, uc.apis, tenantID, in.Permissions)
	if err != nil {
		return RoleOutput{}, fmt.Errorf("criando papel no tenant %s: %w", tenantID, err)
	}
	id, err := uc.ids.NewRoleID()
	if err != nil {
		return RoleOutput{}, fmt.Errorf("gerando ID de papel no tenant %s: %w", tenantID, err)
	}

	role := domain.NewRole(id, tenantID, name, permissions, uc.clock.Now())
	if err := uc.roles.Create(ctx, role); err != nil {
		return RoleOutput{}, fmt.Errorf("criando papel %s no tenant %s: %w", id, tenantID, err)
	}
	return toRoleOutput(role), nil
}

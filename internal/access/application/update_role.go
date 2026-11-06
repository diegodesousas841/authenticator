package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// UpdateRoleInput pede o nome e as permissões novas de um papel.
type UpdateRoleInput struct {
	TenantID    string
	ID          string
	Name        string
	Permissions []RolePermissionInput
}

// UpdateRole troca o nome e as permissões de um papel.
type UpdateRole struct {
	roles RoleUpdater
	apis  APIFinder
	clock Clock
}

// NewUpdateRole monta o caso de uso.
func NewUpdateRole(roles RoleUpdater, apis APIFinder, clock Clock) *UpdateRole {
	return &UpdateRole{roles: roles, apis: apis, clock: clock}
}

// Execute grava o papel; sem mudança, não grava nada. Devolve os erros de
// validação do domínio, ErrTenantNotFound, ErrRoleNotFound, ErrAPINotFound,
// ErrUnknownPermission, ErrRoleNameTaken ou ErrRoleConflict, embrulhados.
func (uc *UpdateRole) Execute(ctx context.Context, in UpdateRoleInput) (RoleOutput, error) {
	tenantID, id, err := parseRoleRef(in.TenantID, in.ID)
	if err != nil {
		return RoleOutput{}, fmt.Errorf("alterando papel: %w", err)
	}
	name, err := domain.NewName(in.Name)
	if err != nil {
		return RoleOutput{}, fmt.Errorf("alterando papel %s: %w", id, err)
	}
	permissions, err := parseRolePermissions(ctx, uc.apis, tenantID, in.Permissions)
	if err != nil {
		return RoleOutput{}, fmt.Errorf("alterando papel %s: %w", id, err)
	}
	role, err := uc.roles.FindByID(ctx, tenantID, id)
	if err != nil {
		return RoleOutput{}, fmt.Errorf("alterando papel %s: %w", id, err)
	}

	before := role.UpdatedAt
	role.Update(name, permissions, uc.clock.Now())
	if role.UpdatedAt.Equal(before) {
		return toRoleOutput(role), nil
	}
	if err := uc.roles.Update(ctx, role, before); err != nil {
		return RoleOutput{}, fmt.Errorf("alterando papel %s: %w", id, err)
	}
	return toRoleOutput(role), nil
}

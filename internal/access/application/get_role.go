package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// GetRoleInput pede um papel do tenant pelo ID.
type GetRoleInput struct {
	TenantID string
	ID       string
}

// GetRole lê um papel.
type GetRole struct {
	roles RoleFinder
}

// NewGetRole monta o caso de uso.
func NewGetRole(roles RoleFinder) *GetRole {
	return &GetRole{roles: roles}
}

// Execute devolve o papel. Devolve ErrTenantNotFound ou ErrRoleNotFound,
// embrulhados, também para um ID malformado, que nunca identificou nada.
func (uc *GetRole) Execute(ctx context.Context, in GetRoleInput) (RoleOutput, error) {
	tenantID, id, err := parseRoleRef(in.TenantID, in.ID)
	if err != nil {
		return RoleOutput{}, fmt.Errorf("lendo papel: %w", err)
	}
	role, err := uc.roles.FindByID(ctx, tenantID, id)
	if err != nil {
		return RoleOutput{}, fmt.Errorf("lendo papel %s do tenant %s: %w", id, tenantID, err)
	}
	return toRoleOutput(role), nil
}

// parseRoleRef traduz um ID malformado no erro de não encontrado.
func parseRoleRef(rawTenant, rawID string) (domain.TenantID, domain.RoleID, error) {
	tenantID, err := domain.ParseTenantID(rawTenant)
	if err != nil {
		return domain.TenantID{}, domain.RoleID{}, fmt.Errorf("%w: %w", ErrTenantNotFound, err)
	}
	id, err := domain.ParseRoleID(rawID)
	if err != nil {
		return domain.TenantID{}, domain.RoleID{}, fmt.Errorf("%w: %w", ErrRoleNotFound, err)
	}
	return tenantID, id, nil
}

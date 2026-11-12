package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// ListRolesInput pede uma página de papéis do tenant: os de ID maior que After,
// até Limit. Limit zero usa DefaultPageLimit, e acima de MaxPageLimit é
// reduzido a ele.
type ListRolesInput struct {
	TenantID string
	After    string
	Limit    int
}

// ListRolesOutput é uma página de papéis, em ordem de ID, que é a ordem de
// criação. Next é o After da próxima página, ou vazio quando esta é a última.
type ListRolesOutput struct {
	Roles []RoleOutput
	Next  string
}

// ListRoles lista os papéis de um tenant, página a página.
type ListRoles struct {
	roles RoleLister
}

// NewListRoles monta o caso de uso.
func NewListRoles(roles RoleLister) *ListRoles {
	return &ListRoles{roles: roles}
}

// Execute devolve a página pedida. Devolve ErrTenantNotFound ou
// ErrInvalidPagination, embrulhados.
func (uc *ListRoles) Execute(ctx context.Context, in ListRolesInput) (ListRolesOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return ListRolesOutput{}, fmt.Errorf("listando papéis: %w: %w", ErrTenantNotFound, err)
	}
	var after domain.RoleID
	if in.After != "" {
		if after, err = domain.ParseRoleID(in.After); err != nil {
			return ListRolesOutput{}, fmt.Errorf("listando papéis do tenant %s: %w: %w", tenantID, ErrInvalidPagination, err)
		}
	}
	limit, err := pageLimit(in.Limit)
	if err != nil {
		return ListRolesOutput{}, fmt.Errorf("listando papéis do tenant %s: %w", tenantID, err)
	}

	// Pede um papel a mais só para saber se existe a próxima página.
	roles, err := uc.roles.List(ctx, tenantID, after, limit+1)
	if err != nil {
		return ListRolesOutput{}, fmt.Errorf("listando papéis do tenant %s: %w", tenantID, err)
	}

	out := ListRolesOutput{Roles: make([]RoleOutput, 0, min(len(roles), limit))}
	if len(roles) > limit {
		roles = roles[:limit]
		out.Next = roles[limit-1].ID.String()
	}
	for _, role := range roles {
		out.Roles = append(out.Roles, toRoleOutput(role))
	}
	return out, nil
}

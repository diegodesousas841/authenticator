package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

// GetTenantInput pede um tenant pelo ID.
type GetTenantInput struct {
	ID string
}

// GetTenant lê um tenant.
type GetTenant struct {
	tenants TenantFinder
}

// NewGetTenant monta o caso de uso.
func NewGetTenant(tenants TenantFinder) *GetTenant {
	return &GetTenant{tenants: tenants}
}

// Execute devolve o tenant. Devolve ErrTenantNotFound, embrulhado, também para
// um ID malformado, que nunca identificou um tenant.
func (uc *GetTenant) Execute(ctx context.Context, in GetTenantInput) (TenantOutput, error) {
	id, err := domain.ParseID(in.ID)
	if err != nil {
		return TenantOutput{}, fmt.Errorf("lendo tenant: %w: %w", ErrTenantNotFound, err)
	}
	tenant, err := uc.tenants.FindByID(ctx, id)
	if err != nil {
		return TenantOutput{}, fmt.Errorf("lendo tenant %s: %w", id, err)
	}
	return toTenantOutput(tenant), nil
}

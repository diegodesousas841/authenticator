package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

// CreateTenantInput pede um tenant novo.
type CreateTenantInput struct {
	Slug string
	Name string
}

// CreateTenant cria um tenant ativo.
type CreateTenant struct {
	tenants TenantCreator
	ids     IDGenerator
	clock   Clock
}

// NewCreateTenant monta o caso de uso.
func NewCreateTenant(tenants TenantCreator, ids IDGenerator, clock Clock) *CreateTenant {
	return &CreateTenant{tenants: tenants, ids: ids, clock: clock}
}

// Execute valida o slug e o nome e grava o tenant. Devolve
// domain.ErrInvalidSlug, domain.ErrInvalidName ou ErrSlugTaken, embrulhados.
func (uc *CreateTenant) Execute(ctx context.Context, in CreateTenantInput) (TenantOutput, error) {
	slug, err := domain.NewSlug(in.Slug)
	if err != nil {
		return TenantOutput{}, fmt.Errorf("criando tenant: %w", err)
	}
	name, err := domain.NewName(in.Name)
	if err != nil {
		return TenantOutput{}, fmt.Errorf("criando tenant %s: %w", slug, err)
	}
	id, err := uc.ids.NewID()
	if err != nil {
		return TenantOutput{}, fmt.Errorf("gerando ID do tenant %s: %w", slug, err)
	}

	tenant := domain.NewTenant(id, slug, name, uc.clock.Now())
	if err := uc.tenants.Create(ctx, tenant); err != nil {
		return TenantOutput{}, fmt.Errorf("criando tenant %s: %w", slug, err)
	}
	return toTenantOutput(tenant), nil
}

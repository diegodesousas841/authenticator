package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

// ResolveTenantInput pede o tenant do slug que veio na URL (/t/<slug>).
type ResolveTenantInput struct {
	Slug string
}

// ResolveTenantOutput é o tenant ativo do slug.
type ResolveTenantOutput struct {
	ID   string
	Slug string
}

// ResolveTenant traduz o slug da URL no ID do tenant, para os fluxos OAuth.
// Só tenants ativos são resolvidos.
type ResolveTenant struct {
	tenants TenantSlugFinder
}

// NewResolveTenant monta o caso de uso.
func NewResolveTenant(tenants TenantSlugFinder) *ResolveTenant {
	return &ResolveTenant{tenants: tenants}
}

// Execute devolve o ID do tenant ativo. Devolve ErrTenantNotFound, também
// para um slug inválido, que nunca existiu, ou ErrTenantDisabled, embrulhados.
func (uc *ResolveTenant) Execute(ctx context.Context, in ResolveTenantInput) (ResolveTenantOutput, error) {
	slug, err := domain.NewSlug(in.Slug)
	if err != nil {
		return ResolveTenantOutput{}, fmt.Errorf("traduzindo o slug do tenant: %w: %w", ErrTenantNotFound, err)
	}
	tenant, err := uc.tenants.FindBySlug(ctx, slug)
	if err != nil {
		return ResolveTenantOutput{}, fmt.Errorf("traduzindo o slug do tenant %s: %w", slug, err)
	}
	if !tenant.IsActive() {
		return ResolveTenantOutput{}, fmt.Errorf("traduzindo o slug do tenant %s: %w", slug, ErrTenantDisabled)
	}
	return ResolveTenantOutput{ID: tenant.ID.String(), Slug: slug.String()}, nil
}

// Package tenant resolve o tenant do issuer no contexto tenant, chamando a
// aplicação dele: um contexto não importa o outro direto, e só a infraestrutura
// conhece os dois lados.
package tenant

import (
	"context"
	"errors"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	tenantapp "github.com/diegodesousas841/authenticator/internal/tenant/application"
)

// SlugResolver é o caso de uso de tenant que traduz o slug no tenant ativo.
type SlugResolver interface {
	Execute(ctx context.Context, in tenantapp.ResolveTenantInput) (tenantapp.ResolveTenantOutput, error)
}

// Resolver implementa application.TenantResolver.
type Resolver struct {
	tenants SlugResolver
}

// NewResolver monta o Resolver.
func NewResolver(tenants SlugResolver) Resolver {
	return Resolver{tenants: tenants}
}

// Resolve devolve o tenant ativo do slug. Um tenant inexistente ou desativado
// vira application.ErrTenantNotFound: um tenant desativado não é issuer.
func (r Resolver) Resolve(ctx context.Context, slug string) (application.Tenant, error) {
	out, err := r.tenants.Execute(ctx, tenantapp.ResolveTenantInput{Slug: slug})
	switch {
	case errors.Is(err, tenantapp.ErrTenantNotFound), errors.Is(err, tenantapp.ErrTenantDisabled):
		return application.Tenant{}, fmt.Errorf("%w: %w", application.ErrTenantNotFound, err)
	case err != nil:
		return application.Tenant{}, fmt.Errorf("traduzindo o slug %q no tenant: %w", slug, err)
	}
	id, err := domain.ParseTenantID(out.ID)
	if err != nil {
		return application.Tenant{}, fmt.Errorf("lendo o tenant %q: %w", slug, err)
	}
	return application.Tenant{ID: id, Slug: out.Slug}, nil
}

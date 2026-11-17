// Package tenant cria o tenant de sistema chamando a aplicação do contexto
// tenant.
package tenant

import (
	"context"
	"errors"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/system/application"
	tenantapp "github.com/diegodesousas841/authenticator/internal/tenant/application"
)

// Creation é o caso de uso de tenant que cria um tenant.
type Creation interface {
	Execute(ctx context.Context, in tenantapp.CreateTenantInput) (tenantapp.TenantOutput, error)
}

// Creator implementa application.TenantCreator.
type Creator struct {
	tenants Creation
}

// NewCreator monta o Creator.
func NewCreator(tenants Creation) Creator {
	return Creator{tenants: tenants}
}

// Create devolve o ID do tenant novo. Um slug já usado vira
// application.ErrAlreadyBootstrapped.
func (c Creator) Create(ctx context.Context, slug, name string) (string, error) {
	out, err := c.tenants.Execute(ctx, tenantapp.CreateTenantInput{Slug: slug, Name: name})
	switch {
	case errors.Is(err, tenantapp.ErrSlugTaken):
		return "", fmt.Errorf("%w: %w", application.ErrAlreadyBootstrapped, err)
	case err != nil:
		return "", fmt.Errorf("criando o tenant %q: %w", slug, err)
	}
	return out.ID, nil
}

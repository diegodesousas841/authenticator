// Package admin compõe o contexto de tenant para o cmd/admin: só os casos de
// uso, sem rotas HTTP (veja ADR 0004 e ADR 0011).
package admin

import (
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/clock"
	"github.com/diegodesousas841/authenticator/internal/tenant/application"
	"github.com/diegodesousas841/authenticator/internal/tenant/infrastructure/idgen"
	tenantpg "github.com/diegodesousas841/authenticator/internal/tenant/infrastructure/postgres"
)

// TenantCreator devolve o caso de uso que cria tenants.
func TenantCreator(d app.Deps) *application.CreateTenant {
	return application.NewCreateTenant(tenantpg.NewTenants(d.DB), idgen.IDs{}, clock.System{})
}

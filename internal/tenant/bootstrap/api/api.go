// Package api compõe o contexto de tenant para o cmd/api: repositório no
// Postgres, casos de uso e rotas HTTP de administração (veja ADR 0004).
package api

import (
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/clock"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
	"github.com/diegodesousas841/authenticator/internal/tenant/application"
	tenanthttp "github.com/diegodesousas841/authenticator/internal/tenant/infrastructure/http"
	"github.com/diegodesousas841/authenticator/internal/tenant/infrastructure/idgen"
	tenantpg "github.com/diegodesousas841/authenticator/internal/tenant/infrastructure/postgres"
)

// Module devolve as rotas de administração de tenants, prontas para o cmd/api
// montar.
func Module(d app.Deps) httpserver.Module {
	tenants := tenantpg.NewTenants(d.DB)
	now := clock.System{}
	handlers := tenanthttp.NewHandlers(d.Logger, tenanthttp.UseCases{
		Create:  application.NewCreateTenant(tenants, idgen.IDs{}, now),
		Get:     application.NewGetTenant(tenants),
		List:    application.NewListTenants(tenants),
		Rename:  application.NewRenameTenant(tenants, now),
		Disable: application.NewDisableTenant(tenants, now),
		Enable:  application.NewEnableTenant(tenants, now),
	})
	return httpserver.Module{Prefix: tenanthttp.Prefix, Handler: tenanthttp.Routes(handlers)}
}

// SlugResolver devolve o caso de uso que traduz o slug do issuer no tenant
// ativo, para o cmd/api entregar ao contexto oauth.
func SlugResolver(d app.Deps) *application.ResolveTenant {
	return application.NewResolveTenant(tenantpg.NewTenants(d.DB))
}

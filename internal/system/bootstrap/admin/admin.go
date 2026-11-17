// Package admin compõe o contexto system para o cmd/admin: o bootstrap do
// tenant de sistema sobre os casos de uso dos outros contextos (veja ADR 0011).
package admin

import (
	"github.com/diegodesousas841/authenticator/internal/system/application"
	"github.com/diegodesousas841/authenticator/internal/system/infrastructure/access"
	"github.com/diegodesousas841/authenticator/internal/system/infrastructure/client"
	"github.com/diegodesousas841/authenticator/internal/system/infrastructure/identity"
	"github.com/diegodesousas841/authenticator/internal/system/infrastructure/oauth"
	"github.com/diegodesousas841/authenticator/internal/system/infrastructure/tenant"
)

// Contexts são os casos de uso de outros contextos de que o bootstrap precisa.
// O cmd/admin os obtém do bootstrap de cada contexto.
type Contexts struct {
	Tenants     tenant.Creation
	Users       identity.Registration
	Keys        oauth.Rotation
	APIs        access.APICreation
	Roles       access.RoleCreation
	Assignments access.Assignment
	Clients     client.Creation
}

// Bootstrapper devolve o caso de uso que cria o tenant de sistema e o primeiro
// administrador.
func Bootstrapper(c Contexts) *application.BootstrapSystem {
	roles := access.NewRoles(c.Roles, c.Assignments)
	return application.NewBootstrapSystem(application.BootstrapDeps{
		Tenants:     tenant.NewCreator(c.Tenants),
		Users:       identity.NewRegistrar(c.Users),
		Keys:        oauth.NewKeys(c.Keys),
		APIs:        access.NewAPIs(c.APIs),
		Roles:       roles,
		Clients:     client.NewCreator(c.Clients),
		Assignments: roles,
	})
}

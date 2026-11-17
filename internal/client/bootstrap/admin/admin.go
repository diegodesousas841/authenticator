// Package admin compõe o contexto de client para o cmd/admin: só os casos de
// uso, sem rotas HTTP (veja ADR 0004 e ADR 0011).
package admin

import (
	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/infrastructure/access"
	"github.com/diegodesousas841/authenticator/internal/client/infrastructure/idgen"
	clientpg "github.com/diegodesousas841/authenticator/internal/client/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/client/infrastructure/secret"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/clock"
)

// ClientCreator devolve o caso de uso que cria clients. permissions confere os
// scopes no contexto access.
func ClientCreator(d app.Deps, permissions access.PermissionChecker) *application.CreateClient {
	return application.NewCreateClient(clientpg.NewClients(d.DB), idgen.IDs{}, secret.Generator{}, secret.Hasher{},
		access.NewChecker(permissions), clock.System{})
}

// ClientFinder devolve o caso de uso que lê um client, para conferir quem
// recebe um papel.
func ClientFinder(d app.Deps) *application.GetClient {
	return application.NewGetClient(clientpg.NewClients(d.DB))
}

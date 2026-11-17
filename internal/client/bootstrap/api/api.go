// Package api compõe o contexto de client para o cmd/api: repositório no
// Postgres, segredos SHA-256, casos de uso e rotas HTTP de administração de
// clients (veja ADR 0004 e ADR 0008).
package api

import (
	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/infrastructure/access"
	clienthttp "github.com/diegodesousas841/authenticator/internal/client/infrastructure/http"
	"github.com/diegodesousas841/authenticator/internal/client/infrastructure/idgen"
	clientpg "github.com/diegodesousas841/authenticator/internal/client/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/client/infrastructure/secret"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/clock"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

// Module devolve as rotas de administração de clients, prontas para o cmd/api
// montar. permissions confere os scopes no contexto access, e o cmd/api o obtém
// do bootstrap dele. A autenticação de clients não entra aqui: o cmd/api a
// entrega ao /token de oauth com ClientAuthenticator.
func Module(d app.Deps, permissions access.PermissionChecker) httpserver.Module {
	clients := clientpg.NewClients(d.DB)
	scopes := access.NewChecker(permissions)
	now := clock.System{}
	handlers := clienthttp.NewHandlers(d.Logger, clienthttp.UseCases{
		Create: application.NewCreateClient(clients, idgen.IDs{}, secret.Generator{}, secret.Hasher{}, scopes, now),
		Get:    application.NewGetClient(clients),
		List:   application.NewListClients(clients),
		Update: application.NewUpdateClient(clients, scopes, now),
		Rotate: application.NewRotateClientSecret(clients, secret.Generator{}, secret.Hasher{}, now),
	})
	return httpserver.Module{Prefix: clienthttp.Prefix, Handler: clienthttp.Routes(handlers)}
}

// ClientFinder devolve o caso de uso que lê um client, para o cmd/api entregar
// a outros contextos.
func ClientFinder(d app.Deps) *application.GetClient {
	return application.NewGetClient(clientpg.NewClients(d.DB))
}

// ClientAuthenticator devolve o caso de uso que confere client_id e segredo,
// para o cmd/api entregar ao /token do contexto oauth.
func ClientAuthenticator(d app.Deps) *application.AuthenticateClient {
	return application.NewAuthenticateClient(clientpg.NewClients(d.DB), secret.Hasher{}, clock.System{})
}

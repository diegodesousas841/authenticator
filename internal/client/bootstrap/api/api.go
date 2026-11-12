// Package api compõe o contexto de client para o cmd/api: repositório no
// Postgres, segredos SHA-256, casos de uso e rotas HTTP de administração de
// clients (veja ADR 0004 e ADR 0008).
package api

import (
	"context"

	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
	clienthttp "github.com/diegodesousas841/authenticator/internal/client/infrastructure/http"
	"github.com/diegodesousas841/authenticator/internal/client/infrastructure/idgen"
	clientpg "github.com/diegodesousas841/authenticator/internal/client/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/client/infrastructure/secret"
	"github.com/diegodesousas841/authenticator/internal/platform/app"
	"github.com/diegodesousas841/authenticator/internal/platform/clock"
	"github.com/diegodesousas841/authenticator/internal/platform/httpserver"
)

// Module devolve as rotas de administração de clients, prontas para o cmd/api
// montar. A autenticação de clients não entra aqui: quem a usa é o /token, que
// ainda não existe.
func Module(d app.Deps) httpserver.Module {
	clients := clientpg.NewClients(d.DB)
	now := clock.System{}
	handlers := clienthttp.NewHandlers(d.Logger, clienthttp.UseCases{
		Create: application.NewCreateClient(clients, idgen.IDs{}, secret.Generator{}, secret.Hasher{}, noScopes{}, now),
		Get:    application.NewGetClient(clients),
		List:   application.NewListClients(clients),
		Update: application.NewUpdateClient(clients, noScopes{}, now),
		Rotate: application.NewRotateClientSecret(clients, secret.Generator{}, secret.Hasher{}, now),
	})
	return httpserver.Module{Prefix: clienthttp.Prefix, Handler: clienthttp.Routes(handlers)}
}

// ClientFinder devolve o caso de uso que lê um client, para o cmd/api entregar
// a outros contextos.
func ClientFinder(d app.Deps) *application.GetClient {
	return application.NewGetClient(clientpg.NewClients(d.DB))
}

// noScopes recusa todo scope, até o contexto access ser ligado aqui.
type noScopes struct{}

// Check devolve application.ErrUnknownScope se vier algum scope.
func (noScopes) Check(_ context.Context, _ domain.TenantID, scopes domain.Scopes) error {
	if len(scopes) > 0 {
		return application.ErrUnknownScope
	}
	return nil
}

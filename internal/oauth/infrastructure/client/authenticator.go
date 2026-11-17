// Package client autentica os clients do /token no contexto client, chamando a
// aplicação dele: um contexto não importa o outro direto, e só a infraestrutura
// conhece os dois lados.
package client

import (
	"context"
	"errors"
	"fmt"

	clientapp "github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// Authentication é o caso de uso de client que confere client_id e
// segredo.
type Authentication interface {
	Execute(ctx context.Context, in clientapp.AuthenticateClientInput) (clientapp.ClientOutput, error)
}

// Authenticator implementa application.ClientAuthenticator.
type Authenticator struct {
	clients Authentication
}

// NewAuthenticator monta o Authenticator.
func NewAuthenticator(clients Authentication) Authenticator {
	return Authenticator{clients: clients}
}

// Authenticate devolve o client autenticado. A recusa do contexto client vira
// application.ErrInvalidClient, e um tenant que ele não conhece,
// application.ErrTenantNotFound.
func (a Authenticator) Authenticate(ctx context.Context, tenantID domain.TenantID, credentials application.ClientCredentials) (application.AuthenticatedClient, error) {
	out, err := a.clients.Execute(ctx, clientapp.AuthenticateClientInput{
		TenantID: tenantID.String(), ClientID: credentials.ClientID, Secret: credentials.Secret,
	})
	switch {
	case errors.Is(err, clientapp.ErrInvalidClient):
		return application.AuthenticatedClient{}, fmt.Errorf("%w: %w", application.ErrInvalidClient, err)
	case errors.Is(err, clientapp.ErrTenantNotFound):
		return application.AuthenticatedClient{}, fmt.Errorf("%w: %w", application.ErrTenantNotFound, err)
	case err != nil:
		return application.AuthenticatedClient{}, fmt.Errorf("autenticando client no tenant %s: %w", tenantID, err)
	}
	return application.AuthenticatedClient{ID: out.ID, GrantTypes: out.GrantTypes, DefaultScopes: toClientScopes(out.DefaultScopes)}, nil
}

func toClientScopes(scopes []clientapp.ScopeOutput) []application.ClientScope {
	var out []application.ClientScope
	for _, scope := range scopes {
		out = append(out, application.ClientScope{APIID: scope.APIID, Permission: scope.Permission})
	}
	return out
}

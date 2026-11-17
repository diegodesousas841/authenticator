// Package client cria o client de automação chamando a aplicação do contexto
// client.
package client

import (
	"context"
	"fmt"

	clientapp "github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/system/application"
)

// Creation é o caso de uso de client que cria um client.
type Creation interface {
	Execute(ctx context.Context, in clientapp.CreateClientInput) (clientapp.CreateClientOutput, error)
}

// Creator implementa application.ClientCreator.
type Creator struct {
	clients Creation
}

// NewCreator monta o Creator.
func NewCreator(clients Creation) Creator {
	return Creator{clients: clients}
}

// CreateMachine cria um client confidential só com client_credentials, que
// pode pedir e recebe por padrão os scopes dados.
func (c Creator) CreateMachine(ctx context.Context, tenantID, name string, scopes []application.Permission) (application.ClientCredentials, error) {
	in := clientapp.CreateClientInput{
		TenantID: tenantID, Name: name, Type: "confidential", GrantTypes: []string{"client_credentials"}, RedirectURIs: []string{},
	}
	for _, s := range scopes {
		scope := clientapp.ScopeInput{APIID: s.APIID, Permission: s.Name}
		in.AllowedScopes = append(in.AllowedScopes, scope)
		in.DefaultScopes = append(in.DefaultScopes, scope)
	}
	out, err := c.clients.Execute(ctx, in)
	if err != nil {
		return application.ClientCredentials{}, fmt.Errorf("criando o client %s no tenant %s: %w", name, tenantID, err)
	}
	return application.ClientCredentials{ID: out.Client.ID, Secret: out.Secret}, nil
}

package client

import (
	"context"
	"errors"
	"fmt"

	clientapp "github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// Lookup é o caso de uso de client que lê um client pelo ID.
type Lookup interface {
	Execute(ctx context.Context, in clientapp.GetClientInput) (clientapp.ClientOutput, error)
}

// Directory implementa application.ClientDirectory.
type Directory struct {
	clients Lookup
}

// NewDirectory monta o Directory.
func NewDirectory(clients Lookup) Directory {
	return Directory{clients: clients}
}

// Find devolve o client. Um client que não existe vira
// application.ErrInvalidClient, e um tenant que o contexto client não conhece,
// application.ErrTenantNotFound.
func (d Directory) Find(ctx context.Context, tenantID domain.TenantID, clientID string) (application.ClientInfo, error) {
	out, err := d.clients.Execute(ctx, clientapp.GetClientInput{TenantID: tenantID.String(), ID: clientID})
	switch {
	case errors.Is(err, clientapp.ErrClientNotFound):
		return application.ClientInfo{}, fmt.Errorf("%w: %w", application.ErrInvalidClient, err)
	case errors.Is(err, clientapp.ErrTenantNotFound):
		return application.ClientInfo{}, fmt.Errorf("%w: %w", application.ErrTenantNotFound, err)
	case err != nil:
		return application.ClientInfo{}, fmt.Errorf("lendo client no tenant %s: %w", tenantID, err)
	}
	return application.ClientInfo{
		ID: out.ID, Name: out.Name, Type: out.Type, GrantTypes: out.GrantTypes, RedirectURIs: out.RedirectURIs,
		AllowedScopes: toClientScopes(out.AllowedScopes), DefaultScopes: toClientScopes(out.DefaultScopes),
	}, nil
}

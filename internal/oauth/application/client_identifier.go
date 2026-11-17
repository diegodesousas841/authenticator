package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// clientIdentifier identifica o client dos endpoints que aceitam um client
// public: com segredo, ele é autenticado; sem segredo, precisa ser public (ADR
// 0010).
type clientIdentifier struct {
	clients   ClientAuthenticator
	directory ClientDirectory
}

// identify devolve o client e os grants dele. Um confidential sem segredo é
// ErrInvalidClient.
func (c clientIdentifier) identify(ctx context.Context, tenantID domain.TenantID, credentials ClientCredentials) (string, []string, error) {
	if credentials.Secret != "" {
		client, err := c.clients.Authenticate(ctx, tenantID, credentials)
		if err != nil {
			return "", nil, fmt.Errorf("autenticando client no tenant %s: %w", tenantID, err)
		}
		return client.ID, client.GrantTypes, nil
	}
	client, err := c.directory.Find(ctx, tenantID, credentials.ClientID)
	if err != nil {
		return "", nil, fmt.Errorf("identificando client no tenant %s: %w", tenantID, err)
	}
	if client.Type != ClientTypePublic {
		return "", nil, fmt.Errorf("identificando client %s: %w: confidential sem segredo", client.ID, ErrInvalidClient)
	}
	return client.ID, client.GrantTypes, nil
}

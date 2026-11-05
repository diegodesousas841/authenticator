package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

// GetClientInput pede um client do tenant pelo ID.
type GetClientInput struct {
	TenantID string
	ID       string
}

// GetClient lê um client.
type GetClient struct {
	clients ClientFinder
}

// NewGetClient monta o caso de uso.
func NewGetClient(clients ClientFinder) *GetClient {
	return &GetClient{clients: clients}
}

// Execute devolve o client. Devolve domain.ErrInvalidTenantID,
// domain.ErrInvalidClientID ou ErrClientNotFound, embrulhados.
func (uc *GetClient) Execute(ctx context.Context, in GetClientInput) (ClientOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return ClientOutput{}, fmt.Errorf("lendo client: %w", err)
	}
	id, err := domain.ParseClientID(in.ID)
	if err != nil {
		return ClientOutput{}, fmt.Errorf("lendo client do tenant %s: %w", tenantID, err)
	}
	client, err := uc.clients.FindByID(ctx, tenantID, id)
	if err != nil {
		return ClientOutput{}, fmt.Errorf("lendo client %s do tenant %s: %w", id, tenantID, err)
	}
	return toClientOutput(client), nil
}

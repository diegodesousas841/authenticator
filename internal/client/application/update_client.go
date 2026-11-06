package application

import (
	"context"
	"fmt"
	"slices"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

// UpdateClientInput pede a troca do nome e das redirect URIs de um client.
// Tipo e grants não mudam.
type UpdateClientInput struct {
	TenantID     string
	ID           string
	Name         string
	RedirectURIs []string
}

// UpdateClient edita um client.
type UpdateClient struct {
	clients ClientUpdater
	clock   Clock
}

// NewUpdateClient monta o caso de uso.
func NewUpdateClient(clients ClientUpdater, clock Clock) *UpdateClient {
	return &UpdateClient{clients: clients, clock: clock}
}

// Execute grava o nome e as URIs novas; sem mudança, não grava nada. Devolve
// domain.ErrInvalidName, domain.ErrInvalidRedirectURI,
// domain.ErrInvalidSettings, ErrTenantNotFound, ErrClientNotFound ou
// ErrClientConflict, embrulhados.
func (uc *UpdateClient) Execute(ctx context.Context, in UpdateClientInput) (ClientOutput, error) {
	name, err := domain.NewName(in.Name)
	if err != nil {
		return ClientOutput{}, fmt.Errorf("editando client: %w", err)
	}
	uris, err := domain.NewRedirectURIs(in.RedirectURIs)
	if err != nil {
		return ClientOutput{}, fmt.Errorf("editando client: %w", err)
	}
	client, err := changeClient(ctx, uc.clients, in.TenantID, in.ID, func(client *domain.Client) error {
		return client.Update(name, uris, uc.clock.Now())
	})
	if err != nil {
		return ClientOutput{}, fmt.Errorf("editando client: %w", err)
	}
	return toClientOutput(client), nil
}

// changeClient lê o client, aplica change e grava, só se change mudou algo. A
// gravação exige o UpdatedAt lido, para que duas mudanças simultâneas não se
// sobrescrevam: numa rotação, o segredo entregue a uma requisição sumiria.
func changeClient(
	ctx context.Context, clients ClientUpdater, rawTenant, rawID string, change func(*domain.Client) error,
) (domain.Client, error) {
	tenantID, err := domain.ParseTenantID(rawTenant)
	if err != nil {
		return domain.Client{}, fmt.Errorf("%w: %w", ErrTenantNotFound, err)
	}
	id, err := domain.ParseClientID(rawID)
	if err != nil {
		return domain.Client{}, fmt.Errorf("%w: %w", ErrClientNotFound, err)
	}
	client, err := clients.FindByID(ctx, tenantID, id)
	if err != nil {
		return domain.Client{}, fmt.Errorf("client %s do tenant %s: %w", id, tenantID, err)
	}

	before := client
	if err := change(&client); err != nil {
		return domain.Client{}, fmt.Errorf("client %s: %w", id, err)
	}
	if unchanged(before, client) {
		return client, nil
	}
	if err := clients.Update(ctx, client, before.UpdatedAt); err != nil {
		return domain.Client{}, fmt.Errorf("gravando client %s: %w", id, err)
	}
	return client, nil
}

// unchanged compara tudo o que uma mudança pode tocar. Só o UpdatedAt não
// basta: uma rotação no mesmo microssegundo da gravação anterior não o muda, e
// o segredo entregue se perderia.
func unchanged(before, after domain.Client) bool {
	return before.Name == after.Name &&
		slices.Equal(before.Settings.RedirectURIs, after.Settings.RedirectURIs) &&
		slices.Equal(before.Secrets, after.Secrets) &&
		before.UpdatedAt.Equal(after.UpdatedAt)
}

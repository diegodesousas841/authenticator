package application

import (
	"context"
	"errors"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

// AuthenticateClientInput é o que o client apresenta no /token, por
// client_secret_basic ou client_secret_post.
type AuthenticateClientInput struct {
	TenantID string
	ClientID string
	Secret   string
}

// AuthenticateClient confere client_id e segredo de um client do tipo
// confidential. Quem chama é o /token do contexto oauth.
type AuthenticateClient struct {
	clients  ClientFinder
	verifier SecretVerifier
	clock    Clock
}

// NewAuthenticateClient monta o caso de uso.
func NewAuthenticateClient(clients ClientFinder, verifier SecretVerifier, clock Clock) *AuthenticateClient {
	return &AuthenticateClient{clients: clients, verifier: verifier, clock: clock}
}

// Execute devolve o client autenticado. Client inexistente, de outro tenant,
// do tipo public, client_id malformado e segredo errado ou vencido devolvem o
// mesmo ErrInvalidClient, embrulhado, que vira o invalid_client do RFC 6749.
// Um tenant malformado devolve ErrTenantNotFound.
func (uc *AuthenticateClient) Execute(ctx context.Context, in AuthenticateClientInput) (ClientOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return ClientOutput{}, fmt.Errorf("autenticando client: %w: %w", ErrTenantNotFound, err)
	}
	// Os erros de validação não são embrulhados: repetiriam o que o client
	// mandou.
	invalid := fmt.Errorf("autenticando client no tenant %s: %w", tenantID, ErrInvalidClient)
	id, err := domain.ParseClientID(in.ClientID)
	if err != nil {
		return ClientOutput{}, invalid
	}
	secret, err := domain.ParseClientSecret(in.Secret)
	if err != nil {
		return ClientOutput{}, invalid
	}

	client, err := uc.clients.FindByID(ctx, tenantID, id)
	switch {
	case errors.Is(err, ErrClientNotFound):
		return ClientOutput{}, invalid
	case err != nil:
		return ClientOutput{}, fmt.Errorf("autenticando client no tenant %s: %w", tenantID, err)
	}

	// Um client do tipo public não tem segredos válidos e cai aqui também.
	for _, hash := range client.ValidSecrets(uc.clock.Now()) {
		if uc.verifier.Verify(hash, secret) {
			return toClientOutput(client), nil
		}
	}
	return ClientOutput{}, invalid
}

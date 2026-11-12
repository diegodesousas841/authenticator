package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

// CreateClientInput pede um client novo num tenant.
type CreateClientInput struct {
	TenantID     string
	Name         string
	Type         string
	GrantTypes   []string
	RedirectURIs []string
	// AllowedScopes são os scopes que o client pode pedir, e DefaultScopes, os
	// que ele recebe quando não pede nenhum.
	AllowedScopes []ScopeInput
	DefaultScopes []ScopeInput
}

// CreateClientOutput é o client criado e, num client do tipo confidential, o
// segredo em texto. É a única vez que o segredo sai: depois só existe o hash.
type CreateClientOutput struct {
	Client ClientOutput
	Secret string
}

// CreateClient registra um client OAuth no tenant.
type CreateClient struct {
	clients ClientCreator
	ids     IDGenerator
	secrets SecretGenerator
	hasher  SecretHasher
	scopes  ScopeChecker
	clock   Clock
}

// NewCreateClient monta o caso de uso.
func NewCreateClient(
	clients ClientCreator, ids IDGenerator, secrets SecretGenerator, hasher SecretHasher, scopes ScopeChecker, clock Clock,
) *CreateClient {
	return &CreateClient{clients: clients, ids: ids, secrets: secrets, hasher: hasher, scopes: scopes, clock: clock}
}

// Execute valida a entrada, gera o segredo de um client do tipo confidential e
// grava o client. Devolve os erros de validação do domínio, ErrUnknownScope ou
// ErrTenantNotFound, embrulhados.
func (uc *CreateClient) Execute(ctx context.Context, in CreateClientInput) (CreateClientOutput, error) {
	tenantID, name, settings, err := parseNewClient(in)
	if err != nil {
		return CreateClientOutput{}, fmt.Errorf("criando client: %w", err)
	}
	scopes, err := parseClientScopes(in.AllowedScopes, in.DefaultScopes)
	if err != nil {
		return CreateClientOutput{}, fmt.Errorf("criando client: %w", err)
	}
	if err := uc.scopes.Check(ctx, tenantID, scopes.Allowed); err != nil {
		return CreateClientOutput{}, fmt.Errorf("criando client no tenant %s: %w", tenantID, err)
	}
	id, err := uc.ids.NewID()
	if err != nil {
		return CreateClientOutput{}, fmt.Errorf("gerando ID de client no tenant %s: %w", tenantID, err)
	}

	var secret domain.ClientSecret
	var hash domain.SecretHash
	if settings.Type == domain.ClientTypeConfidential {
		if secret, hash, err = newSecret(uc.secrets, uc.hasher); err != nil {
			return CreateClientOutput{}, fmt.Errorf("criando o segredo do client %s: %w", id, err)
		}
	}

	client, err := domain.NewClient(id, tenantID, name, settings, hash, uc.clock.Now())
	if err != nil {
		return CreateClientOutput{}, fmt.Errorf("criando client %s: %w", id, err)
	}
	client.Scopes = scopes
	if err := uc.clients.Create(ctx, client); err != nil {
		return CreateClientOutput{}, fmt.Errorf("criando client %s no tenant %s: %w", id, tenantID, err)
	}
	return CreateClientOutput{Client: toClientOutput(client), Secret: secret.Plaintext()}, nil
}

// newSecret gera um segredo e o hash que fica gravado.
func newSecret(secrets SecretGenerator, hasher SecretHasher) (domain.ClientSecret, domain.SecretHash, error) {
	secret, err := secrets.NewSecret()
	if err != nil {
		return domain.ClientSecret{}, domain.SecretHash{}, err
	}
	hash, err := hasher.Hash(secret)
	if err != nil {
		return domain.ClientSecret{}, domain.SecretHash{}, err
	}
	return secret, hash, nil
}

// parseNewClient valida toda a entrada antes de gerar qualquer segredo.
func parseNewClient(in CreateClientInput) (domain.TenantID, domain.Name, domain.Settings, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return domain.TenantID{}, domain.Name{}, domain.Settings{}, fmt.Errorf("%w: %w", ErrTenantNotFound, err)
	}
	name, err := domain.NewName(in.Name)
	if err != nil {
		return domain.TenantID{}, domain.Name{}, domain.Settings{}, err
	}
	clientType, err := domain.ParseClientType(in.Type)
	if err != nil {
		return domain.TenantID{}, domain.Name{}, domain.Settings{}, err
	}
	grants, err := domain.ParseGrantTypes(in.GrantTypes)
	if err != nil {
		return domain.TenantID{}, domain.Name{}, domain.Settings{}, err
	}
	uris, err := domain.NewRedirectURIs(in.RedirectURIs)
	if err != nil {
		return domain.TenantID{}, domain.Name{}, domain.Settings{}, err
	}
	settings, err := domain.NewSettings(clientType, grants, uris)
	if err != nil {
		return domain.TenantID{}, domain.Name{}, domain.Settings{}, err
	}
	return tenantID, name, settings, nil
}

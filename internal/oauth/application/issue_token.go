package application

import (
	"context"
	"fmt"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// TokenTypeBearer é o token_type dos access tokens (RFC 6750).
const TokenTypeBearer = "Bearer"

// ClientCredentialsInput é o pedido de token com client_credentials ao issuer
// do slug. Scope vem vazio quando o client não pede nenhum, e Resources traz
// cada valor do parâmetro resource.
type ClientCredentialsInput struct {
	Slug        string
	Credentials ClientCredentials
	Scope       string
	Resources   []string
}

// TokenOutput é a resposta de sucesso do /token (RFC 6749, seção 5.1).
type TokenOutput struct {
	AccessToken string
	TokenType   string
	ExpiresIn   time.Duration
	// Scope são as permissões que o token leva, que podem ser menos que as
	// pedidas.
	Scope string
}

// ClientCredentialsDeps são as portas do IssueClientCredentialsToken.
type ClientCredentialsDeps struct {
	Tenants     TenantResolver
	Clients     ClientAuthenticator
	Permissions PermissionResolver
	Keys        KeySource
	IDs         TokenIDGenerator
	Opener      KeyOpener
	Signer      Signer
	Clock       Clock
	IssuerBase  domain.IssuerBase
}

// IssueClientCredentialsToken emite o access token que um client pede em nome
// dele mesmo.
type IssueClientCredentialsToken struct {
	deps ClientCredentialsDeps
}

// NewIssueClientCredentialsToken monta o caso de uso.
func NewIssueClientCredentialsToken(deps ClientCredentialsDeps) *IssueClientCredentialsToken {
	return &IssueClientCredentialsToken{deps: deps}
}

// Execute autentica o client, calcula as permissões e assina o token com a
// chave ativa do tenant. O client é autenticado antes de qualquer outra
// conferência, para que quem não se autentica não aprenda nada sobre o
// tenant. Devolve ErrTenantNotFound, ErrInvalidClient,
// domain.ErrUnauthorizedClient, domain.ErrInvalidTarget,
// domain.ErrInvalidScope ou ErrSigningKeyNotFound, embrulhados.
func (uc *IssueClientCredentialsToken) Execute(ctx context.Context, in ClientCredentialsInput) (TokenOutput, error) {
	tenant, err := uc.deps.Tenants.Resolve(ctx, in.Slug)
	if err != nil {
		return TokenOutput{}, fmt.Errorf("emitindo token no tenant %q: %w", in.Slug, err)
	}
	client, err := uc.deps.Clients.Authenticate(ctx, tenant.ID, in.Credentials)
	if err != nil {
		return TokenOutput{}, fmt.Errorf("autenticando client no tenant %s: %w", tenant.ID, err)
	}
	if err := domain.RequireGrant(client.GrantTypes, domain.GrantClientCredentials); err != nil {
		return TokenOutput{}, fmt.Errorf("emitindo token ao client %s: %w", client.ID, err)
	}

	// Um instante só para o token e para a escolha da chave. A chave é
	// escolhida por ele, não pelo iat, que é truncado no segundo e pode cair
	// antes da ativação da primeira chave.
	now := uc.deps.Clock.Now()
	token, err := uc.token(ctx, tenant, client, in, now)
	if err != nil {
		return TokenOutput{}, err
	}
	signed, err := uc.sign(ctx, tenant.ID, token, now)
	if err != nil {
		return TokenOutput{}, err
	}
	return TokenOutput{AccessToken: signed, TokenType: TokenTypeBearer, ExpiresIn: token.ExpiresIn(), Scope: token.Scope.String()}, nil
}

// token lê o pedido, calcula as permissões no access e monta os claims.
func (uc *IssueClientCredentialsToken) token(ctx context.Context, tenant Tenant, client AuthenticatedClient, in ClientCredentialsInput, now time.Time) (domain.AccessToken, error) {
	audience, err := domain.ParseResource(in.Resources)
	if err != nil {
		return domain.AccessToken{}, fmt.Errorf("emitindo token ao client %s: %w", client.ID, err)
	}
	requested, err := domain.ParseScope(in.Scope)
	if err != nil {
		return domain.AccessToken{}, fmt.Errorf("emitindo token ao client %s: %w", client.ID, err)
	}
	granted, err := uc.deps.Permissions.ResolveForClient(ctx, ClientPermissionsRequest{
		TenantID: tenant.ID, Audience: audience, ClientID: client.ID, Requested: requested, Defaults: client.DefaultScopes,
	})
	if err != nil {
		return domain.AccessToken{}, fmt.Errorf("calculando permissões do client %s em %s: %w", client.ID, audience, err)
	}
	id, err := uc.deps.IDs.NewTokenID()
	if err != nil {
		return domain.AccessToken{}, fmt.Errorf("gerando jti no tenant %s: %w", tenant.ID, err)
	}
	issuer := uc.deps.IssuerBase.ForTenant(tenant.Slug)
	token, err := domain.NewClientCredentialsToken(id, issuer, client.ID, audience, granted, now)
	if err != nil {
		return domain.AccessToken{}, fmt.Errorf("emitindo token ao client %s: %w", client.ID, err)
	}
	return token, nil
}

// sign assina token com a chave que assina em now no tenant.
func (uc *IssueClientCredentialsToken) sign(ctx context.Context, tenantID domain.TenantID, token domain.AccessToken, now time.Time) (string, error) {
	keys, err := uc.deps.Keys.Keys(ctx, tenantID)
	if err != nil {
		return "", fmt.Errorf("lendo as chaves do tenant %s: %w", tenantID, err)
	}
	key, ok := domain.NewKeyRing(keys).Active(now)
	if !ok {
		return "", fmt.Errorf("assinando token no tenant %s: %w", tenantID, ErrSigningKeyNotFound)
	}
	private, err := uc.deps.Opener.Open(tenantID, key.ID, key.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("decifrando a chave %s do tenant %s: %w", key.ID, tenantID, err)
	}
	signed, err := uc.deps.Signer.Sign(token, SignerKey{ID: key.ID, Algorithm: key.Algorithm, Private: private})
	if err != nil {
		return "", fmt.Errorf("assinando token com a chave %s: %w", key.ID, err)
	}
	return signed, nil
}

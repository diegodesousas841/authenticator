package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// CodeConsumer resgata códigos de autorização.
type CodeConsumer interface {
	// Consume apaga e devolve o código de hash hash: um código só sai uma
	// vez. Devolve domain.ErrInvalidGrant se ele não existe, já foi usado ou é
	// de outro tenant.
	Consume(ctx context.Context, tenantID domain.TenantID, hash domain.TokenHash) (domain.AuthorizationCode, error)
}

// AuthorizationCodeInput é o pedido de token com authorization_code. Um
// client public só traz o client_id; um confidential, também o segredo.
type AuthorizationCodeInput struct {
	Slug         string
	Credentials  ClientCredentials
	Code         string
	RedirectURI  string
	CodeVerifier string
}

// AuthorizationCodeDeps são as portas do RedeemAuthorizationCode.
type AuthorizationCodeDeps struct {
	Tenants TenantResolver
	// Clients autentica os clients confidential, e Directory identifica os
	// public.
	Clients    ClientAuthenticator
	Directory  ClientDirectory
	Codes      CodeConsumer
	Keys       KeySource
	IDs        TokenIDGenerator
	Opener     KeyOpener
	Signer     Signer
	Clock      Clock
	IssuerBase domain.IssuerBase
}

// RedeemAuthorizationCode troca o código pelo access token do usuário.
type RedeemAuthorizationCode struct {
	deps AuthorizationCodeDeps
}

// NewRedeemAuthorizationCode monta o caso de uso.
func NewRedeemAuthorizationCode(deps AuthorizationCodeDeps) *RedeemAuthorizationCode {
	return &RedeemAuthorizationCode{deps: deps}
}

// Execute identifica o client, resgata o código, confere o redirect_uri e o
// PKCE e assina o token com a chave ativa. O código é consumido antes das
// conferências: uma tentativa errada também o gasta. Devolve
// ErrTenantNotFound, ErrInvalidClient, domain.ErrUnauthorizedClient,
// domain.ErrInvalidGrant ou ErrSigningKeyNotFound, embrulhados.
func (uc *RedeemAuthorizationCode) Execute(ctx context.Context, in AuthorizationCodeInput) (TokenOutput, error) {
	tenant, err := uc.deps.Tenants.Resolve(ctx, in.Slug)
	if err != nil {
		return TokenOutput{}, fmt.Errorf("resgatando código no tenant %q: %w", in.Slug, err)
	}
	clientID, grants, err := uc.identify(ctx, tenant.ID, in.Credentials)
	if err != nil {
		return TokenOutput{}, err
	}
	if err := domain.RequireGrant(grants, domain.GrantAuthorizationCode); err != nil {
		return TokenOutput{}, fmt.Errorf("resgatando código do client %s: %w", clientID, err)
	}

	raw, ok := domain.ParseOpaqueToken(in.Code)
	if !ok {
		return TokenOutput{}, fmt.Errorf("resgatando código do client %s: %w: código malformado", clientID, domain.ErrInvalidGrant)
	}
	code, err := uc.deps.Codes.Consume(ctx, tenant.ID, raw.Hash())
	if err != nil {
		return TokenOutput{}, fmt.Errorf("resgatando código do client %s: %w", clientID, err)
	}
	now := uc.deps.Clock.Now()
	if err := code.Redeem(clientID, in.RedirectURI, in.CodeVerifier, now); err != nil {
		return TokenOutput{}, fmt.Errorf("resgatando código do client %s: %w", clientID, err)
	}

	id, err := uc.deps.IDs.NewTokenID()
	if err != nil {
		return TokenOutput{}, fmt.Errorf("gerando jti no tenant %s: %w", tenant.ID, err)
	}
	token, err := domain.NewAuthorizationCodeToken(id, uc.deps.IssuerBase.ForTenant(tenant.Slug), code, now)
	if err != nil {
		return TokenOutput{}, fmt.Errorf("emitindo token a %s: %w", code.UserID, err)
	}
	signer := tokenSigner{keys: uc.deps.Keys, opener: uc.deps.Opener, signer: uc.deps.Signer}
	signed, err := signer.sign(ctx, tenant.ID, token, now)
	if err != nil {
		return TokenOutput{}, err
	}
	return TokenOutput{AccessToken: signed, TokenType: TokenTypeBearer, ExpiresIn: token.ExpiresIn(), Scope: token.Scope.String()}, nil
}

// identify devolve o client e os grants dele. Com segredo, o client é
// autenticado; sem segredo, ele precisa ser public (ADR 0010). Um
// confidential sem segredo é ErrInvalidClient.
func (uc *RedeemAuthorizationCode) identify(ctx context.Context, tenantID domain.TenantID, credentials ClientCredentials) (string, []string, error) {
	if credentials.Secret != "" {
		client, err := uc.deps.Clients.Authenticate(ctx, tenantID, credentials)
		if err != nil {
			return "", nil, fmt.Errorf("autenticando client no tenant %s: %w", tenantID, err)
		}
		return client.ID, client.GrantTypes, nil
	}
	client, err := uc.deps.Directory.Find(ctx, tenantID, credentials.ClientID)
	if err != nil {
		return "", nil, fmt.Errorf("identificando client no tenant %s: %w", tenantID, err)
	}
	if client.Type != ClientTypePublic {
		return "", nil, fmt.Errorf("identificando client %s: %w: confidential sem segredo", client.ID, ErrInvalidClient)
	}
	return client.ID, client.GrantTypes, nil
}

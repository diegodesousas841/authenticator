package application

import (
	"context"
	"errors"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// RevokeTokenInput é o pedido do /revoke (RFC 7009). O token_type_hint não
// entra: a forma do token já diz o tipo.
type RevokeTokenInput struct {
	Slug        string
	Credentials ClientCredentials
	Token       string
}

// RevokeTokenOutput é a resposta vazia de uma revogação.
type RevokeTokenOutput struct{}

// RevokeTokenDeps são as portas do RevokeToken.
type RevokeTokenDeps struct {
	Tenants TenantResolver
	// Clients autentica os clients confidential, e Directory identifica os
	// public.
	Clients   ClientAuthenticator
	Directory ClientDirectory
	Refresh   RefreshRevoker
}

// RevokeToken revoga a família de um refresh do client.
type RevokeToken struct {
	deps RevokeTokenDeps
}

// NewRevokeToken monta o caso de uso.
func NewRevokeToken(deps RevokeTokenDeps) *RevokeToken {
	return &RevokeToken{deps: deps}
}

// Execute identifica o client e revoga a família do refresh, se ele é do
// client. Um token desconhecido, de outro client ou sem forma conhecida não é
// erro (RFC 7009, seção 2.2): o client não tem o que corrigir. Devolve
// domain.ErrInvalidRequest sem token, ErrTenantNotFound, ErrInvalidClient e,
// para um access token, que não tem estado para revogar,
// domain.ErrUnsupportedTokenType.
func (uc *RevokeToken) Execute(ctx context.Context, in RevokeTokenInput) (RevokeTokenOutput, error) {
	tenant, err := uc.deps.Tenants.Resolve(ctx, in.Slug)
	if err != nil {
		return RevokeTokenOutput{}, fmt.Errorf("revogando no tenant %q: %w", in.Slug, err)
	}
	identifier := clientIdentifier{clients: uc.deps.Clients, directory: uc.deps.Directory}
	clientID, _, err := identifier.identify(ctx, tenant.ID, in.Credentials)
	if err != nil {
		return RevokeTokenOutput{}, err
	}
	if in.Token == "" {
		return RevokeTokenOutput{}, fmt.Errorf("%w: token ausente", domain.ErrInvalidRequest)
	}

	raw, ok := domain.ParseOpaqueToken(in.Token)
	if !ok {
		if domain.IsCompactJWT(in.Token) {
			return RevokeTokenOutput{}, fmt.Errorf("revogando token do client %s: %w", clientID, domain.ErrUnsupportedTokenType)
		}
		return RevokeTokenOutput{}, nil
	}
	family, _, err := uc.deps.Refresh.Find(ctx, tenant.ID, raw.Hash())
	switch {
	case errors.Is(err, domain.ErrInvalidGrant):
		return RevokeTokenOutput{}, nil
	case err != nil:
		return RevokeTokenOutput{}, fmt.Errorf("lendo o refresh do client %s: %w", clientID, err)
	case family.ClientID != clientID:
		return RevokeTokenOutput{}, nil
	}
	if err := uc.deps.Refresh.Revoke(ctx, tenant.ID, family.ID); err != nil {
		return RevokeTokenOutput{}, fmt.Errorf("revogando a família %s: %w", family.ID, err)
	}
	return RevokeTokenOutput{}, nil
}

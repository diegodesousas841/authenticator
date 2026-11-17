package application

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// RefreshTokenInput é o pedido de token com refresh_token. Scope vem vazio
// quando o client não pede menos permissões, e Resources, quando não repete a
// API.
type RefreshTokenInput struct {
	Slug         string
	Credentials  ClientCredentials
	RefreshToken string
	Scope        string
	Resources    []string
}

// RefreshTokenDeps são as portas do RefreshAccessToken.
type RefreshTokenDeps struct {
	Tenants TenantResolver
	// Clients autentica os clients confidential, e Directory identifica os
	// public e diz os scopes permitidos a cada um.
	Clients     ClientAuthenticator
	Directory   ClientDirectory
	Refresh     RefreshStore
	Permissions UserPermissionResolver
	Keys        KeySource
	IDs         TokenIDGenerator
	Opener      KeyOpener
	Signer      Signer
	IDSigner    IDTokenSigner
	Tokens      OpaqueTokenGenerator
	Clock       Clock
	IssuerBase  domain.IssuerBase
}

// RefreshAccessToken troca um refresh por um access token novo e pelo
// próximo refresh da família.
type RefreshAccessToken struct {
	deps RefreshTokenDeps
}

// NewRefreshAccessToken monta o caso de uso.
func NewRefreshAccessToken(deps RefreshTokenDeps) *RefreshAccessToken {
	return &RefreshAccessToken{deps: deps}
}

// Execute identifica o client, confere o refresh, recalcula as permissões que o
// usuário ainda tem e assina o token. Só então gira o refresh: um pedido que
// falha antes não o gasta. Um refresh já usado revoga a família inteira.
// Devolve ErrTenantNotFound, ErrInvalidClient, domain.ErrUnauthorizedClient,
// domain.ErrInvalidGrant, domain.ErrInvalidScope, domain.ErrInvalidTarget ou
// ErrSigningKeyNotFound, embrulhados.
func (uc *RefreshAccessToken) Execute(ctx context.Context, in RefreshTokenInput) (TokenOutput, error) {
	tenant, err := uc.deps.Tenants.Resolve(ctx, in.Slug)
	if err != nil {
		return TokenOutput{}, fmt.Errorf("renovando token no tenant %q: %w", in.Slug, err)
	}
	identifier := clientIdentifier{clients: uc.deps.Clients, directory: uc.deps.Directory}
	clientID, grants, err := identifier.identify(ctx, tenant.ID, in.Credentials)
	if err != nil {
		return TokenOutput{}, err
	}
	if err := domain.RequireGrant(grants, domain.GrantRefreshToken); err != nil {
		return TokenOutput{}, fmt.Errorf("renovando token do client %s: %w", clientID, err)
	}

	raw, ok := domain.ParseOpaqueToken(in.RefreshToken)
	if !ok {
		return TokenOutput{}, fmt.Errorf("renovando token do client %s: %w: refresh malformado", clientID, domain.ErrInvalidGrant)
	}
	requested, err := domain.ParseScope(in.Scope)
	if err != nil {
		return TokenOutput{}, fmt.Errorf("renovando token do client %s: %w", clientID, err)
	}
	family, token, err := uc.deps.Refresh.Find(ctx, tenant.ID, raw.Hash())
	if err != nil {
		return TokenOutput{}, fmt.Errorf("renovando token do client %s: %w", clientID, err)
	}
	now := uc.deps.Clock.Now()
	scope, err := family.Refresh(token, clientID, requested, in.Resources, now)
	if err != nil {
		return TokenOutput{}, uc.revokeOnReuse(ctx, family, err)
	}

	signed, idToken, issued, err := uc.sign(ctx, tenant, family, scope, now)
	if err != nil {
		return TokenOutput{}, err
	}
	next, err := uc.deps.Tokens.NewOpaqueToken()
	if err != nil {
		return TokenOutput{}, fmt.Errorf("gerando o refresh da família %s: %w", family.ID, err)
	}
	if err := uc.deps.Refresh.Rotate(ctx, tenant.ID, token.Hash, family.Issue(next.Hash(), now)); err != nil {
		return TokenOutput{}, uc.revokeOnReuse(ctx, family, fmt.Errorf("girando o refresh da família %s: %w", family.ID, err))
	}
	return TokenOutput{
		AccessToken: signed, TokenType: TokenTypeBearer, ExpiresIn: issued.ExpiresIn(), Scope: issued.Scope.String(),
		RefreshToken: next.Reveal(), IDToken: idToken,
	}, nil
}

// sign calcula o que o token ainda leva, assina o access token e, se ele tem
// openid, o id_token, sem nonce (OIDC Core, seção 12.2).
func (uc *RefreshAccessToken) sign(
	ctx context.Context, tenant Tenant, family domain.RefreshFamily, scope domain.Scope, now time.Time,
) (string, string, domain.AccessToken, error) {
	issuer := uc.deps.IssuerBase.ForTenant(tenant.Slug)
	granted, err := uc.grant(ctx, tenant, issuer, family, scope)
	if err != nil {
		return "", "", domain.AccessToken{}, err
	}
	id, err := uc.deps.IDs.NewTokenID()
	if err != nil {
		return "", "", domain.AccessToken{}, fmt.Errorf("gerando jti no tenant %s: %w", tenant.ID, err)
	}
	token, err := domain.NewRefreshedToken(id, issuer, family, granted, now)
	if err != nil {
		return "", "", domain.AccessToken{}, fmt.Errorf("renovando token de %s: %w", family.UserID, err)
	}
	signer := tokenSigner{keys: uc.deps.Keys, opener: uc.deps.Opener, signer: uc.deps.Signer, ids: uc.deps.IDSigner}
	signed, err := signer.sign(ctx, tenant.ID, token, now)
	if err != nil {
		return "", "", domain.AccessToken{}, err
	}
	if !granted.HasOpenID() {
		return signed, "", token, nil
	}
	login := domain.NewIDToken(issuer, family.UserID, family.ClientID, family.AuthTime, domain.Nonce{}, now)
	idToken, err := signer.signIDToken(ctx, tenant.ID, login, now)
	if err != nil {
		return "", "", domain.AccessToken{}, err
	}
	return signed, idToken, token, nil
}

// grant calcula as permissões que o usuário ainda tem, dentro de scope e dos
// scopes permitidos ao client, somadas aos scopes do OIDC de scope. Uma família
// do próprio issuer, ou sem permissões, não consulta o access: o padrão do
// client não entra num refresh.
func (uc *RefreshAccessToken) grant(
	ctx context.Context, tenant Tenant, issuer domain.Issuer, family domain.RefreshFamily, scope domain.Scope,
) (domain.Scope, error) {
	identity, requested := scope.Identity(), scope.Permissions()
	if family.Resource == issuer.AsResource() || requested.IsEmpty() {
		return identity, nil
	}
	client, err := uc.deps.Directory.Find(ctx, tenant.ID, family.ClientID)
	if err != nil {
		return domain.Scope{}, fmt.Errorf("lendo o client da família %s: %w", family.ID, err)
	}
	permissions, err := uc.deps.Permissions.ResolveForUser(ctx, UserPermissionsRequest{
		TenantID: tenant.ID, Audience: family.Resource, UserID: family.UserID, Requested: requested, Allowed: client.AllowedScopes,
	})
	if err != nil {
		return domain.Scope{}, fmt.Errorf("calculando permissões de %s em %s: %w", family.UserID, family.Resource, err)
	}
	return permissions.Union(identity), nil
}

// revokeOnReuse revoga a família quando err é um reuso de refresh, e devolve
// err.
func (uc *RefreshAccessToken) revokeOnReuse(ctx context.Context, family domain.RefreshFamily, err error) error {
	if !errors.Is(err, domain.ErrRefreshTokenReused) {
		return err
	}
	if revokeErr := uc.deps.Refresh.Revoke(ctx, family.TenantID, family.ID); revokeErr != nil {
		return fmt.Errorf("revogando a família %s depois do reuso: %w", family.ID, revokeErr)
	}
	return err
}

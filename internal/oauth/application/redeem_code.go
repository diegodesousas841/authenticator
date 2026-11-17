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
	IDSigner   IDTokenSigner
	Clock      Clock
	IssuerBase domain.IssuerBase
	// Families, FamilyIDs e Tokens abrem a família de refresh do client que
	// tem o grant refresh_token.
	Families  RefreshCreator
	FamilyIDs FamilyIDGenerator
	Tokens    OpaqueTokenGenerator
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
// PKCE, assina o token com a chave ativa, assina o id_token se o código tem
// openid e, se o client tem o grant refresh_token, abre a família de refresh. O código é consumido antes das
// conferências: uma tentativa errada também o gasta. Devolve
// ErrTenantNotFound, ErrInvalidClient, domain.ErrUnauthorizedClient,
// domain.ErrInvalidGrant ou ErrSigningKeyNotFound, embrulhados.
func (uc *RedeemAuthorizationCode) Execute(ctx context.Context, in AuthorizationCodeInput) (TokenOutput, error) {
	tenant, err := uc.deps.Tenants.Resolve(ctx, in.Slug)
	if err != nil {
		return TokenOutput{}, fmt.Errorf("resgatando código no tenant %q: %w", in.Slug, err)
	}
	identifier := clientIdentifier{clients: uc.deps.Clients, directory: uc.deps.Directory}
	clientID, grants, err := identifier.identify(ctx, tenant.ID, in.Credentials)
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
	issuer := uc.deps.IssuerBase.ForTenant(tenant.Slug)
	token, err := domain.NewAuthorizationCodeToken(id, issuer, code, now)
	if err != nil {
		return TokenOutput{}, fmt.Errorf("emitindo token a %s: %w", code.UserID, err)
	}
	signer := tokenSigner{keys: uc.deps.Keys, opener: uc.deps.Opener, signer: uc.deps.Signer, ids: uc.deps.IDSigner}
	signed, err := signer.sign(ctx, tenant.ID, token, now)
	if err != nil {
		return TokenOutput{}, err
	}
	var idToken string
	if code.Scope.HasOpenID() {
		login := domain.NewIDToken(issuer, code.UserID, code.ClientID, code.AuthTime, code.Nonce, now)
		if idToken, err = signer.signIDToken(ctx, tenant.ID, login, now); err != nil {
			return TokenOutput{}, err
		}
	}
	refresh := refreshIssuer{families: uc.deps.Families, ids: uc.deps.FamilyIDs, tokens: uc.deps.Tokens}
	refreshToken, err := refresh.open(ctx, grants, code, now)
	if err != nil {
		return TokenOutput{}, err
	}
	return TokenOutput{
		AccessToken: signed, TokenType: TokenTypeBearer, ExpiresIn: token.ExpiresIn(), Scope: token.Scope.String(),
		RefreshToken: refreshToken, IDToken: idToken,
	}, nil
}

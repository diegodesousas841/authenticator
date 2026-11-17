package application

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// ErrUnverifiedToken indica um token que não é um access token assinado por
// nenhuma das chaves dadas. Não chega à API: o token só está inativo.
var ErrUnverifiedToken = errors.New("token sem assinatura válida")

// AccessTokenClaims são os claims de um access token cuja assinatura conferiu.
type AccessTokenClaims struct {
	ID        string
	Issuer    string
	Subject   string
	Audience  string
	ClientID  string
	Scope     string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// Verifier confere access tokens (veja ADR 0007).
type Verifier interface {
	// Verify devolve os claims de raw se ele é um access token assinado por
	// uma de keys. Devolve ErrUnverifiedToken se não é. Não confere o iss nem
	// o exp.
	Verify(raw string, keys []domain.PublicKey) (AccessTokenClaims, error)
}

// IntrospectTokenInput é o pedido do /introspect (RFC 7662). O
// token_type_hint não entra: a forma do token já diz o tipo.
type IntrospectTokenInput struct {
	Slug        string
	Credentials ClientCredentials
	Token       string
}

// IntrospectTokenOutput descreve o token. Um token inativo é só Active false,
// sem nenhum outro campo (RFC 7662, seção 2.2).
type IntrospectTokenOutput struct {
	Active bool
	// TokenType é Bearer num access token, e vazio num refresh.
	TokenType string
	Scope     string
	ClientID  string
	Subject   string
	Audience  string
	Issuer    string
	// TokenID é o jti de um access token.
	TokenID   string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// IntrospectTokenDeps são as portas do IntrospectToken.
type IntrospectTokenDeps struct {
	Tenants    TenantResolver
	Clients    ClientAuthenticator
	Refresh    RefreshFinder
	Keys       KeySource
	Verifier   Verifier
	Clock      Clock
	IssuerBase domain.IssuerBase
	// Policy diz quais chaves estão publicadas, as únicas que validam um
	// access token.
	Policy domain.RotationPolicy
}

// IntrospectToken diz a um client confidential se um token está ativo.
type IntrospectToken struct {
	deps IntrospectTokenDeps
}

// NewIntrospectToken monta o caso de uso.
func NewIntrospectToken(deps IntrospectTokenDeps) *IntrospectToken {
	return &IntrospectToken{deps: deps}
}

// Execute autentica o client, que precisa ser confidential, e descreve o
// token. Um access token está ativo se uma chave publicada o assinou, o iss é
// o do tenant e o exp não passou; um refresh, se é do client, não foi usado e
// a família não venceu. Devolve domain.ErrInvalidRequest sem token,
// ErrTenantNotFound e ErrInvalidClient, embrulhados.
func (uc *IntrospectToken) Execute(ctx context.Context, in IntrospectTokenInput) (IntrospectTokenOutput, error) {
	tenant, err := uc.deps.Tenants.Resolve(ctx, in.Slug)
	if err != nil {
		return IntrospectTokenOutput{}, fmt.Errorf("inspecionando no tenant %q: %w", in.Slug, err)
	}
	client, err := uc.deps.Clients.Authenticate(ctx, tenant.ID, in.Credentials)
	if err != nil {
		return IntrospectTokenOutput{}, fmt.Errorf("autenticando client no tenant %s: %w", tenant.ID, err)
	}
	if in.Token == "" {
		return IntrospectTokenOutput{}, fmt.Errorf("%w: token ausente", domain.ErrInvalidRequest)
	}

	issuer := uc.deps.IssuerBase.ForTenant(tenant.Slug)
	now := uc.deps.Clock.Now()
	if raw, ok := domain.ParseOpaqueToken(in.Token); ok {
		return uc.refresh(ctx, tenant.ID, client.ID, issuer, raw, now)
	}
	if domain.IsCompactJWT(in.Token) {
		return uc.accessToken(ctx, tenant.ID, issuer, in.Token, now)
	}
	return IntrospectTokenOutput{}, nil
}

// refresh descreve o refresh raw, ativo só para o client dono dele.
func (uc *IntrospectToken) refresh(
	ctx context.Context, tenantID domain.TenantID, clientID string, issuer domain.Issuer, raw domain.OpaqueToken, now time.Time,
) (IntrospectTokenOutput, error) {
	family, token, err := uc.deps.Refresh.Find(ctx, tenantID, raw.Hash())
	switch {
	case errors.Is(err, domain.ErrInvalidGrant):
		return IntrospectTokenOutput{}, nil
	case err != nil:
		return IntrospectTokenOutput{}, fmt.Errorf("lendo o refresh no tenant %s: %w", tenantID, err)
	}
	// As regras de uma troca são as de um refresh ativo: do client, não
	// usado e da família ainda viva.
	if _, err := family.Refresh(token, clientID, domain.Scope{}, nil, now); err != nil {
		return IntrospectTokenOutput{}, nil //nolint:nilerr // um refresh que não serve está só inativo (RFC 7662).
	}
	return IntrospectTokenOutput{
		Active: true, Scope: family.Scope.String(), ClientID: family.ClientID, Subject: family.UserID,
		Audience: family.Resource.String(), Issuer: issuer.String(), IssuedAt: token.CreatedAt, ExpiresAt: family.ExpiresAt,
	}, nil
}

// accessToken descreve o access token raw, ativo se uma chave publicada o
// assinou para o issuer do tenant e ele não venceu.
func (uc *IntrospectToken) accessToken(ctx context.Context, tenantID domain.TenantID, issuer domain.Issuer, raw string, now time.Time) (IntrospectTokenOutput, error) {
	keys, err := uc.deps.Keys.Keys(ctx, tenantID)
	if err != nil {
		return IntrospectTokenOutput{}, fmt.Errorf("lendo as chaves do tenant %s: %w", tenantID, err)
	}
	var public []domain.PublicKey
	for _, key := range domain.NewKeyRing(keys).Published(now, uc.deps.Policy) {
		public = append(public, key.PublicKey)
	}
	claims, err := uc.deps.Verifier.Verify(raw, public)
	if err != nil || claims.Issuer != issuer.String() || !now.Before(claims.ExpiresAt) {
		return IntrospectTokenOutput{}, nil //nolint:nilerr // um token que não confere está só inativo (RFC 7662).
	}
	return IntrospectTokenOutput{
		Active: true, TokenType: TokenTypeBearer, Scope: claims.Scope, ClientID: claims.ClientID, Subject: claims.Subject,
		Audience: claims.Audience, Issuer: claims.Issuer, TokenID: claims.ID, IssuedAt: claims.IssuedAt, ExpiresAt: claims.ExpiresAt,
	}, nil
}

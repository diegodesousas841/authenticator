package domain

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// RefreshFamilyLifetime é a vida de uma família de refresh tokens, contada da
// troca do código. A rotação não a estende (veja ADR 0007).
const RefreshFamilyLifetime = 30 * 24 * time.Hour

// GrantRefreshToken troca um refresh token por um access token novo.
const GrantRefreshToken GrantType = "refresh_token"

// ErrInvalidFamilyID indica um ID de família fora da forma canônica de UUID.
const ErrInvalidFamilyID Error = "invalid_refresh_family_id"

// ErrRefreshTokenReused indica um refresh já trocado apresentado de novo: ou
// ele vazou, ou o client o usou duas vezes. Vem junto de ErrInvalidGrant, e
// quem o recebe revoga a família inteira.
var ErrRefreshTokenReused = errors.New("refresh token já usado")

// FamilyID identifica uma família de refresh tokens: todos os que saíram de
// uma mesma troca de código. Quem gera o valor é a infraestrutura; o domínio só
// o valida.
type FamilyID struct {
	value string
}

// ParseFamilyID valida raw e o devolve como FamilyID.
func ParseFamilyID(raw string) (FamilyID, error) {
	if !uuidPattern.MatchString(raw) {
		return FamilyID{}, fmt.Errorf("%w: %q", ErrInvalidFamilyID, raw)
	}
	return FamilyID{value: raw}, nil
}

func (id FamilyID) String() string {
	return id.value
}

// RefreshFamily é o que o usuário concedeu ao client na troca do código, e que
// cada refresh da família pode renovar até ExpiresAt.
type RefreshFamily struct {
	ID        FamilyID
	TenantID  TenantID
	ClientID  string
	UserID    string
	Resource  Resource
	Scope     Scope
	AuthTime  time.Time
	CreatedAt time.Time
	ExpiresAt time.Time
}

// NewRefreshFamily abre a família do código resgatado em now.
func NewRefreshFamily(id FamilyID, code AuthorizationCode, now time.Time) RefreshFamily {
	return RefreshFamily{
		ID: id, TenantID: code.TenantID, ClientID: code.ClientID, UserID: code.UserID, Resource: code.Resource,
		Scope: code.Scope, AuthTime: code.AuthTime, CreatedAt: now, ExpiresAt: now.Add(RefreshFamilyLifetime),
	}
}

// RefreshToken é um refresh da família. O Hash é a única forma dele no banco, e
// Used diz se ele já foi trocado por outro.
type RefreshToken struct {
	Hash      TokenHash
	FamilyID  FamilyID
	CreatedAt time.Time
	Used      bool
}

// Issue emite o refresh de hash hash na família.
func (f RefreshFamily) Issue(hash TokenHash, now time.Time) RefreshToken {
	return RefreshToken{Hash: hash, FamilyID: f.ID, CreatedAt: now}
}

// Refresh confere a troca de token pelo client e devolve as permissões a pedir:
// as da família, ou as de requested, que só podem reduzi-las. resources são os
// valores do parâmetro resource, que pode faltar, mas, se vier, é a API da
// família. Uma família vencida, de outro client ou um refresh já usado são
// ErrInvalidGrant; o refresh usado vem também com ErrRefreshTokenReused.
func (f RefreshFamily) Refresh(token RefreshToken, clientID string, requested Scope, resources []string, now time.Time) (Scope, error) {
	if !now.Before(f.ExpiresAt) {
		return Scope{}, fmt.Errorf("%w: família %s venceu em %s", ErrInvalidGrant, f.ID, f.ExpiresAt)
	}
	if clientID != f.ClientID {
		return Scope{}, fmt.Errorf("%w: refresh de outro client", ErrInvalidGrant)
	}
	if token.Used {
		return Scope{}, fmt.Errorf("%w: %w na família %s", ErrInvalidGrant, ErrRefreshTokenReused, f.ID)
	}
	if len(resources) > 0 {
		resource, err := ParseResource(resources)
		if err != nil {
			return Scope{}, err
		}
		if resource != f.Resource {
			return Scope{}, fmt.Errorf("%w: a família é de %s, não de %s", ErrInvalidTarget, f.Resource, resource)
		}
	}
	if requested.IsEmpty() {
		return f.Scope, nil
	}
	for _, token := range requested.tokens {
		if !f.Scope.has(token) {
			return Scope{}, fmt.Errorf("%w: %q não está na família %s", ErrInvalidScope, token, f.ID)
		}
	}
	return requested, nil
}

// NewRefreshedToken monta o access token do usuário da família com scope, as
// permissões que ele ainda tem. Sem nenhuma, é ErrInvalidScope.
func NewRefreshedToken(id TokenID, issuer Issuer, f RefreshFamily, scope Scope, now time.Time) (AccessToken, error) {
	token, err := NewClientCredentialsToken(id, issuer, f.ClientID, f.Resource, scope, now)
	if err != nil {
		return AccessToken{}, err
	}
	token.Subject = f.UserID
	return token, nil
}

// ErrUnsupportedTokenType indica um token que o /revoke não revoga: o access
// token é um JWT sem estado, que só deixa de valer no exp (RFC 7009, seção
// 2.2.1).
const ErrUnsupportedTokenType Error = "unsupported_token_type"

// jwsCompactParts são as partes de um JWS compacto: cabeçalho, payload e
// assinatura (RFC 7515, seção 7.1).
const jwsCompactParts = 3

// base64URLPart é uma parte não vazia em BASE64URL sem preenchimento.
var base64URLPart = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// IsCompactJWT diz se raw tem a forma de um JWS compacto, como os access
// tokens. Não confere a assinatura: só separa um access token de um opaco.
func IsCompactJWT(raw string) bool {
	parts := strings.Split(raw, ".")
	if len(parts) != jwsCompactParts {
		return false
	}
	for _, part := range parts {
		if !base64URLPart.MatchString(part) {
			return false
		}
	}
	return true
}

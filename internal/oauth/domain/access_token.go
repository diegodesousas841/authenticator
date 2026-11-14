package domain

import (
	"errors"
	"fmt"
	"time"
)

// AccessTokenLifetime é a vida do access token (veja ADR 0007). Curta, porque
// uma mudança de papel só vale no próximo token (veja ADR 0006).
const AccessTokenLifetime = 10 * time.Minute

// ErrInvalidTokenID indica um ID de token fora da forma canônica de UUID.
const ErrInvalidTokenID Error = "invalid_token_id"

// errEmptyClientID é uma invariante: o client vem autenticado do contexto
// client.
var errEmptyClientID = errors.New("client do token vazio")

// TokenID identifica um token emitido, o claim jti. Quem gera o valor é a
// infraestrutura; o domínio só o valida.
type TokenID struct {
	value string
}

// ParseTokenID valida raw e o devolve como TokenID.
func ParseTokenID(raw string) (TokenID, error) {
	if !uuidPattern.MatchString(raw) {
		return TokenID{}, fmt.Errorf("%w: %q", ErrInvalidTokenID, raw)
	}
	return TokenID{value: raw}, nil
}

func (id TokenID) String() string {
	return id.value
}

// AccessToken são os claims de um access token no perfil do RFC 9068 (veja
// ADR 0007). Quem o assina e o codifica como JWT é a infraestrutura. Os
// instantes ficam em segundos inteiros, a precisão do JWT.
type AccessToken struct {
	ID       TokenID
	Issuer   Issuer
	Subject  string
	Audience Resource
	ClientID string
	// Scope são as permissões efetivas do token na API do Audience.
	Scope     Scope
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// NewClientCredentialsToken monta o token que um client recebe em nome dele
// mesmo: o sub é o próprio client_id (RFC 9068, seção 2.2). Um token sem
// nenhuma permissão não serve para nada, e o RFC 6749 manda recusar o pedido
// com ErrInvalidScope.
func NewClientCredentialsToken(id TokenID, issuer Issuer, clientID string, audience Resource, scope Scope, now time.Time) (AccessToken, error) {
	if clientID == "" {
		return AccessToken{}, errEmptyClientID
	}
	if scope.IsEmpty() {
		return AccessToken{}, fmt.Errorf("%w: nenhuma permissão em %s", ErrInvalidScope, audience)
	}
	issuedAt := now.Truncate(time.Second)
	return AccessToken{
		ID:        id,
		Issuer:    issuer,
		Subject:   clientID,
		Audience:  audience,
		ClientID:  clientID,
		Scope:     scope,
		IssuedAt:  issuedAt,
		ExpiresAt: issuedAt.Add(AccessTokenLifetime),
	}, nil
}

// ExpiresIn é a vida do token, o expires_in da resposta do /token.
func (t AccessToken) ExpiresIn() time.Duration {
	return t.ExpiresAt.Sub(t.IssuedAt)
}

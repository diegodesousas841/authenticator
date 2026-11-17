package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

const (
	// ErrInvalidClient indica uma autenticação de client recusada, sem dizer
	// o motivo. É o invalid_client do RFC 6749.
	ErrInvalidClient domain.Error = "invalid_client"
	// ErrSigningKeyNotFound indica um tenant sem chave que assine agora: ele
	// ainda não ganhou a primeira chave pela administração.
	ErrSigningKeyNotFound domain.Error = "signing_key_not_found"
)

// ClientCredentials são o client_id e o segredo que o client apresenta, por
// client_secret_basic ou client_secret_post. Formatadas, não mostram o
// segredo.
type ClientCredentials struct {
	ClientID string
	Secret   string
}

func (c ClientCredentials) String() string {
	return fmt.Sprintf("{ClientID:%s Secret:%s}", c.ClientID, redacted)
}

// GoString cobre o %#v, que ignora String.
func (c ClientCredentials) GoString() string {
	return c.String()
}

// ClientScope é um scope do client como o contexto client o guarda: uma
// permissão de uma API.
type ClientScope struct {
	APIID      string
	Permission string
}

// AuthenticatedClient é o client que apresentou credenciais válidas.
type AuthenticatedClient struct {
	ID         string
	GrantTypes []string
	// DefaultScopes são os scopes que o client recebe quando não pede nenhum.
	DefaultScopes []ClientScope
}

// ClientAuthenticator confere as credenciais de um client no contexto client.
type ClientAuthenticator interface {
	// Authenticate devolve o client do tenant. Devolve ErrInvalidClient para
	// qualquer credencial recusada: client inexistente, do tipo public ou
	// segredo errado.
	Authenticate(ctx context.Context, tenantID domain.TenantID, credentials ClientCredentials) (AuthenticatedClient, error)
}

// ClientPermissionsRequest pede as permissões de um client em nome dele
// mesmo, na API do Audience.
type ClientPermissionsRequest struct {
	TenantID  domain.TenantID
	Audience  domain.Resource
	ClientID  string
	Requested domain.Scope
	Defaults  []ClientScope
}

// PermissionResolver calcula as permissões efetivas no contexto access (veja
// ADR 0006).
type PermissionResolver interface {
	// ResolveForClient devolve as permissões dos papéis do client limitadas ao
	// pedido, ou aos scopes padrão do client na API se o pedido vier vazio. Um
	// token pedido que não é permissão da API só não entra no resultado.
	// Devolve domain.ErrInvalidTarget se o audience não é uma API do tenant.
	ResolveForClient(ctx context.Context, req ClientPermissionsRequest) (domain.Scope, error)
}

// TokenIDGenerator gera o jti de cada token.
type TokenIDGenerator interface {
	NewTokenID() (domain.TokenID, error)
}

// KeyOpener decifra chaves privadas com a chave mestra.
type KeyOpener interface {
	// Open decifra a chave id do tenant. Falha se o texto cifrado não é dessa
	// chave.
	Open(tenantID domain.TenantID, id domain.KeyID, sealed domain.SealedPrivateKey) (PrivateKey, error)
}

// SignerKey é a chave que assina um token: o kid do cabeçalho, o algoritmo e a
// parte privada em claro, que só existe durante a assinatura.
type SignerKey struct {
	ID        domain.KeyID
	Algorithm domain.Algorithm
	Private   PrivateKey
}

// Signer assina tokens (veja ADR 0007).
type Signer interface {
	// Sign devolve token como JWT compacto, assinado com key.
	Sign(token domain.AccessToken, key SignerKey) (string, error)
}

// IDTokenSigner assina id_tokens (veja ADR 0007).
type IDTokenSigner interface {
	// SignIDToken devolve token como JWT compacto, assinado com key.
	SignIDToken(token domain.IDToken, key SignerKey) (string, error)
}

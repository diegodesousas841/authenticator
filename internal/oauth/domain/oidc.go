package domain

import (
	"fmt"
	"slices"
	"time"
)

// ScopeOpenID pede o login do OpenID Connect: com ele, o client recebe o
// id_token e pode chamar o /userinfo.
const ScopeOpenID = "openid"

// identityScopes são os scopes do OIDC que o authenticator conhece, em ordem
// alfabética. Não são permissões de nenhuma API: quem os trata é o oauth.
var identityScopes = []string{"email", ScopeOpenID, "profile"}

// HasOpenID diz se o scope pede o login do OIDC.
func (s Scope) HasOpenID() bool {
	return s.has(ScopeOpenID)
}

// Identity devolve os scopes do OIDC de s. Sem openid, nenhum vale: profile e
// email sozinhos não são OIDC.
func (s Scope) Identity() Scope {
	if !s.HasOpenID() {
		return Scope{}
	}
	var tokens []string
	for _, token := range identityScopes {
		if s.has(token) {
			tokens = append(tokens, token)
		}
	}
	return Scope{tokens: tokens}
}

// Permissions devolve s sem os scopes do OIDC de Identity: o que o access
// trata como permissões.
func (s Scope) Permissions() Scope {
	identity := s.Identity()
	var tokens []string
	for _, token := range s.tokens {
		if !identity.has(token) {
			tokens = append(tokens, token)
		}
	}
	return Scope{tokens: tokens}
}

// Union devolve os tokens de s e de other, sem repetição e em ordem.
func (s Scope) Union(other Scope) Scope {
	tokens := slices.Compact(slices.Sorted(slices.Values(append(slices.Clone(s.tokens), other.tokens...))))
	if len(tokens) == 0 {
		return Scope{}
	}
	return Scope{tokens: tokens}
}

// AsResource devolve o próprio issuer como a API do token: o access token de
// um login do OIDC sem resource, que só serve ao /userinfo.
func (i Issuer) AsResource() Resource {
	return Resource(i)
}

// ChooseResource lê o parâmetro resource. Sem ele, um pedido com openid fica
// com o próprio issuer; sem ele e sem openid, é ErrInvalidTarget, como em
// ParseResource.
func ChooseResource(values []string, scope Scope, issuer Issuer) (Resource, error) {
	if len(values) == 0 && scope.HasOpenID() {
		return issuer.AsResource(), nil
	}
	return ParseResource(values)
}

// MaxNonceLength limita o nonce, que volta inteiro no id_token.
const MaxNonceLength = 2048

// Nonce é o valor que o client manda no /authorize e recebe de volta no
// id_token, contra a repetição de um id_token (OIDC Core, seção 3.1.2.1).
type Nonce struct {
	value string
}

// ParseNonce aceita um nonce vazio ou de caracteres ASCII visíveis e espaço.
// Devolve ErrInvalidRequest.
func ParseNonce(raw string) (Nonce, error) {
	if len(raw) > MaxNonceLength {
		return Nonce{}, fmt.Errorf("%w: nonce com mais de %d caracteres", ErrInvalidRequest, MaxNonceLength)
	}
	for _, c := range []byte(raw) {
		if c < ' ' || c > '~' {
			return Nonce{}, fmt.Errorf("%w: nonce com caractere de controle", ErrInvalidRequest)
		}
	}
	return Nonce{value: raw}, nil
}

func (n Nonce) String() string {
	return n.value
}

// IDTokenLifetime é a vida do id_token: só o tempo de o client o validar no
// login.
const IDTokenLifetime = 10 * time.Minute

// IDToken são os claims do id_token (OIDC Core, seção 2). Quem o assina é a
// infraestrutura. Os claims de perfil não entram: saem no /userinfo.
type IDToken struct {
	Issuer Issuer
	// Subject é o usuário, e Audience, o client que fez o login.
	Subject   string
	Audience  string
	IssuedAt  time.Time
	ExpiresAt time.Time
	AuthTime  time.Time
	// Nonce fica vazio no id_token de um refresh (OIDC Core, seção 12.2).
	Nonce Nonce
}

// NewIDToken monta o id_token do usuário que entrou em authTime pelo client.
func NewIDToken(issuer Issuer, userID, clientID string, authTime time.Time, nonce Nonce, now time.Time) IDToken {
	issuedAt := now.Truncate(time.Second)
	return IDToken{
		Issuer: issuer, Subject: userID, Audience: clientID, IssuedAt: issuedAt,
		ExpiresAt: issuedAt.Add(IDTokenLifetime), AuthTime: authTime, Nonce: nonce,
	}
}

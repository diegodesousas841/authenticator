package domain

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// Códigos de erro do /token. Os valores são os do RFC 6749 (seção 5.2) e do
// RFC 8707, que quem implementa OAuth já reconhece.
const (
	// ErrInvalidRequest indica um pedido sem um parâmetro obrigatório ou com
	// um parâmetro repetido ou malformado.
	ErrInvalidRequest Error = "invalid_request"
	// ErrUnsupportedGrantType indica um grant que o authenticator não emite.
	ErrUnsupportedGrantType Error = "unsupported_grant_type"
	// ErrUnauthorizedClient indica um client que não tem o grant pedido.
	ErrUnauthorizedClient Error = "unauthorized_client"
	// ErrInvalidScope indica um scope malformado ou que não dá nenhuma
	// permissão ao token.
	ErrInvalidScope Error = "invalid_scope"
	// ErrInvalidTarget indica um resource ausente, repetido, malformado ou que
	// não é uma API do tenant.
	ErrInvalidTarget Error = "invalid_target"
)

// GrantType é o fluxo pelo qual o client pede o token.
type GrantType string

// GrantClientCredentials é o acesso da aplicação em nome dela mesma.
const GrantClientCredentials GrantType = "client_credentials"

// ParseGrantType valida o grant_type do pedido.
func ParseGrantType(raw string) (GrantType, error) {
	switch grant := GrantType(raw); grant {
	case "":
		return "", fmt.Errorf("%w: grant_type ausente", ErrInvalidRequest)
	case GrantClientCredentials, GrantAuthorizationCode, GrantRefreshToken:
		return grant, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedGrantType, raw)
	}
}

// RequireGrant confere se grant está entre os grants do client. Devolve
// ErrUnauthorizedClient.
func RequireGrant(allowed []string, grant GrantType) error {
	if !slices.Contains(allowed, string(grant)) {
		return fmt.Errorf("%w: sem o grant %s", ErrUnauthorizedClient, grant)
	}
	return nil
}

// MaxScopeTokens limita os tokens de um scope, para que um pedido não faça o
// authenticator calcular permissões sem fim.
const MaxScopeTokens = 200

// scopeTokenDelimiter separa os tokens do parâmetro scope (RFC 6749, seção 3.3).
const scopeTokenDelimiter = " "

// Scope são os tokens do parâmetro scope, sem repetição, em ordem alfabética.
// O domínio confere só a sintaxe do RFC 6749: quem diz se um token é uma
// permissão da API é o contexto access.
type Scope struct {
	tokens []string
}

// ParseScope lê o parâmetro scope. Vazio, é um scope sem tokens: o client não
// pediu nenhum. Devolve ErrInvalidScope.
func ParseScope(raw string) (Scope, error) {
	if raw == "" {
		return Scope{}, nil
	}
	return NewScope(strings.Split(raw, scopeTokenDelimiter))
}

// NewScope valida cada token e devolve o Scope. Devolve ErrInvalidScope.
func NewScope(tokens []string) (Scope, error) {
	if len(tokens) > MaxScopeTokens {
		return Scope{}, fmt.Errorf("%w: mais de %d tokens", ErrInvalidScope, MaxScopeTokens)
	}
	for _, token := range tokens {
		if !isScopeToken(token) {
			return Scope{}, fmt.Errorf("%w: token %q", ErrInvalidScope, token)
		}
	}
	sorted := slices.Clone(tokens)
	slices.Sort(sorted)
	return Scope{tokens: slices.Compact(sorted)}, nil
}

// isScopeToken aplica o scope-token do RFC 6749: um ou mais caracteres ASCII
// visíveis, menos aspas e barra invertida.
func isScopeToken(token string) bool {
	if token == "" {
		return false
	}
	for _, c := range []byte(token) {
		if c < '!' || c > '~' || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

// Tokens devolve os tokens em ordem alfabética, ou nil num scope vazio.
func (s Scope) Tokens() []string {
	return slices.Clone(s.tokens)
}

// has diz se token está no scope.
func (s Scope) has(token string) bool {
	_, found := slices.BinarySearch(s.tokens, token)
	return found
}

// IsEmpty diz se o scope não tem nenhum token.
func (s Scope) IsEmpty() bool {
	return len(s.tokens) == 0
}

// String devolve o scope como o claim e a resposta do /token o levam.
func (s Scope) String() string {
	return strings.Join(s.tokens, scopeTokenDelimiter)
}

// MaxResourceLength limita o parâmetro resource, que é o aud do token.
const MaxResourceLength = 2048

// Resource é a API para a qual o client pede o token, o parâmetro resource do
// RFC 8707, que vira o aud. O nome de uma permissão se repete entre APIs, por
// isso o scope sozinho não diz a API.
type Resource struct {
	value string
}

// ParseResource lê os valores do parâmetro resource. O token tem um só aud,
// então o pedido traz exatamente um: uma URI absoluta sem fragmento. Se ela é
// uma API do tenant, quem confere é o contexto access. Devolve
// ErrInvalidTarget.
func ParseResource(values []string) (Resource, error) {
	if len(values) != 1 {
		return Resource{}, fmt.Errorf("%w: %d valores de resource, quer 1", ErrInvalidTarget, len(values))
	}
	raw := values[0]
	if len(raw) > MaxResourceLength {
		return Resource{}, fmt.Errorf("%w: resource com mais de %d caracteres", ErrInvalidTarget, MaxResourceLength)
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Fragment != "" || strings.Contains(raw, "#") {
		return Resource{}, fmt.Errorf("%w: resource %q não é uma URI absoluta sem fragmento", ErrInvalidTarget, raw)
	}
	return Resource{value: raw}, nil
}

func (r Resource) String() string {
	return r.value
}

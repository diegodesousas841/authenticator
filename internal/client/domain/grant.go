package domain

import (
	"fmt"
	"slices"
)

// ClientType diz se o client guarda um segredo.
type ClientType string

const (
	// ClientTypeConfidential roda num servidor e guarda um segredo.
	ClientTypeConfidential ClientType = "confidential"
	// ClientTypePublic roda no navegador ou no aparelho e não tem como guardar
	// segredo: SPAs e apps nativos.
	ClientTypePublic ClientType = "public"
)

// ErrInvalidClientType indica um tipo diferente de confidential e public.
const ErrInvalidClientType Error = "invalid_client_type"

// ParseClientType valida raw e o devolve como ClientType.
func ParseClientType(raw string) (ClientType, error) {
	switch t := ClientType(raw); t {
	case ClientTypeConfidential, ClientTypePublic:
		return t, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidClientType, raw)
	}
}

// GrantType é um dos fluxos do perfil da ADR 0007.
type GrantType string

const (
	// GrantAuthorizationCode é o login do usuário pelo navegador, com PKCE.
	GrantAuthorizationCode GrantType = "authorization_code"
	// GrantClientCredentials é o acesso da aplicação em nome dela mesma.
	GrantClientCredentials GrantType = "client_credentials"
	// GrantRefreshToken troca um refresh token por um access token novo.
	GrantRefreshToken GrantType = "refresh_token"
)

// knownGrants são os grants da ADR 0007, na ordem canônica. Implicit e
// password ficam de fora, como no OAuth 2.1.
var knownGrants = []GrantType{GrantAuthorizationCode, GrantClientCredentials, GrantRefreshToken}

const (
	// ErrGrantTypesRequired indica uma lista de grants vazia.
	ErrGrantTypesRequired Error = "grant_types_required"
	// ErrUnknownGrantType indica um grant fora do perfil.
	ErrUnknownGrantType Error = "unknown_grant_type"
	// ErrDuplicateGrantType indica um grant repetido na lista.
	ErrDuplicateGrantType Error = "duplicate_grant_type"
)

// GrantTypes são os grants que um client pode usar, sem repetição e na ordem
// canônica.
type GrantTypes struct {
	list []GrantType
}

// ParseGrantTypes valida raw e o devolve como GrantTypes.
func ParseGrantTypes(raw []string) (GrantTypes, error) {
	if len(raw) == 0 {
		return GrantTypes{}, ErrGrantTypesRequired
	}
	seen := make(map[GrantType]bool, len(raw))
	for _, r := range raw {
		grant := GrantType(r)
		if !slices.Contains(knownGrants, grant) {
			return GrantTypes{}, fmt.Errorf("%w: %q", ErrUnknownGrantType, r)
		}
		if seen[grant] {
			return GrantTypes{}, fmt.Errorf("%w: %q", ErrDuplicateGrantType, r)
		}
		seen[grant] = true
	}
	list := make([]GrantType, 0, len(seen))
	for _, grant := range knownGrants {
		if seen[grant] {
			list = append(list, grant)
		}
	}
	return GrantTypes{list: list}, nil
}

// Has diz se grant está entre os permitidos.
func (g GrantTypes) Has(grant GrantType) bool {
	return slices.Contains(g.list, grant)
}

// Strings devolve os grants na ordem canônica.
func (g GrantTypes) Strings() []string {
	out := make([]string, 0, len(g.list))
	for _, grant := range g.list {
		out = append(out, string(grant))
	}
	return out
}

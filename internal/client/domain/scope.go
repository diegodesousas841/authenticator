package domain

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"time"
)

// MaxClientScopes limita cada conjunto de scopes de um client.
const MaxClientScopes = 200

// permissionPattern é o resource:action da ADR 0006. Se a permissão existe na
// API, quem confere é a aplicação.
var permissionPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*:[a-z][a-z0-9_-]*$`)

const (
	// ErrInvalidScope indica um scope com ID de API ou permissão malformados.
	ErrInvalidScope Error = "invalid_scope"
	// ErrDuplicateScope indica um scope repetido na lista.
	ErrDuplicateScope Error = "duplicate_scope"
	// ErrTooManyScopes indica mais de MaxClientScopes scopes.
	ErrTooManyScopes Error = "too_many_scopes"
	// ErrDefaultScopeNotAllowed indica um scope padrão fora dos permitidos.
	ErrDefaultScopeNotAllowed Error = "default_scope_not_allowed"
)

// Scope é uma permissão de uma API que o client pode pedir. O nome sozinho não
// basta: duas APIs podem declarar a mesma permissão (veja ADR 0006).
type Scope struct {
	apiID      string
	permission string
}

// NewScope valida o formato e devolve o Scope.
func NewScope(rawAPI, rawPermission string) (Scope, error) {
	if !uuidPattern.MatchString(rawAPI) || !permissionPattern.MatchString(rawPermission) {
		return Scope{}, fmt.Errorf("%w: %q em %q", ErrInvalidScope, rawPermission, rawAPI)
	}
	return Scope{apiID: rawAPI, permission: rawPermission}, nil
}

// APIID devolve o ID da API.
func (s Scope) APIID() string {
	return s.apiID
}

// Permission devolve a permissão.
func (s Scope) Permission() string {
	return s.permission
}

// Scopes são scopes sem repetição, em ordem de API e de permissão. Sem nenhum,
// a lista é nil.
type Scopes []Scope

// NewScopes valida a lista e a devolve em ordem.
func NewScopes(list []Scope) (Scopes, error) {
	if len(list) > MaxClientScopes {
		return nil, fmt.Errorf("%w: no máximo %d", ErrTooManyScopes, MaxClientScopes)
	}
	if len(list) == 0 {
		return nil, nil
	}
	sorted := make(Scopes, 0, len(list))
	for _, scope := range list {
		if slices.Contains(sorted, scope) {
			return nil, fmt.Errorf("%w: %s em %s", ErrDuplicateScope, scope.permission, scope.apiID)
		}
		sorted = append(sorted, scope)
	}
	slices.SortFunc(sorted, func(a, b Scope) int {
		return cmp.Or(cmp.Compare(a.apiID, b.apiID), cmp.Compare(a.permission, b.permission))
	})
	return sorted, nil
}

// ClientScopes são os scopes que o client pode pedir e os que ele recebe quando
// não pede nenhum.
type ClientScopes struct {
	Allowed Scopes
	Default Scopes
}

// NewClientScopes confere se os padrões estão entre os permitidos. Devolve
// ErrDefaultScopeNotAllowed.
func NewClientScopes(allowed, defaults Scopes) (ClientScopes, error) {
	for _, scope := range defaults {
		if !slices.Contains(allowed, scope) {
			return ClientScopes{}, fmt.Errorf("%w: %s em %s", ErrDefaultScopeNotAllowed, scope.permission, scope.apiID)
		}
	}
	return ClientScopes{Allowed: allowed, Default: defaults}, nil
}

// Equal diz se os dois conjuntos têm os mesmos scopes.
func (s ClientScopes) Equal(other ClientScopes) bool {
	return slices.Equal(s.Allowed, other.Allowed) && slices.Equal(s.Default, other.Default)
}

// UpdateScopes troca os scopes do client. Sem mudança, não toca UpdatedAt.
func (c *Client) UpdateScopes(scopes ClientScopes, now time.Time) {
	if c.Scopes.Equal(scopes) {
		return
	}
	c.Scopes = scopes
	c.UpdatedAt = now
}

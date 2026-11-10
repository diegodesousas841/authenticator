package domain

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
)

const (
	// MaxPermissionLength limita uma permissão, que viaja no scope do token.
	MaxPermissionLength = 100
	// MaxAPIPermissions limita as permissões de uma API.
	MaxAPIPermissions = 200
)

// permissionPattern é o resource:action da ADR 0006.
var permissionPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]*:[a-z][a-z0-9_-]*$`)

const (
	// ErrInvalidPermission indica uma permissão fora do formato resource:action.
	ErrInvalidPermission Error = "invalid_permission"
	// ErrPermissionTooLong indica uma permissão com mais de MaxPermissionLength
	// caracteres.
	ErrPermissionTooLong Error = "permission_too_long"
	// ErrDuplicatePermission indica uma permissão repetida na lista.
	ErrDuplicatePermission Error = "duplicate_permission"
	// ErrTooManyPermissions indica mais de MaxAPIPermissions permissões.
	ErrTooManyPermissions Error = "too_many_permissions"
)

// Permission é o que uma API deixa fazer, no formato resource:action. É única
// dentro da API, mas duas APIs podem declarar o mesmo nome.
type Permission struct {
	value string
}

// NewPermission valida raw e o devolve como Permission.
func NewPermission(raw string) (Permission, error) {
	if len(raw) > MaxPermissionLength {
		return Permission{}, fmt.Errorf("%w: %d caracteres", ErrPermissionTooLong, len(raw))
	}
	if !permissionPattern.MatchString(raw) {
		return Permission{}, fmt.Errorf("%w: %q", ErrInvalidPermission, raw)
	}
	return Permission{value: raw}, nil
}

func (p Permission) String() string {
	return p.value
}

// Permissions são permissões sem repetição, em ordem alfabética.
type Permissions []Permission

// NewPermissions valida cada item de raw e devolve a lista em ordem.
func NewPermissions(raw []string) (Permissions, error) {
	if len(raw) > MaxAPIPermissions {
		return nil, fmt.Errorf("%w: no máximo %d", ErrTooManyPermissions, MaxAPIPermissions)
	}
	permissions := make(Permissions, 0, len(raw))
	for _, r := range raw {
		permission, err := NewPermission(r)
		if err != nil {
			return nil, err
		}
		if permissions.Has(permission) {
			return nil, fmt.Errorf("%w: %q", ErrDuplicatePermission, r)
		}
		permissions = append(permissions, permission)
	}
	permissions.sort()
	return permissions, nil
}

// Has diz se permission está na lista.
func (p Permissions) Has(permission Permission) bool {
	return slices.Contains(p, permission)
}

// Strings devolve a lista como texto.
func (p Permissions) Strings() []string {
	out := make([]string, 0, len(p))
	for _, permission := range p {
		out = append(out, permission.value)
	}
	return out
}

func (p Permissions) sort() {
	slices.SortFunc(p, func(a, b Permission) int { return cmp.Compare(a.value, b.value) })
}

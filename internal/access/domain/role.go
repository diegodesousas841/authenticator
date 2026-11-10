package domain

import (
	"cmp"
	"fmt"
	"slices"
	"time"
)

// MaxRolePermissions limita as permissões de um papel.
const MaxRolePermissions = 500

const (
	// ErrInvalidRoleID indica um ID de papel fora da forma canônica de UUID.
	ErrInvalidRoleID Error = "invalid_role_id"
	// ErrDuplicateRolePermission indica uma permissão repetida no papel.
	ErrDuplicateRolePermission Error = "duplicate_role_permission"
	// ErrTooManyRolePermissions indica mais de MaxRolePermissions permissões.
	ErrTooManyRolePermissions Error = "too_many_role_permissions"
)

// RoleID identifica um papel do tenant. Quem gera o valor é a infraestrutura;
// o domínio só o valida.
type RoleID struct {
	value string
}

// ParseRoleID valida raw e o devolve como RoleID.
func ParseRoleID(raw string) (RoleID, error) {
	if !uuidPattern.MatchString(raw) {
		return RoleID{}, fmt.Errorf("%w: %q", ErrInvalidRoleID, raw)
	}
	return RoleID{value: raw}, nil
}

func (id RoleID) String() string {
	return id.value
}

// RolePermission é uma permissão de uma API, como um papel a concede. O nome
// sozinho não basta: duas APIs podem declarar o mesmo.
type RolePermission struct {
	APIID      APIID
	Permission Permission
}

// RolePermissions são as permissões de um papel, sem repetição, em ordem de API
// e de permissão.
type RolePermissions []RolePermission

// NewRolePermissions valida a lista e a devolve em ordem. Se as permissões
// existem nas APIs, quem confere é a aplicação.
func NewRolePermissions(list []RolePermission) (RolePermissions, error) {
	if len(list) > MaxRolePermissions {
		return nil, fmt.Errorf("%w: no máximo %d", ErrTooManyRolePermissions, MaxRolePermissions)
	}
	sorted := make(RolePermissions, 0, len(list))
	for _, item := range list {
		if slices.Contains(sorted, item) {
			return nil, fmt.Errorf("%w: %s em %s", ErrDuplicateRolePermission, item.Permission, item.APIID)
		}
		sorted = append(sorted, item)
	}
	slices.SortFunc(sorted, func(a, b RolePermission) int {
		return cmp.Or(cmp.Compare(a.APIID.value, b.APIID.value), cmp.Compare(a.Permission.value, b.Permission.value))
	})
	return sorted, nil
}

// ForAPI devolve as permissões que a lista concede na API.
func (p RolePermissions) ForAPI(api APIID) Permissions {
	var permissions Permissions
	for _, item := range p {
		if item.APIID == api {
			permissions = append(permissions, item.Permission)
		}
	}
	return permissions
}

// Role é um conjunto nomeado de permissões, de uma ou mais APIs do tenant.
type Role struct {
	ID          RoleID
	TenantID    TenantID
	Name        Name
	Permissions RolePermissions
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// NewRole cria um papel no tenant.
func NewRole(id RoleID, tenantID TenantID, name Name, permissions RolePermissions, now time.Time) Role {
	return Role{ID: id, TenantID: tenantID, Name: name, Permissions: permissions, CreatedAt: now, UpdatedAt: now}
}

// Update troca o nome e as permissões. Sem mudança, não toca UpdatedAt. A
// mudança só vale no próximo token (veja ADR 0006).
func (r *Role) Update(name Name, permissions RolePermissions, now time.Time) {
	if name == r.Name && slices.Equal(permissions, r.Permissions) {
		return
	}
	r.Name = name
	r.Permissions = permissions
	r.UpdatedAt = now
}

package domain

import (
	"fmt"
	"slices"
	"time"
)

// ErrPermissionTaken indica uma permissão que a API já declara.
const ErrPermissionTaken Error = "permission_taken"

// API é um resource server que o tenant protege com os tokens do authenticator.
type API struct {
	ID          APIID
	TenantID    TenantID
	Audience    Audience
	Name        Name
	Permissions Permissions
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// NewAPI registra uma API no tenant.
func NewAPI(id APIID, tenantID TenantID, audience Audience, name Name, permissions Permissions, now time.Time) API {
	return API{
		ID: id, TenantID: tenantID, Audience: audience, Name: name, Permissions: permissions,
		CreatedAt: now, UpdatedAt: now,
	}
}

// AddPermissions declara permissões novas na API. Na v1 uma permissão não sai
// da API, para que nenhum papel aponte para algo que sumiu. Devolve
// ErrPermissionTaken ou ErrTooManyPermissions, sem alterar a API.
func (a *API) AddPermissions(added Permissions, now time.Time) error {
	if len(a.Permissions)+len(added) > MaxAPIPermissions {
		return fmt.Errorf("%w: no máximo %d", ErrTooManyPermissions, MaxAPIPermissions)
	}
	for _, permission := range added {
		if a.Permissions.Has(permission) {
			return fmt.Errorf("%w: %q", ErrPermissionTaken, permission)
		}
	}
	merged := slices.Concat(a.Permissions, added)
	merged.sort()
	a.Permissions = merged
	a.UpdatedAt = now
	return nil
}

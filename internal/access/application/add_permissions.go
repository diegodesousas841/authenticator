package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// AddPermissionsInput pede permissões novas numa API.
type AddPermissionsInput struct {
	TenantID    string
	ID          string
	Permissions []string
}

// AddPermissions declara permissões novas numa API.
type AddPermissions struct {
	apis  APIUpdater
	clock Clock
}

// NewAddPermissions monta o caso de uso.
func NewAddPermissions(apis APIUpdater, clock Clock) *AddPermissions {
	return &AddPermissions{apis: apis, clock: clock}
}

// Execute grava as permissões novas. Devolve os erros de validação do domínio,
// ErrTenantNotFound, ErrAPINotFound ou ErrAPIConflict, embrulhados.
func (uc *AddPermissions) Execute(ctx context.Context, in AddPermissionsInput) (APIOutput, error) {
	tenantID, id, err := parseAPIRef(in.TenantID, in.ID)
	if err != nil {
		return APIOutput{}, fmt.Errorf("adicionando permissões: %w", err)
	}
	added, err := domain.NewPermissions(in.Permissions)
	if err != nil {
		return APIOutput{}, fmt.Errorf("adicionando permissões à API %s: %w", id, err)
	}
	api, err := uc.apis.FindByID(ctx, tenantID, id)
	if err != nil {
		return APIOutput{}, fmt.Errorf("adicionando permissões à API %s: %w", id, err)
	}

	before := api.UpdatedAt
	if err := api.AddPermissions(added, uc.clock.Now()); err != nil {
		return APIOutput{}, fmt.Errorf("adicionando permissões à API %s: %w", id, err)
	}
	if err := uc.apis.Update(ctx, api, before); err != nil {
		return APIOutput{}, fmt.Errorf("adicionando permissões à API %s: %w", id, err)
	}
	return toAPIOutput(api), nil
}

package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// CreateAPIInput pede uma API nova num tenant.
type CreateAPIInput struct {
	TenantID    string
	Audience    string
	Name        string
	Permissions []string
}

// CreateAPI registra uma API no tenant.
type CreateAPI struct {
	apis  APICreator
	ids   APIIDGenerator
	clock Clock
}

// NewCreateAPI monta o caso de uso.
func NewCreateAPI(apis APICreator, ids APIIDGenerator, clock Clock) *CreateAPI {
	return &CreateAPI{apis: apis, ids: ids, clock: clock}
}

// Execute valida a entrada e grava a API. Devolve os erros de validação do
// domínio, ErrAudienceTaken ou ErrTenantNotFound, embrulhados.
func (uc *CreateAPI) Execute(ctx context.Context, in CreateAPIInput) (APIOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return APIOutput{}, fmt.Errorf("criando API: %w: %w", ErrTenantNotFound, err)
	}
	audience, err := domain.NewAudience(in.Audience)
	if err != nil {
		return APIOutput{}, fmt.Errorf("criando API no tenant %s: %w", tenantID, err)
	}
	name, err := domain.NewName(in.Name)
	if err != nil {
		return APIOutput{}, fmt.Errorf("criando API no tenant %s: %w", tenantID, err)
	}
	permissions, err := domain.NewPermissions(in.Permissions)
	if err != nil {
		return APIOutput{}, fmt.Errorf("criando API no tenant %s: %w", tenantID, err)
	}
	id, err := uc.ids.NewAPIID()
	if err != nil {
		return APIOutput{}, fmt.Errorf("gerando ID de API no tenant %s: %w", tenantID, err)
	}

	api := domain.NewAPI(id, tenantID, audience, name, permissions, uc.clock.Now())
	if err := uc.apis.Create(ctx, api); err != nil {
		return APIOutput{}, fmt.Errorf("criando API %s no tenant %s: %w", id, tenantID, err)
	}
	return toAPIOutput(api), nil
}

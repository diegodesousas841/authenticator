package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// GetAPIInput pede uma API do tenant pelo ID.
type GetAPIInput struct {
	TenantID string
	ID       string
}

// GetAPI lê uma API.
type GetAPI struct {
	apis APIFinder
}

// NewGetAPI monta o caso de uso.
func NewGetAPI(apis APIFinder) *GetAPI {
	return &GetAPI{apis: apis}
}

// Execute devolve a API. Devolve ErrTenantNotFound ou ErrAPINotFound,
// embrulhados, também para um ID malformado, que nunca identificou nada.
func (uc *GetAPI) Execute(ctx context.Context, in GetAPIInput) (APIOutput, error) {
	tenantID, id, err := parseAPIRef(in.TenantID, in.ID)
	if err != nil {
		return APIOutput{}, fmt.Errorf("lendo API: %w", err)
	}
	api, err := uc.apis.FindByID(ctx, tenantID, id)
	if err != nil {
		return APIOutput{}, fmt.Errorf("lendo API %s do tenant %s: %w", id, tenantID, err)
	}
	return toAPIOutput(api), nil
}

// parseAPIRef traduz um ID malformado no erro de não encontrado.
func parseAPIRef(rawTenant, rawID string) (domain.TenantID, domain.APIID, error) {
	tenantID, err := domain.ParseTenantID(rawTenant)
	if err != nil {
		return domain.TenantID{}, domain.APIID{}, fmt.Errorf("%w: %w", ErrTenantNotFound, err)
	}
	id, err := domain.ParseAPIID(rawID)
	if err != nil {
		return domain.TenantID{}, domain.APIID{}, fmt.Errorf("%w: %w", ErrAPINotFound, err)
	}
	return tenantID, id, nil
}

package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

const (
	// DefaultPageLimit é o tamanho da página quando o pedido não diz.
	DefaultPageLimit = 50
	// MaxPageLimit limita a página.
	MaxPageLimit = 100
)

// ErrInvalidPagination indica um cursor malformado ou um limite negativo.
const ErrInvalidPagination domain.Error = "invalid_pagination"

// ListAPIsInput pede uma página de APIs do tenant: as de ID maior que After,
// até Limit. Limit zero usa DefaultPageLimit, e acima de MaxPageLimit é
// reduzido a ele.
type ListAPIsInput struct {
	TenantID string
	After    string
	Limit    int
}

// ListAPIsOutput é uma página de APIs, em ordem de ID, que é a ordem de
// criação. Next é o After da próxima página, ou vazio quando esta é a última.
type ListAPIsOutput struct {
	APIs []APIOutput
	Next string
}

// ListAPIs lista as APIs de um tenant, página a página.
type ListAPIs struct {
	apis APILister
}

// NewListAPIs monta o caso de uso.
func NewListAPIs(apis APILister) *ListAPIs {
	return &ListAPIs{apis: apis}
}

// Execute devolve a página pedida. Devolve ErrTenantNotFound ou
// ErrInvalidPagination, embrulhados.
func (uc *ListAPIs) Execute(ctx context.Context, in ListAPIsInput) (ListAPIsOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return ListAPIsOutput{}, fmt.Errorf("listando APIs: %w: %w", ErrTenantNotFound, err)
	}
	var after domain.APIID
	if in.After != "" {
		if after, err = domain.ParseAPIID(in.After); err != nil {
			return ListAPIsOutput{}, fmt.Errorf("listando APIs do tenant %s: %w: %w", tenantID, ErrInvalidPagination, err)
		}
	}
	limit, err := pageLimit(in.Limit)
	if err != nil {
		return ListAPIsOutput{}, fmt.Errorf("listando APIs do tenant %s: %w", tenantID, err)
	}

	// Pede uma API a mais só para saber se existe a próxima página.
	apis, err := uc.apis.List(ctx, tenantID, after, limit+1)
	if err != nil {
		return ListAPIsOutput{}, fmt.Errorf("listando APIs do tenant %s: %w", tenantID, err)
	}

	out := ListAPIsOutput{APIs: make([]APIOutput, 0, min(len(apis), limit))}
	if len(apis) > limit {
		apis = apis[:limit]
		out.Next = apis[limit-1].ID.String()
	}
	for _, api := range apis {
		out.APIs = append(out.APIs, toAPIOutput(api))
	}
	return out, nil
}

func pageLimit(limit int) (int, error) {
	switch {
	case limit < 0:
		return 0, ErrInvalidPagination
	case limit == 0:
		return DefaultPageLimit, nil
	default:
		return min(limit, MaxPageLimit), nil
	}
}

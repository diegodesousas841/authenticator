package application

import (
	"context"
	"errors"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

const (
	// DefaultTenantLimit é o tamanho da página quando o pedido não diz.
	DefaultTenantLimit = 50
	// MaxTenantLimit limita a página.
	MaxTenantLimit = 100
)

// ErrInvalidPagination indica um cursor que não é slug ou um limite negativo.
var ErrInvalidPagination = errors.New("paginação inválida: o cursor precisa ser um slug e o limite não pode ser negativo")

// ListTenantsInput pede uma página de tenants: os de slug maior que After, até
// Limit. Limit zero usa DefaultTenantLimit, e acima de MaxTenantLimit é
// reduzido a ele.
type ListTenantsInput struct {
	After string
	Limit int
}

// ListTenantsOutput é uma página de tenants, em ordem de slug. Next é o After
// da próxima página, ou vazio quando esta é a última.
type ListTenantsOutput struct {
	Tenants []TenantOutput
	Next    string
}

// ListTenants lista os tenants, página a página.
type ListTenants struct {
	tenants TenantLister
}

// NewListTenants monta o caso de uso.
func NewListTenants(tenants TenantLister) *ListTenants {
	return &ListTenants{tenants: tenants}
}

// Execute devolve a página pedida. Devolve ErrInvalidPagination, embrulhado.
func (uc *ListTenants) Execute(ctx context.Context, in ListTenantsInput) (ListTenantsOutput, error) {
	limit, err := tenantPageLimit(in)
	if err != nil {
		return ListTenantsOutput{}, err
	}

	// Pede um tenant a mais só para saber se existe a próxima página.
	tenants, err := uc.tenants.List(ctx, in.After, limit+1)
	if err != nil {
		return ListTenantsOutput{}, fmt.Errorf("listando tenants: %w", err)
	}

	out := ListTenantsOutput{Tenants: make([]TenantOutput, 0, min(len(tenants), limit))}
	if len(tenants) > limit {
		tenants = tenants[:limit]
		out.Next = tenants[limit-1].Slug.String()
	}
	for _, tenant := range tenants {
		out.Tenants = append(out.Tenants, toTenantOutput(tenant))
	}
	return out, nil
}

func tenantPageLimit(in ListTenantsInput) (int, error) {
	if in.After != "" {
		if _, err := domain.NewSlug(in.After); err != nil {
			return 0, fmt.Errorf("listando tenants: %w: %w", ErrInvalidPagination, err)
		}
	}
	switch {
	case in.Limit < 0:
		return 0, fmt.Errorf("listando tenants: %w", ErrInvalidPagination)
	case in.Limit == 0:
		return DefaultTenantLimit, nil
	default:
		return min(in.Limit, MaxTenantLimit), nil
	}
}

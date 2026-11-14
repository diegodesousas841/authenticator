package application

import (
	"context"
	"fmt"

	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
)

// ListKeysInput pede as chaves de assinatura de um tenant.
type ListKeysInput struct {
	TenantID string
}

// ListKeys lista as chaves de assinatura de um tenant, com a situação de cada
// uma. Um tenant tem poucas chaves, uma por rotação, e por isso a lista não é
// paginada.
type ListKeys struct {
	keys   KeySource
	clock  Clock
	policy domain.RotationPolicy
}

// NewListKeys monta o caso de uso.
func NewListKeys(keys KeySource, clock Clock, policy domain.RotationPolicy) *ListKeys {
	return &ListKeys{keys: keys, clock: clock, policy: policy}
}

// Execute devolve as chaves em ordem de ativação. Devolve ErrTenantNotFound,
// embrulhado, para um ID de tenant malformado.
func (uc *ListKeys) Execute(ctx context.Context, in ListKeysInput) ([]KeyOutput, error) {
	tenantID, err := domain.ParseTenantID(in.TenantID)
	if err != nil {
		return nil, fmt.Errorf("listando chaves: %w: %w", ErrTenantNotFound, err)
	}
	keys, err := uc.keys.Keys(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("listando as chaves do tenant %s: %w", tenantID, err)
	}
	views := domain.NewKeyRing(keys).Describe(uc.clock.Now(), uc.policy)
	out := make([]KeyOutput, 0, len(views))
	for _, view := range views {
		out = append(out, toKeyOutput(view))
	}
	return out, nil
}

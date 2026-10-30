package application

import (
	"context"
	"fmt"
	"time"

	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

// RenameTenantInput pede a troca do nome de exibição de um tenant.
type RenameTenantInput struct {
	ID   string
	Name string
}

// RenameTenant troca o nome de exibição de um tenant. O slug não muda.
type RenameTenant struct {
	tenants TenantUpdater
	clock   Clock
}

// NewRenameTenant monta o caso de uso.
func NewRenameTenant(tenants TenantUpdater, clock Clock) *RenameTenant {
	return &RenameTenant{tenants: tenants, clock: clock}
}

// Execute grava o nome novo. Devolve domain.ErrInvalidName,
// domain.ErrInvalidID, ErrTenantNotFound ou ErrTenantConflict, embrulhados.
func (uc *RenameTenant) Execute(ctx context.Context, in RenameTenantInput) (TenantOutput, error) {
	name, err := domain.NewName(in.Name)
	if err != nil {
		return TenantOutput{}, fmt.Errorf("renomeando tenant: %w", err)
	}
	return changeTenant(ctx, uc.tenants, uc.clock, in.ID, func(tenant *domain.Tenant, now time.Time) {
		tenant.Rename(name, now)
	})
}

// ChangeTenantStatusInput pede a desativação ou a reativação de um tenant.
type ChangeTenantStatusInput struct {
	ID string
}

// DisableTenant desativa um tenant: ele deixa de autenticar e de emitir
// tokens, mas os dados ficam.
type DisableTenant struct {
	tenants TenantUpdater
	clock   Clock
}

// NewDisableTenant monta o caso de uso.
func NewDisableTenant(tenants TenantUpdater, clock Clock) *DisableTenant {
	return &DisableTenant{tenants: tenants, clock: clock}
}

// Execute desativa o tenant; num já desativado, não grava nada. Devolve
// domain.ErrInvalidID, ErrTenantNotFound ou ErrTenantConflict, embrulhados.
func (uc *DisableTenant) Execute(ctx context.Context, in ChangeTenantStatusInput) (TenantOutput, error) {
	return changeTenant(ctx, uc.tenants, uc.clock, in.ID, func(tenant *domain.Tenant, now time.Time) {
		tenant.Disable(now)
	})
}

// EnableTenant reativa um tenant desativado.
type EnableTenant struct {
	tenants TenantUpdater
	clock   Clock
}

// NewEnableTenant monta o caso de uso.
func NewEnableTenant(tenants TenantUpdater, clock Clock) *EnableTenant {
	return &EnableTenant{tenants: tenants, clock: clock}
}

// Execute reativa o tenant; num já ativo, não grava nada. Devolve
// domain.ErrInvalidID, ErrTenantNotFound ou ErrTenantConflict, embrulhados.
func (uc *EnableTenant) Execute(ctx context.Context, in ChangeTenantStatusInput) (TenantOutput, error) {
	return changeTenant(ctx, uc.tenants, uc.clock, in.ID, func(tenant *domain.Tenant, now time.Time) {
		tenant.Enable(now)
	})
}

// changeTenant lê o tenant rawID, aplica change e grava, só se change mudou
// algo. As mudanças de status são idempotentes, e repetir uma não deve gravar.
// A gravação exige o UpdatedAt lido, para que duas mudanças simultâneas não se
// sobrescrevam: um Rename não pode reativar um tenant desativado no meio.
func changeTenant(
	ctx context.Context, tenants TenantUpdater, clock Clock, rawID string, change func(*domain.Tenant, time.Time),
) (TenantOutput, error) {
	id, err := domain.ParseID(rawID)
	if err != nil {
		return TenantOutput{}, fmt.Errorf("alterando tenant: %w", err)
	}
	tenant, err := tenants.FindByID(ctx, id)
	if err != nil {
		return TenantOutput{}, fmt.Errorf("alterando tenant %s: %w", id, err)
	}

	before := tenant
	change(&tenant, clock.Now())
	if tenant == before {
		return toTenantOutput(tenant), nil
	}
	if err := tenants.Update(ctx, tenant, before.UpdatedAt); err != nil {
		return TenantOutput{}, fmt.Errorf("alterando tenant %s: %w", id, err)
	}
	return toTenantOutput(tenant), nil
}

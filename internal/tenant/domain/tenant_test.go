package domain_test

import (
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

var (
	createdAt = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	later     = createdAt.Add(time.Hour)
)

func TestNewTenantStartsActive(t *testing.T) {
	t.Parallel()

	tenant := newTenant(t)
	if tenant.Status != domain.StatusActive || !tenant.IsActive() {
		t.Errorf("Status = %q, quer %q", tenant.Status, domain.StatusActive)
	}
	if !tenant.CreatedAt.Equal(createdAt) || !tenant.UpdatedAt.Equal(createdAt) {
		t.Errorf("CreatedAt, UpdatedAt = %s, %s; quer os dois %s", tenant.CreatedAt, tenant.UpdatedAt, createdAt)
	}
}

func TestRenameChangesNameAndUpdatedAt(t *testing.T) {
	t.Parallel()

	tenant := newTenant(t)
	tenant.Rename(mustName(t, "Acme Brasil"), later)

	if tenant.Name.String() != "Acme Brasil" || !tenant.UpdatedAt.Equal(later) {
		t.Errorf("depois de Rename: Name = %q, UpdatedAt = %s; quer Acme Brasil em %s", tenant.Name, tenant.UpdatedAt, later)
	}
	if tenant.Slug.String() != "acme" || !tenant.CreatedAt.Equal(createdAt) {
		t.Errorf("Rename mudou o slug ou a criação: %+v", tenant)
	}
}

func TestDisableAndEnable(t *testing.T) {
	t.Parallel()

	tenant := newTenant(t)
	tenant.Disable(later)
	if tenant.Status != domain.StatusDisabled || tenant.IsActive() || !tenant.UpdatedAt.Equal(later) {
		t.Errorf("depois de Disable: Status = %q, UpdatedAt = %s; quer desativado em %s", tenant.Status, tenant.UpdatedAt, later)
	}

	enabledAt := later.Add(time.Hour)
	tenant.Enable(enabledAt)
	if !tenant.IsActive() || !tenant.UpdatedAt.Equal(enabledAt) {
		t.Errorf("depois de Enable: Status = %q, UpdatedAt = %s; quer ativo em %s", tenant.Status, tenant.UpdatedAt, enabledAt)
	}
}

// Desativar um tenant já desativado (ou ativar um ativo) não é mudança: a
// data de atualização continua a da última mudança real.
func TestDisableAndEnableAreIdempotent(t *testing.T) {
	t.Parallel()

	tenant := newTenant(t)
	tenant.Enable(later)
	if !tenant.UpdatedAt.Equal(createdAt) {
		t.Errorf("Enable num tenant ativo mudou UpdatedAt para %s", tenant.UpdatedAt)
	}

	tenant.Disable(later)
	tenant.Disable(later.Add(time.Hour))
	if !tenant.UpdatedAt.Equal(later) {
		t.Errorf("segundo Disable mudou UpdatedAt para %s, quer %s", tenant.UpdatedAt, later)
	}
}

func newTenant(t *testing.T) domain.Tenant {
	t.Helper()

	id, err := domain.ParseID("0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01")
	if err != nil {
		t.Fatalf("ParseID: %v", err)
	}
	slug, err := domain.NewSlug("acme")
	if err != nil {
		t.Fatalf("NewSlug: %v", err)
	}
	return domain.NewTenant(id, slug, mustName(t, "Acme"), createdAt)
}

func mustName(t *testing.T, raw string) domain.Name {
	t.Helper()

	name, err := domain.NewName(raw)
	if err != nil {
		t.Fatalf("NewName(%q): %v", raw, err)
	}
	return name
}

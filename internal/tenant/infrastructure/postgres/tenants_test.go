package postgres_test

import (
	"errors"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/migrate"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres/postgrestest"
	"github.com/diegodesousas841/authenticator/internal/tenant/application"
	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
	tenantpg "github.com/diegodesousas841/authenticator/internal/tenant/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/migrations"
)

// createdAt tem precisão de microssegundos, como o timestamptz do Postgres.
var createdAt = time.Date(2026, 10, 30, 12, 0, 0, 123456000, time.UTC)

func TestTenantsCreateAndFind(t *testing.T) {
	t.Parallel()

	tenants := tenantpg.NewTenants(migratedAppPool(t))
	acme := newTenant(t, "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01", "acme")
	if err := tenants.Create(t.Context(), acme); err != nil {
		t.Fatalf("Create: %v", err)
	}

	byID, err := tenants.FindByID(t.Context(), acme.ID)
	if err != nil || byID != acme {
		t.Errorf("FindByID = %+v, %v; quer %+v", byID, err, acme)
	}
	bySlug, err := tenants.FindBySlug(t.Context(), acme.Slug)
	if err != nil || bySlug != acme {
		t.Errorf("FindBySlug = %+v, %v; quer %+v", bySlug, err, acme)
	}
}

func TestTenantsCreateRejectsTakenSlug(t *testing.T) {
	t.Parallel()

	tenants := tenantpg.NewTenants(migratedAppPool(t))
	if err := tenants.Create(t.Context(), newTenant(t, "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01", "acme")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	err := tenants.Create(t.Context(), newTenant(t, "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02", "acme"))
	if !errors.Is(err, application.ErrSlugTaken) {
		t.Errorf("Create com slug repetido = %v, quer ErrSlugTaken", err)
	}
}

func TestTenantsUpdateSavesNameAndStatus(t *testing.T) {
	t.Parallel()

	tenants := tenantpg.NewTenants(migratedAppPool(t))
	acme := newTenant(t, "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01", "acme")
	if err := tenants.Create(t.Context(), acme); err != nil {
		t.Fatalf("Create: %v", err)
	}

	later := createdAt.Add(time.Hour)
	acme.Rename(mustName(t, "Acme Brasil"), later)
	acme.Disable(later)
	if err := tenants.Update(t.Context(), acme, createdAt); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got, err := tenants.FindByID(t.Context(), acme.ID); err != nil || got != acme {
		t.Errorf("FindByID depois de Update = %+v, %v; quer %+v", got, err, acme)
	}
}

// Outra gravação desativou o tenant depois da leitura: o Update que parte da
// leitura antiga não pode reativá-lo.
func TestTenantsUpdateRejectsStaleTenant(t *testing.T) {
	t.Parallel()

	tenants := tenantpg.NewTenants(migratedAppPool(t))
	read := newTenant(t, "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01", "acme")
	if err := tenants.Create(t.Context(), read); err != nil {
		t.Fatalf("Create: %v", err)
	}

	disabled := read
	disabled.Disable(createdAt.Add(time.Hour))
	if err := tenants.Update(t.Context(), disabled, read.UpdatedAt); err != nil {
		t.Fatalf("Update do Disable: %v", err)
	}

	renamed := read
	renamed.Rename(mustName(t, "Acme Brasil"), createdAt.Add(2*time.Hour))
	if err := tenants.Update(t.Context(), renamed, read.UpdatedAt); !errors.Is(err, application.ErrTenantConflict) {
		t.Errorf("Update com leitura antiga = %v, quer ErrTenantConflict", err)
	}
	if got, err := tenants.FindByID(t.Context(), read.ID); err != nil || got != disabled {
		t.Errorf("FindByID = %+v, %v; quer o tenant desativado, %+v", got, err, disabled)
	}
}

func TestTenantsReportUnknownTenant(t *testing.T) {
	t.Parallel()

	tenants := tenantpg.NewTenants(migratedAppPool(t))
	unknown := newTenant(t, "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01", "acme")

	if _, err := tenants.FindByID(t.Context(), unknown.ID); !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("FindByID = %v, quer ErrTenantNotFound", err)
	}
	if _, err := tenants.FindBySlug(t.Context(), unknown.Slug); !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("FindBySlug = %v, quer ErrTenantNotFound", err)
	}
	if err := tenants.Update(t.Context(), unknown, unknown.UpdatedAt); !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("Update = %v, quer ErrTenantNotFound", err)
	}
}

func TestTenantsListPagesBySlug(t *testing.T) {
	t.Parallel()

	tenants := tenantpg.NewTenants(migratedAppPool(t))
	for id, slug := range map[string]string{
		"0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01": "gama",
		"7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02": "acme",
		"3a2b1c0d-9e8f-4a7b-8c6d-5e4f3a2b1c03": "beta",
	} {
		if err := tenants.Create(t.Context(), newTenant(t, id, slug)); err != nil {
			t.Fatalf("Create(%s): %v", slug, err)
		}
	}

	first, err := tenants.List(t.Context(), "", 2)
	if err != nil || len(first) != 2 || first[0].Slug.String() != "acme" || first[1].Slug.String() != "beta" {
		t.Fatalf("List(\"\", 2) = %+v, %v; quer acme e beta", first, err)
	}
	rest, err := tenants.List(t.Context(), "beta", 2)
	if err != nil || len(rest) != 1 || rest[0].Slug.String() != "gama" {
		t.Errorf("List(beta, 2) = %+v, %v; quer gama", rest, err)
	}
}

// migratedAppPool aplica as migrações com o papel dono e devolve um pool com o
// papel da aplicação: os testes também provam os GRANTs das migrações.
func migratedAppPool(t *testing.T) *postgres.Pool {
	t.Helper()

	dbURL := postgrestest.URL(t)
	owner, err := postgres.Open(t.Context(), postgres.Config{URL: dbURL})
	if err != nil {
		t.Fatalf("abrindo o pool do dono: %v", err)
	}
	defer owner.Close()
	m, err := migrate.New(owner, migrations.FS, migrate.Config{})
	if err != nil {
		t.Fatalf("migrate.New: %v", err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(t.Context()); err != nil {
		t.Fatalf("aplicando as migrações: %v", err)
	}

	pool, err := postgres.Open(t.Context(), postgres.Config{URL: postgrestest.AppURL(t, dbURL)})
	if err != nil {
		t.Fatalf("abrindo o pool da aplicação: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func newTenant(t *testing.T, id, slug string) domain.Tenant {
	t.Helper()

	parsedID, err := domain.ParseID(id)
	if err != nil {
		t.Fatalf("ParseID(%q): %v", id, err)
	}
	parsedSlug, err := domain.NewSlug(slug)
	if err != nil {
		t.Fatalf("NewSlug(%q): %v", slug, err)
	}
	return domain.NewTenant(parsedID, parsedSlug, mustName(t, "Tenant "+slug), createdAt)
}

func mustName(t *testing.T, raw string) domain.Name {
	t.Helper()

	name, err := domain.NewName(raw)
	if err != nil {
		t.Fatalf("NewName(%q): %v", raw, err)
	}
	return name
}

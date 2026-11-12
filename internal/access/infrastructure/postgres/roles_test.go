package postgres_test

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
	accesspg "github.com/diegodesousas841/authenticator/internal/access/infrastructure/postgres"
)

const (
	supportID = "1c7e4d2a-8b3f-4e6a-9c2d-7f1a0b3e5d01"
	financeID = "1c7e4d2a-8b3f-4e6a-9c2d-7f1a0b3e5d02"
)

func mustRoleID(t *testing.T, raw string) domain.RoleID {
	t.Helper()

	id, err := domain.ParseRoleID(raw)
	if err != nil {
		t.Fatalf("ParseRoleID: %v", err)
	}
	return id
}

func newRole(t *testing.T, tenant, id, name string) domain.Role {
	t.Helper()

	permission, err := domain.NewPermission("invoices:read")
	if err != nil {
		t.Fatalf("NewPermission: %v", err)
	}
	list, err := domain.NewRolePermissions([]domain.RolePermission{{APIID: mustAPIID(t, billingID), Permission: permission}})
	if err != nil {
		t.Fatalf("NewRolePermissions: %v", err)
	}
	return domain.NewRole(mustRoleID(t, id), mustTenantID(t, tenant), mustName(t, name), list, createdAt)
}

func TestRolesCreateAndFind(t *testing.T) {
	t.Parallel()

	roles := accesspg.NewRoles(migratedAppPool(t))
	role := newRole(t, tenantA, supportID, "Suporte")
	if err := roles.Create(t.Context(), role); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got, err := roles.FindByID(t.Context(), role.TenantID, role.ID); err != nil || !reflect.DeepEqual(got, role) {
		t.Errorf("FindByID = %+v, %v; quer %+v", got, err, role)
	}
}

func TestRolesCreateFailures(t *testing.T) {
	t.Parallel()

	roles := accesspg.NewRoles(migratedAppPool(t))
	if err := roles.Create(t.Context(), newRole(t, tenantA, supportID, "Suporte")); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := roles.Create(t.Context(), newRole(t, tenantA, financeID, "Suporte")); !errors.Is(err, application.ErrRoleNameTaken) {
		t.Errorf("Create com nome repetido = %v, quer ErrRoleNameTaken", err)
	}
	if err := roles.Create(t.Context(), newRole(t, unknownTenant, financeID, "Suporte")); !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("Create em tenant desconhecido = %v, quer ErrTenantNotFound", err)
	}
}

func TestRolesAreIsolatedByTenant(t *testing.T) {
	t.Parallel()

	pool := migratedAppPool(t)
	roles := accesspg.NewRoles(pool)
	role := newRole(t, tenantA, supportID, "Suporte")
	if err := roles.Create(t.Context(), role); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := roles.FindByID(t.Context(), mustTenantID(t, tenantB), role.ID); !errors.Is(err, application.ErrRoleNotFound) {
		t.Errorf("FindByID no tenant B = %v, quer ErrRoleNotFound", err)
	}
	for tenant, want := range map[string]int{tenantA: 1, tenantB: 0} {
		if got := countAll(t, pool, tenant, "roles"); got != want {
			t.Errorf("papéis vistos pelo tenant %s = %d, quer %d", tenant, got, want)
		}
	}
}

func TestRolesUpdateSavesChanges(t *testing.T) {
	t.Parallel()

	roles := accesspg.NewRoles(migratedAppPool(t))
	role := newRole(t, tenantA, supportID, "Suporte")
	if err := roles.Create(t.Context(), role); err != nil {
		t.Fatalf("Create: %v", err)
	}
	before := role.UpdatedAt
	role.Update(mustName(t, "Atendimento"), nil, createdAt.Add(time.Hour))
	if err := roles.Update(t.Context(), role, before); err != nil {
		t.Fatalf("Update: %v", err)
	}
	got, err := roles.FindByID(t.Context(), role.TenantID, role.ID)
	if err != nil || got.Name != role.Name || len(got.Permissions) != 0 || !got.UpdatedAt.Equal(role.UpdatedAt) {
		t.Errorf("FindByID = %+v, %v; quer %+v", got, err, role)
	}
}

func TestRolesUpdateFailures(t *testing.T) {
	t.Parallel()

	roles := accesspg.NewRoles(migratedAppPool(t))
	support := newRole(t, tenantA, supportID, "Suporte")
	finance := newRole(t, tenantA, financeID, "Financeiro")
	for _, role := range []domain.Role{support, finance} {
		if err := roles.Create(t.Context(), role); err != nil {
			t.Fatalf("Create: %v", err)
		}
	}
	if err := roles.Update(t.Context(), support, createdAt.Add(-time.Hour)); !errors.Is(err, application.ErrRoleConflict) {
		t.Errorf("Update com leitura velha = %v, quer ErrRoleConflict", err)
	}
	unknown := newRole(t, tenantB, supportID, "Suporte")
	if err := roles.Update(t.Context(), unknown, createdAt); !errors.Is(err, application.ErrRoleNotFound) {
		t.Errorf("Update de papel desconhecido = %v, quer ErrRoleNotFound", err)
	}
	finance.Name = support.Name
	if err := roles.Update(t.Context(), finance, createdAt); !errors.Is(err, application.ErrRoleNameTaken) {
		t.Errorf("Update com nome repetido = %v, quer ErrRoleNameTaken", err)
	}
}

func TestRolesListPagesByID(t *testing.T) {
	t.Parallel()

	roles := accesspg.NewRoles(migratedAppPool(t))
	for _, role := range []domain.Role{newRole(t, tenantA, supportID, "Suporte"), newRole(t, tenantA, financeID, "Financeiro")} {
		if err := roles.Create(t.Context(), role); err != nil {
			t.Fatalf("Create: %v", err)
		}
	}
	tenant := mustTenantID(t, tenantA)
	first, err := roles.List(t.Context(), tenant, domain.RoleID{}, 1)
	if err != nil || len(first) != 1 || first[0].ID.String() != supportID {
		t.Fatalf("primeira página = %+v, %v", first, err)
	}
	second, err := roles.List(t.Context(), tenant, first[0].ID, 10)
	if err != nil || len(second) != 1 || second[0].ID.String() != financeID {
		t.Errorf("segunda página = %+v, %v", second, err)
	}
}

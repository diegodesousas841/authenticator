package postgres_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
	accesspg "github.com/diegodesousas841/authenticator/internal/access/infrastructure/postgres"
	"github.com/diegodesousas841/authenticator/internal/platform/postgres"
)

const anaID = "5e2a9b1c-3d4f-4a6b-8c7d-9e0f1a2b3c01"

func mustSubject(t *testing.T, subjectType string) domain.Subject {
	t.Helper()

	subject, err := domain.NewSubject(subjectType, anaID)
	if err != nil {
		t.Fatalf("NewSubject: %v", err)
	}
	return subject
}

func assignment(t *testing.T, tenant, role, subjectType string) domain.Assignment {
	t.Helper()

	return domain.Assignment{
		TenantID: mustTenantID(t, tenant), RoleID: mustRoleID(t, role), Subject: mustSubject(t, subjectType), CreatedAt: createdAt,
	}
}

// withRoles grava os papéis de suporte e de finanças no tenant A.
func withRoles(t *testing.T) (*postgres.Pool, *accesspg.Assignments) {
	t.Helper()

	pool := migratedAppPool(t)
	roles := accesspg.NewRoles(pool)
	for _, role := range []domain.Role{newRole(t, tenantA, supportID, "Suporte"), newRole(t, tenantA, financeID, "Financeiro")} {
		if err := roles.Create(t.Context(), role); err != nil {
			t.Fatalf("Create: %v", err)
		}
	}
	return pool, accesspg.NewAssignments(pool)
}

func roleIDs(roles []domain.Role) []string {
	ids := make([]string, 0, len(roles))
	for _, role := range roles {
		ids = append(ids, role.ID.String())
	}
	return ids
}

func TestAssignmentsAssignAndReadInOrder(t *testing.T) {
	t.Parallel()

	_, assignments := withRoles(t)
	for _, role := range []string{financeID, supportID} {
		if err := assignments.Assign(t.Context(), assignment(t, tenantA, role, "user")); err != nil {
			t.Fatalf("Assign: %v", err)
		}
	}
	roles, err := assignments.RolesOf(t.Context(), mustTenantID(t, tenantA), mustSubject(t, "user"))
	if err != nil || len(roles) != 2 || roles[0].ID.String() != supportID || roles[1].ID.String() != financeID {
		t.Errorf("RolesOf = %v, %v; quer suporte e finanças", roleIDs(roles), err)
	}
}

func TestAssignmentsRepeatedAssignChangesNothing(t *testing.T) {
	t.Parallel()

	pool, assignments := withRoles(t)
	for range 2 {
		if err := assignments.Assign(t.Context(), assignment(t, tenantA, supportID, "user")); err != nil {
			t.Fatalf("Assign: %v", err)
		}
	}
	if got := countAll(t, pool, tenantA, "role_assignments"); got != 1 {
		t.Errorf("atribuições = %d, quer 1", got)
	}
}

func TestAssignmentsRejectUnknownRole(t *testing.T) {
	t.Parallel()

	_, assignments := withRoles(t)
	err := assignments.Assign(t.Context(), assignment(t, tenantB, supportID, "user"))
	if !errors.Is(err, application.ErrRoleNotFound) {
		t.Errorf("Assign = %v, quer ErrRoleNotFound", err)
	}
}

// Um usuário e um client podem ter o mesmo ID sem dividir papéis.
func TestAssignmentsSeparateSubjectTypes(t *testing.T) {
	t.Parallel()

	_, assignments := withRoles(t)
	if err := assignments.Assign(t.Context(), assignment(t, tenantA, supportID, "user")); err != nil {
		t.Fatalf("Assign: %v", err)
	}
	roles, err := assignments.RolesOf(t.Context(), mustTenantID(t, tenantA), mustSubject(t, "client"))
	if err != nil || len(roles) != 0 {
		t.Errorf("RolesOf = %v, %v; quer nenhum papel", roleIDs(roles), err)
	}
}

func TestAssignmentsUnassignRemovesOnlyThatRole(t *testing.T) {
	t.Parallel()

	_, assignments := withRoles(t)
	for _, role := range []string{supportID, financeID} {
		if err := assignments.Assign(t.Context(), assignment(t, tenantA, role, "user")); err != nil {
			t.Fatalf("Assign: %v", err)
		}
	}
	tenant, subject := mustTenantID(t, tenantA), mustSubject(t, "user")
	for range 2 {
		if err := assignments.Unassign(t.Context(), tenant, mustRoleID(t, supportID), subject); err != nil {
			t.Fatalf("Unassign: %v", err)
		}
	}
	roles, err := assignments.RolesOf(t.Context(), tenant, subject)
	if err != nil || len(roles) != 1 || roles[0].ID.String() != financeID {
		t.Errorf("RolesOf = %v, %v; quer só finanças", roleIDs(roles), err)
	}
}

func TestAssignmentsAreIsolatedByTenant(t *testing.T) {
	t.Parallel()

	pool, assignments := withRoles(t)
	if err := assignments.Assign(t.Context(), assignment(t, tenantA, supportID, "user")); err != nil {
		t.Fatalf("Assign: %v", err)
	}
	roles, err := assignments.RolesOf(t.Context(), mustTenantID(t, tenantB), mustSubject(t, "user"))
	if err != nil || len(roles) != 0 {
		t.Errorf("RolesOf no tenant B = %v, %v; quer nenhum papel", roleIDs(roles), err)
	}
	for tenant, want := range map[string]int{tenantA: 1, tenantB: 0} {
		if got := countAll(t, pool, tenant, "role_assignments"); got != want {
			t.Errorf("atribuições vistas pelo tenant %s = %d, quer %d", tenant, got, want)
		}
	}
}

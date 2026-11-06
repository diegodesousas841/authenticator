package application_test

import (
	"context"
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

const (
	anaID    = "5e2a9b1c-3d4f-4a6b-8c7d-9e0f1a2b3c01"
	portalID = "5e2a9b1c-3d4f-4a6b-8c7d-9e0f1a2b3c02"
)

// fakeAssignments guarda atribuições em memória, sobre os papéis de roles.
type fakeAssignments struct {
	roles  *fakeRoles
	stored map[domain.Subject][]domain.RoleID
	err    error
}

func newFakeAssignments(roles *fakeRoles) *fakeAssignments {
	return &fakeAssignments{roles: roles, stored: map[domain.Subject][]domain.RoleID{}}
}

func (f *fakeAssignments) Assign(_ context.Context, assignment domain.Assignment) error {
	if _, ok := f.roles.byID[assignment.RoleID.String()]; !ok {
		return application.ErrRoleNotFound
	}
	f.stored[assignment.Subject] = append(f.stored[assignment.Subject], assignment.RoleID)
	return nil
}

func (f *fakeAssignments) Unassign(_ context.Context, _ domain.TenantID, _ domain.RoleID, subject domain.Subject) error {
	delete(f.stored, subject)
	return nil
}

func (f *fakeAssignments) RolesOf(_ context.Context, _ domain.TenantID, subject domain.Subject) ([]domain.Role, error) {
	if f.err != nil {
		return nil, f.err
	}
	var roles []domain.Role
	for _, id := range f.stored[subject] {
		roles = append(roles, f.roles.byID[id.String()])
	}
	return roles, nil
}

// fakeSubjects diz que existem só os sujeitos de known.
type fakeSubjects struct {
	known map[string]bool
	err   error
}

func (f fakeSubjects) Exists(_ context.Context, _ domain.TenantID, subject domain.Subject) (bool, error) {
	return f.known[subject.ID.String()], f.err
}

func subjects() fakeSubjects {
	return fakeSubjects{known: map[string]bool{anaID: true, portalID: true}}
}

// assigned devolve a API de faturamento e as atribuições, com o papel de
// suporte, que lê faturas, dado à Ana e ao portal.
func assigned(t *testing.T) (*fakeAPIs, *fakeAssignments) {
	t.Helper()

	apis := billingAPIs(t)
	roles := newFakeRoles()
	createSupport(t, roles, apis)
	assignments := newFakeAssignments(roles)
	uc := application.NewAssignRole(assignments, subjects(), fakeClock{fixedTime})
	for _, in := range []application.AssignRoleInput{
		{TenantID: tenantA, RoleID: supportID, SubjectType: "user", SubjectID: anaID},
		{TenantID: tenantA, RoleID: supportID, SubjectType: "client", SubjectID: portalID},
	} {
		if err := uc.Execute(t.Context(), in); err != nil {
			t.Fatalf("AssignRole: %v", err)
		}
	}
	return apis, assignments
}

func TestListSubjectRolesReadsAssignedRoles(t *testing.T) {
	t.Parallel()

	_, assignments := assigned(t)
	out, err := application.NewListSubjectRoles(assignments).Execute(t.Context(), application.ListSubjectRolesInput{
		TenantID: tenantA, SubjectType: "user", SubjectID: anaID,
	})
	if err != nil || len(out.Roles) != 1 || out.Roles[0].ID != supportID {
		t.Errorf("Execute = %+v, %v; quer o papel de suporte", out, err)
	}
}

func TestAssignRoleFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   application.AssignRoleInput
		want error
	}{
		{application.AssignRoleInput{TenantID: "acme", RoleID: supportID, SubjectType: "user", SubjectID: anaID}, application.ErrTenantNotFound},
		{application.AssignRoleInput{TenantID: tenantA, RoleID: "x", SubjectType: "user", SubjectID: anaID}, application.ErrRoleNotFound},
		{application.AssignRoleInput{TenantID: tenantA, RoleID: financeID, SubjectType: "user", SubjectID: anaID}, application.ErrRoleNotFound},
		{application.AssignRoleInput{TenantID: tenantA, RoleID: supportID, SubjectType: "group", SubjectID: anaID}, domain.ErrInvalidSubjectType},
		{application.AssignRoleInput{TenantID: tenantA, RoleID: supportID, SubjectType: "user", SubjectID: "ana"}, application.ErrSubjectNotFound},
		{application.AssignRoleInput{TenantID: tenantA, RoleID: supportID, SubjectType: "user", SubjectID: missingID}, application.ErrSubjectNotFound},
	}
	for _, tt := range tests {
		_, assignments := assigned(t)
		if err := application.NewAssignRole(assignments, subjects(), fakeClock{fixedTime}).Execute(t.Context(), tt.in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", tt.in, err, tt.want)
		}
	}
}

func TestAssignRoleReportsCheckFailure(t *testing.T) {
	t.Parallel()

	_, assignments := assigned(t)
	uc := application.NewAssignRole(assignments, fakeSubjects{err: errBoom}, fakeClock{fixedTime})
	in := application.AssignRoleInput{TenantID: tenantA, RoleID: supportID, SubjectType: "user", SubjectID: anaID}
	if err := uc.Execute(t.Context(), in); !errors.Is(err, errBoom) {
		t.Errorf("Execute = %v, quer errBoom", err)
	}
}

func TestUnassignRoleRemovesTheAssignment(t *testing.T) {
	t.Parallel()

	_, assignments := assigned(t)
	in := application.UnassignRoleInput{TenantID: tenantA, RoleID: supportID, SubjectType: "user", SubjectID: anaID}
	if err := application.NewUnassignRole(assignments).Execute(t.Context(), in); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	out, err := application.NewListSubjectRoles(assignments).Execute(t.Context(), application.ListSubjectRolesInput{
		TenantID: tenantA, SubjectType: "user", SubjectID: anaID,
	})
	if err != nil || len(out.Roles) != 0 {
		t.Errorf("Execute = %+v, %v; quer nenhum papel", out, err)
	}
}

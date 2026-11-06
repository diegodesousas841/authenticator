package application_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

const (
	supportID = "1c7e4d2a-8b3f-4e6a-9c2d-7f1a0b3e5d01"
	financeID = "1c7e4d2a-8b3f-4e6a-9c2d-7f1a0b3e5d02"
)

// fakeRoleIDs devolve os IDs na ordem dada.
type fakeRoleIDs struct{ ids []string }

func (f *fakeRoleIDs) NewRoleID() (domain.RoleID, error) {
	raw := f.ids[0]
	f.ids = f.ids[1:]
	return domain.ParseRoleID(raw)
}

// fakeRoles guarda papéis em memória, com os erros que o banco devolveria.
type fakeRoles struct {
	byID   map[string]domain.Role
	writes int
}

func newFakeRoles() *fakeRoles {
	return &fakeRoles{byID: map[string]domain.Role{}}
}

func (f *fakeRoles) Create(_ context.Context, role domain.Role) error {
	for _, existing := range f.byID {
		if existing.Name == role.Name {
			return application.ErrRoleNameTaken
		}
	}
	f.byID[role.ID.String()] = role
	f.writes++
	return nil
}

func (f *fakeRoles) FindByID(_ context.Context, _ domain.TenantID, id domain.RoleID) (domain.Role, error) {
	role, ok := f.byID[id.String()]
	if !ok {
		return domain.Role{}, application.ErrRoleNotFound
	}
	return role, nil
}

func readInvoices() []application.RolePermissionInput {
	return []application.RolePermissionInput{{APIID: billingID, Permission: "invoices:read"}}
}

func supportInput() application.CreateRoleInput {
	return application.CreateRoleInput{TenantID: tenantA, Name: "Suporte", Permissions: readInvoices()}
}

func billingAPIs(t *testing.T) *fakeAPIs {
	t.Helper()

	apis := newFakeAPIs()
	createBilling(t, apis)
	return apis
}

func createSupport(t *testing.T, roles *fakeRoles, apis *fakeAPIs) application.RoleOutput {
	t.Helper()

	uc := application.NewCreateRole(roles, apis, &fakeRoleIDs{ids: []string{supportID}}, fakeClock{fixedTime})
	out, err := uc.Execute(t.Context(), supportInput())
	if err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	return out
}

func TestCreateRoleStoresTheRole(t *testing.T) {
	t.Parallel()

	roles := newFakeRoles()
	got := createSupport(t, roles, billingAPIs(t))
	want := application.RoleOutput{
		ID: supportID, TenantID: tenantA, Name: "Suporte",
		Permissions: []application.RolePermissionOutput{{APIID: billingID, Permission: "invoices:read"}},
		CreatedAt:   fixedTime, UpdatedAt: fixedTime,
	}
	if !reflect.DeepEqual(got, want) || roles.writes != 1 {
		t.Errorf("Execute = %+v com %d gravações, quer %+v", got, roles.writes, want)
	}
}

func TestCreateRoleRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		change func(*application.CreateRoleInput)
		want   error
	}{
		{func(in *application.CreateRoleInput) { in.TenantID = "acme" }, application.ErrTenantNotFound},
		{func(in *application.CreateRoleInput) { in.Name = " " }, domain.ErrNameRequired},
		{func(in *application.CreateRoleInput) { in.Permissions[0].APIID = "billing" }, domain.ErrInvalidAPIID},
		{func(in *application.CreateRoleInput) { in.Permissions[0].APIID = missingID }, application.ErrAPINotFound},
		{func(in *application.CreateRoleInput) { in.Permissions[0].Permission = "invoices" }, domain.ErrInvalidPermission},
		{func(in *application.CreateRoleInput) { in.Permissions[0].Permission = "charges:read" }, application.ErrUnknownPermission},
		{func(in *application.CreateRoleInput) { in.Permissions = append(in.Permissions, in.Permissions[0]) }, domain.ErrDuplicateRolePermission},
	}
	for _, tt := range tests {
		in := supportInput()
		tt.change(&in)
		roles := newFakeRoles()
		uc := application.NewCreateRole(roles, billingAPIs(t), &fakeRoleIDs{ids: []string{supportID}}, fakeClock{fixedTime})
		if _, err := uc.Execute(t.Context(), in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", in, err, tt.want)
		}
		if roles.writes != 0 {
			t.Errorf("Execute(%+v) gravou com entrada inválida", in)
		}
	}
}

func TestGetRoleFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   application.GetRoleInput
		want error
	}{
		{application.GetRoleInput{TenantID: "acme", ID: supportID}, application.ErrTenantNotFound},
		{application.GetRoleInput{TenantID: tenantA, ID: "suporte"}, application.ErrRoleNotFound},
		{application.GetRoleInput{TenantID: tenantA, ID: financeID}, application.ErrRoleNotFound},
	}
	for _, tt := range tests {
		if _, err := application.NewGetRole(newFakeRoles()).Execute(t.Context(), tt.in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", tt.in, err, tt.want)
		}
	}
}

func TestGetRoleReadsTheRole(t *testing.T) {
	t.Parallel()

	roles := newFakeRoles()
	want := createSupport(t, roles, billingAPIs(t))
	got, err := application.NewGetRole(roles).Execute(t.Context(), application.GetRoleInput{TenantID: tenantA, ID: supportID})
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Execute = %+v, %v; quer %+v", got, err, want)
	}
}

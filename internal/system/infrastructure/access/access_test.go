package access_test

import (
	"context"
	"reflect"
	"testing"

	accessapp "github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/system/application"
	"github.com/diegodesousas841/authenticator/internal/system/infrastructure/access"
)

type createAPI func(context.Context, accessapp.CreateAPIInput) (accessapp.APIOutput, error)

func (f createAPI) Execute(ctx context.Context, in accessapp.CreateAPIInput) (accessapp.APIOutput, error) {
	return f(ctx, in)
}

type createRole func(context.Context, accessapp.CreateRoleInput) (accessapp.RoleOutput, error)

func (f createRole) Execute(ctx context.Context, in accessapp.CreateRoleInput) (accessapp.RoleOutput, error) {
	return f(ctx, in)
}

type assignRole func(context.Context, accessapp.AssignRoleInput) error

func (f assignRole) Execute(ctx context.Context, in accessapp.AssignRoleInput) error {
	return f(ctx, in)
}

func TestAPIsCreateReturnsTheAPIID(t *testing.T) {
	t.Parallel()

	var got accessapp.CreateAPIInput
	apis := access.NewAPIs(createAPI(func(_ context.Context, in accessapp.CreateAPIInput) (accessapp.APIOutput, error) {
		got = in
		return accessapp.APIOutput{ID: "api-1"}, nil
	}))
	id, err := apis.Create(t.Context(), "t-1", "https://authenticator/admin", "Administração", []string{"admin"})
	want := accessapp.CreateAPIInput{TenantID: "t-1", Audience: "https://authenticator/admin", Name: "Administração", Permissions: []string{"admin"}}
	if err != nil || id != "api-1" || !reflect.DeepEqual(got, want) {
		t.Errorf("Create = %q, %v; pedido %+v", id, err, got)
	}
}

func TestRolesCreateAndAssign(t *testing.T) {
	t.Parallel()

	var created accessapp.CreateRoleInput
	var assigned accessapp.AssignRoleInput
	roles := access.NewRoles(
		createRole(func(_ context.Context, in accessapp.CreateRoleInput) (accessapp.RoleOutput, error) {
			created = in
			return accessapp.RoleOutput{ID: "role-1"}, nil
		}),
		assignRole(func(_ context.Context, in accessapp.AssignRoleInput) error {
			assigned = in
			return nil
		}),
	)
	id, err := roles.Create(t.Context(), "t-1", "Administradores", []application.Permission{{APIID: "api-1", Name: "admin"}})
	want := accessapp.CreateRoleInput{TenantID: "t-1", Name: "Administradores", Permissions: []accessapp.RolePermissionInput{{APIID: "api-1", Permission: "admin"}}}
	if err != nil || id != "role-1" || !reflect.DeepEqual(created, want) {
		t.Errorf("Create = %q, %v; pedido %+v", id, err, created)
	}
	if err := roles.Assign(t.Context(), "t-1", "role-1", application.Subject{Type: application.SubjectClient, ID: "c-1"}); err != nil ||
		assigned != (accessapp.AssignRoleInput{TenantID: "t-1", RoleID: "role-1", SubjectType: "client", SubjectID: "c-1"}) {
		t.Errorf("Assign = %v; pedido %+v", err, assigned)
	}
}

package domain_test

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

const (
	support  = "1c7e4d2a-8b3f-4e6a-9c2d-7f1a0b3e5d01"
	payments = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a02"
)

func rolePermission(t *testing.T, api, permission string) domain.RolePermission {
	t.Helper()

	id, err := domain.ParseAPIID(api)
	if err != nil {
		t.Fatalf("ParseAPIID: %v", err)
	}
	parsed, err := domain.NewPermission(permission)
	if err != nil {
		t.Fatalf("NewPermission: %v", err)
	}
	return domain.RolePermission{APIID: id, Permission: parsed}
}

func newRole(t *testing.T, permissions ...domain.RolePermission) domain.Role {
	t.Helper()

	id, err := domain.ParseRoleID(support)
	if err != nil {
		t.Fatalf("ParseRoleID: %v", err)
	}
	tenantID, err := domain.ParseTenantID(tenantA)
	if err != nil {
		t.Fatalf("ParseTenantID: %v", err)
	}
	name, err := domain.NewName("Suporte")
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	list, err := domain.NewRolePermissions(permissions)
	if err != nil {
		t.Fatalf("NewRolePermissions: %v", err)
	}
	return domain.NewRole(id, tenantID, name, list, createdAt)
}

func TestParseRoleIDRejectsAnythingElse(t *testing.T) {
	t.Parallel()

	if _, err := domain.ParseRoleID("suporte"); !errors.Is(err, domain.ErrInvalidRoleID) {
		t.Errorf("ParseRoleID = %v, quer ErrInvalidRoleID", err)
	}
}

// Duas APIs podem declarar o mesmo nome de permissão.
func TestNewRolePermissionsSortsByAPIAndPermission(t *testing.T) {
	t.Parallel()

	want := domain.RolePermissions{
		rolePermission(t, billing, "invoices:read"),
		rolePermission(t, billing, "invoices:write"),
		rolePermission(t, payments, "invoices:read"),
	}
	got, err := domain.NewRolePermissions([]domain.RolePermission{want[2], want[1], want[0]})
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("NewRolePermissions = %v, %v; quer %v", got, err, want)
	}
}

func TestNewRolePermissionsRejectsInvalidList(t *testing.T) {
	t.Parallel()

	read := rolePermission(t, billing, "invoices:read")
	if _, err := domain.NewRolePermissions([]domain.RolePermission{read, read}); !errors.Is(err, domain.ErrDuplicateRolePermission) {
		t.Errorf("com repetição = %v, quer ErrDuplicateRolePermission", err)
	}
	many := make([]domain.RolePermission, domain.MaxRolePermissions+1)
	if _, err := domain.NewRolePermissions(many); !errors.Is(err, domain.ErrTooManyRolePermissions) {
		t.Errorf("com %d itens = %v, quer ErrTooManyRolePermissions", len(many), err)
	}
}

func TestRolePermissionsForAPIKeepsOnlyThatAPI(t *testing.T) {
	t.Parallel()

	role := newRole(t, rolePermission(t, billing, "invoices:read"), rolePermission(t, payments, "charges:write"))
	api, err := domain.ParseAPIID(billing)
	if err != nil {
		t.Fatalf("ParseAPIID: %v", err)
	}
	if got, want := role.Permissions.ForAPI(api).Strings(), []string{"invoices:read"}; !reflect.DeepEqual(got, want) {
		t.Errorf("ForAPI = %v, quer %v", got, want)
	}
}

func TestRoleUpdateChangesNameAndPermissions(t *testing.T) {
	t.Parallel()

	role := newRole(t)
	name, err := domain.NewName("Atendimento")
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	list := domain.RolePermissions{rolePermission(t, billing, "invoices:read")}
	later := createdAt.Add(time.Hour)
	role.Update(name, list, later)
	if role.Name != name || !reflect.DeepEqual(role.Permissions, list) || !role.UpdatedAt.Equal(later) {
		t.Errorf("Role = %+v", role)
	}
}

func TestRoleUpdateWithoutChangeKeepsUpdatedAt(t *testing.T) {
	t.Parallel()

	role := newRole(t, rolePermission(t, billing, "invoices:read"))
	role.Update(role.Name, role.Permissions, createdAt.Add(time.Hour))
	if !role.UpdatedAt.Equal(createdAt) {
		t.Errorf("UpdatedAt = %s, quer %s", role.UpdatedAt, createdAt)
	}
}

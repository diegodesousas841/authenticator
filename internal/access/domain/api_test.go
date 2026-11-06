package domain_test

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

var createdAt = time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)

func newAPI(t *testing.T, permissions ...string) domain.API {
	t.Helper()

	id, err := domain.ParseAPIID(billing)
	if err != nil {
		t.Fatalf("ParseAPIID: %v", err)
	}
	tenantID, err := domain.ParseTenantID(tenantA)
	if err != nil {
		t.Fatalf("ParseTenantID: %v", err)
	}
	audience, err := domain.NewAudience("https://billing.acme.com")
	if err != nil {
		t.Fatalf("NewAudience: %v", err)
	}
	name, err := domain.NewName("Faturamento")
	if err != nil {
		t.Fatalf("NewName: %v", err)
	}
	return domain.NewAPI(id, tenantID, audience, name, mustPermissions(t, permissions...), createdAt)
}

func mustPermissions(t *testing.T, raw ...string) domain.Permissions {
	t.Helper()

	permissions, err := domain.NewPermissions(raw)
	if err != nil {
		t.Fatalf("NewPermissions: %v", err)
	}
	return permissions
}

func TestNewAPIStartsWithCreationTime(t *testing.T) {
	t.Parallel()

	api := newAPI(t, "invoices:read")
	if !api.CreatedAt.Equal(createdAt) || !api.UpdatedAt.Equal(createdAt) {
		t.Errorf("API = %+v, quer criada em %s", api, createdAt)
	}
}

func TestAddPermissionsMergesInOrder(t *testing.T) {
	t.Parallel()

	api := newAPI(t, "invoices:write")
	later := createdAt.Add(time.Hour)
	if err := api.AddPermissions(mustPermissions(t, "invoices:read"), later); err != nil {
		t.Fatalf("AddPermissions: %v", err)
	}
	if want := []string{"invoices:read", "invoices:write"}; !reflect.DeepEqual(api.Permissions.Strings(), want) {
		t.Errorf("Permissions = %v, quer %v", api.Permissions.Strings(), want)
	}
	if !api.UpdatedAt.Equal(later) {
		t.Errorf("UpdatedAt = %s, quer %s", api.UpdatedAt, later)
	}
}

func TestAddPermissionsRejectsPermissionAlreadyInAPI(t *testing.T) {
	t.Parallel()

	api := newAPI(t, "invoices:read")
	before := api.Permissions.Strings()
	err := api.AddPermissions(mustPermissions(t, "invoices:read"), createdAt.Add(time.Hour))
	if !errors.Is(err, domain.ErrPermissionTaken) {
		t.Errorf("AddPermissions = %v, quer ErrPermissionTaken", err)
	}
	if !reflect.DeepEqual(api.Permissions.Strings(), before) || !api.UpdatedAt.Equal(createdAt) {
		t.Errorf("AddPermissions recusado mudou a API: %+v", api)
	}
}

func TestAddPermissionsRejectsTooManyPermissions(t *testing.T) {
	t.Parallel()

	api := newAPI(t)
	for i := range domain.MaxAPIPermissions {
		permission, err := domain.NewPermission("resource:action" + letters(i))
		if err != nil {
			t.Fatalf("NewPermission: %v", err)
		}
		api.Permissions = append(api.Permissions, permission)
	}
	err := api.AddPermissions(mustPermissions(t, "invoices:read"), createdAt)
	if !errors.Is(err, domain.ErrTooManyPermissions) {
		t.Errorf("AddPermissions = %v, quer ErrTooManyPermissions", err)
	}
}

// letters escreve n em letras, para gerar permissões distintas e válidas.
func letters(n int) string {
	out := ""
	for {
		out += string(rune('a' + n%26))
		n /= 26
		if n == 0 {
			return out
		}
	}
}

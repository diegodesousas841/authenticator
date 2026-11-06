package access_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	accessapp "github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
	"github.com/diegodesousas841/authenticator/internal/client/infrastructure/access"
)

const (
	tenantA    = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	billingAPI = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8aa1"
)

var errBoom = errors.New("falha simulada")

// fakePermissions guarda o pedido e devolve err.
type fakePermissions struct {
	got accessapp.CheckPermissionsInput
	err error
}

func (f *fakePermissions) Execute(_ context.Context, in accessapp.CheckPermissionsInput) error {
	f.got = in
	return f.err
}

func check(t *testing.T, permissions access.PermissionChecker) error {
	t.Helper()

	tenantID, err := domain.ParseTenantID(tenantA)
	if err != nil {
		t.Fatalf("ParseTenantID: %v", err)
	}
	scope, err := domain.NewScope(billingAPI, "invoices:read")
	if err != nil {
		t.Fatalf("NewScope: %v", err)
	}
	return access.NewChecker(permissions).Check(t.Context(), tenantID, domain.Scopes{scope})
}

func TestCheckerAsksAccessAboutTheScopes(t *testing.T) {
	t.Parallel()

	permissions := &fakePermissions{}
	if err := check(t, permissions); err != nil {
		t.Fatalf("Check: %v", err)
	}
	want := accessapp.CheckPermissionsInput{
		TenantID:    tenantA,
		Permissions: []accessapp.RolePermissionInput{{APIID: billingAPI, Permission: "invoices:read"}},
	}
	if !reflect.DeepEqual(permissions.got, want) {
		t.Errorf("access recebeu %+v, quer %+v", permissions.got, want)
	}
}

func TestCheckerTranslatesMissingAPIAndPermission(t *testing.T) {
	t.Parallel()

	for _, cause := range []error{accessapp.ErrAPINotFound, accessapp.ErrUnknownPermission} {
		err := check(t, &fakePermissions{err: fmt.Errorf("contexto: %w", cause)})
		if !errors.Is(err, application.ErrUnknownScope) {
			t.Errorf("Check com %v = %v, quer ErrUnknownScope", cause, err)
		}
	}
}

func TestCheckerReportsOtherFailures(t *testing.T) {
	t.Parallel()

	if err := check(t, &fakePermissions{err: errBoom}); !errors.Is(err, errBoom) {
		t.Errorf("Check = %v, quer errBoom", err)
	}
}

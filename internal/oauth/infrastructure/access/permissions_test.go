package access_test

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"testing"

	accessapp "github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/domain"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/access"
)

const (
	tenantID   = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"
	portalID   = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	apiID      = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8a01"
	billingAPI = "https://billing.acme.com"
	anaID      = "b2c3d4e5-f6a7-4b8c-9d0e-1f2a3b4c5d6e"
)

var errBoom = errors.New("falha simulada")

// resolvePermissions é o caso de uso de access feito de uma função.
type resolvePermissions func(context.Context, accessapp.ResolvePermissionsInput) (accessapp.ResolvePermissionsOutput, error)

func (f resolvePermissions) Execute(ctx context.Context, in accessapp.ResolvePermissionsInput) (accessapp.ResolvePermissionsOutput, error) {
	return f(ctx, in)
}

func returning(out accessapp.ResolvePermissionsOutput, err error) resolvePermissions {
	return func(context.Context, accessapp.ResolvePermissionsInput) (accessapp.ResolvePermissionsOutput, error) {
		return out, err
	}
}

func request(t *testing.T, scope string) application.ClientPermissionsRequest {
	t.Helper()
	tenant, err := domain.ParseTenantID(tenantID)
	if err != nil {
		t.Fatal(err)
	}
	audience, err := domain.ParseResource([]string{billingAPI})
	if err != nil {
		t.Fatal(err)
	}
	requested, err := domain.ParseScope(scope)
	if err != nil {
		t.Fatal(err)
	}
	return application.ClientPermissionsRequest{
		TenantID: tenant, Audience: audience, ClientID: portalID, Requested: requested,
		Defaults: []application.ClientScope{{APIID: apiID, Permission: "invoices:read"}},
	}
}

func TestResolveForClientAsksAccessAsTheClient(t *testing.T) {
	t.Parallel()

	var got accessapp.ResolvePermissionsInput
	resolver := access.NewResolver(resolvePermissions(
		func(_ context.Context, in accessapp.ResolvePermissionsInput) (accessapp.ResolvePermissionsOutput, error) {
			got = in
			return accessapp.ResolvePermissionsOutput{Permissions: []string{"invoices:write", "invoices:read"}}, nil
		}))

	scope, err := resolver.ResolveForClient(t.Context(), request(t, "invoices:write invoices:read"))
	if err != nil || scope.String() != "invoices:read invoices:write" {
		t.Errorf("ResolveForClient = %q, %v", scope, err)
	}
	want := accessapp.ResolvePermissionsInput{
		TenantID: tenantID, Audience: billingAPI, SubjectType: "client", SubjectID: portalID,
		Requested: []string{"invoices:read", "invoices:write"},
		Defaults:  []accessapp.RolePermissionInput{{APIID: apiID, Permission: "invoices:read"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("pedido ao access = %+v\nquer %+v", got, want)
	}
}

func TestResolveForClientWithNothingGrantedIsAnEmptyScope(t *testing.T) {
	t.Parallel()

	resolver := access.NewResolver(returning(accessapp.ResolvePermissionsOutput{Permissions: []string{}}, nil))
	if scope, err := resolver.ResolveForClient(t.Context(), request(t, "")); err != nil || !scope.IsEmpty() {
		t.Errorf("ResolveForClient = %q, %v; quer vazio", scope, err)
	}
}

func TestResolveForClientTranslatesTheAccessErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		cause error
		want  error
	}{
		{accessapp.ErrAPINotFound, domain.ErrInvalidTarget},
		{accessapp.ErrTenantNotFound, application.ErrTenantNotFound},
	}
	for _, tt := range tests {
		resolver := access.NewResolver(returning(accessapp.ResolvePermissionsOutput{}, fmt.Errorf("contexto: %w", tt.cause)))
		if _, err := resolver.ResolveForClient(t.Context(), request(t, "")); !errors.Is(err, tt.want) {
			t.Errorf("ResolveForClient com %v = %v, quer %v", tt.cause, err, tt.want)
		}
	}
}

func TestResolveForClientPropagatesOtherErrors(t *testing.T) {
	t.Parallel()

	resolver := access.NewResolver(returning(accessapp.ResolvePermissionsOutput{}, errBoom))
	if _, err := resolver.ResolveForClient(t.Context(), request(t, "")); !errors.Is(err, errBoom) {
		t.Errorf("ResolveForClient = %v, quer errBoom", err)
	}
}

func TestResolveForUserAsksAccessAsTheUserLimitedByTheClient(t *testing.T) {
	t.Parallel()

	var got accessapp.ResolvePermissionsInput
	resolver := access.NewResolver(resolvePermissions(
		func(_ context.Context, in accessapp.ResolvePermissionsInput) (accessapp.ResolvePermissionsOutput, error) {
			got = in
			return accessapp.ResolvePermissionsOutput{Permissions: []string{"invoices:read"}}, nil
		}))
	client := request(t, "invoices:read")
	scope, err := resolver.ResolveForUser(t.Context(), application.UserPermissionsRequest{
		TenantID: client.TenantID, Audience: client.Audience, UserID: anaID, Requested: client.Requested,
		Defaults: client.Defaults, Allowed: []application.ClientScope{{APIID: apiID, Permission: "invoices:write"}},
	})
	if err != nil || scope.String() != "invoices:read" {
		t.Errorf("ResolveForUser = %q, %v", scope, err)
	}
	want := accessapp.ResolvePermissionsInput{
		TenantID: tenantID, Audience: billingAPI, SubjectType: "user", SubjectID: anaID, Requested: []string{"invoices:read"},
		Defaults: []accessapp.RolePermissionInput{{APIID: apiID, Permission: "invoices:read"}},
		Allowed:  []accessapp.RolePermissionInput{{APIID: apiID, Permission: "invoices:write"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("pedido ao access = %+v\nquer %+v", got, want)
	}
}

func TestResolveForUserTranslatesAnUnknownAPI(t *testing.T) {
	t.Parallel()

	resolver := access.NewResolver(returning(accessapp.ResolvePermissionsOutput{}, fmt.Errorf("contexto: %w", accessapp.ErrAPINotFound)))
	client := request(t, "")
	_, err := resolver.ResolveForUser(t.Context(), application.UserPermissionsRequest{TenantID: client.TenantID, Audience: client.Audience, UserID: anaID})
	if !errors.Is(err, domain.ErrInvalidTarget) {
		t.Errorf("ResolveForUser = %v, quer ErrInvalidTarget", err)
	}
}

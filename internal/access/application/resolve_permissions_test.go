package application_test

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

func (f *fakeAPIs) FindByAudience(_ context.Context, _ domain.TenantID, audience domain.Audience) (domain.API, error) {
	for _, api := range f.byID {
		if api.Audience == audience {
			return api, nil
		}
	}
	return domain.API{}, application.ErrAPINotFound
}

func resolveInput(subjectType, subjectID string) application.ResolvePermissionsInput {
	return application.ResolvePermissionsInput{
		TenantID: tenantA, Audience: billingAudience, SubjectType: subjectType, SubjectID: subjectID,
		Requested: []string{"invoices:read", "invoices:write"}, Allowed: []string{"invoices:read", "invoices:write"},
	}
}

func TestResolvePermissionsComputesEffectiveSet(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		change func(*application.ResolvePermissionsInput)
		want   []string
	}{
		{"usuário fica com o que os papéis dão", func(*application.ResolvePermissionsInput) {}, []string{"invoices:read"}},
		{"o client limita o usuário", func(in *application.ResolvePermissionsInput) { in.Allowed = []string{"invoices:write"} }, []string{}},
		{"client ignora Allowed", func(in *application.ResolvePermissionsInput) {
			in.SubjectType, in.SubjectID, in.Allowed = "client", portalID, nil
		}, []string{"invoices:read"}},
		{"sem pedido vale o padrão", func(in *application.ResolvePermissionsInput) {
			in.Requested, in.Defaults = nil, []string{"invoices:read"}
		}, []string{"invoices:read"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			apis, assignments := assigned(t)
			in := resolveInput("user", anaID)
			tt.change(&in)
			out, err := application.NewResolvePermissions(apis, assignments).Execute(t.Context(), in)
			if err != nil || !reflect.DeepEqual(out.Permissions, tt.want) {
				t.Errorf("Execute = %+v, %v; quer %v", out, err, tt.want)
			}
		})
	}
}

func TestResolvePermissionsFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		change func(*application.ResolvePermissionsInput)
		want   error
	}{
		{func(in *application.ResolvePermissionsInput) { in.TenantID = "acme" }, application.ErrTenantNotFound},
		{func(in *application.ResolvePermissionsInput) { in.Audience = "x" }, application.ErrAPINotFound},
		{func(in *application.ResolvePermissionsInput) { in.Audience = "https://outra.acme.com" }, application.ErrAPINotFound},
		{func(in *application.ResolvePermissionsInput) { in.SubjectType = "group" }, domain.ErrInvalidSubjectType},
		{func(in *application.ResolvePermissionsInput) { in.Requested = []string{"x"} }, domain.ErrInvalidPermission},
	}
	for _, tt := range tests {
		apis, assignments := assigned(t)
		in := resolveInput("user", anaID)
		tt.change(&in)
		if _, err := application.NewResolvePermissions(apis, assignments).Execute(t.Context(), in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", in, err, tt.want)
		}
	}
}

func TestCheckPermissionsConfirmsDeclaredPermissions(t *testing.T) {
	t.Parallel()

	uc := application.NewCheckPermissions(billingAPIs(t))
	if err := uc.Execute(t.Context(), application.CheckPermissionsInput{TenantID: tenantA, Permissions: readInvoices()}); err != nil {
		t.Errorf("Execute = %v", err)
	}
	unknown := []application.RolePermissionInput{{APIID: billingID, Permission: "charges:read"}}
	err := uc.Execute(t.Context(), application.CheckPermissionsInput{TenantID: tenantA, Permissions: unknown})
	if !errors.Is(err, application.ErrUnknownPermission) {
		t.Errorf("Execute = %v, quer ErrUnknownPermission", err)
	}
}

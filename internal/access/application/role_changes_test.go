package application_test

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

func (f *fakeRoles) List(_ context.Context, _ domain.TenantID, after domain.RoleID, limit int) ([]domain.Role, error) {
	var page []domain.Role
	for _, role := range f.byID {
		if role.ID.String() > after.String() {
			page = append(page, role)
		}
	}
	slices.SortFunc(page, func(a, b domain.Role) int { return cmp.Compare(a.ID.String(), b.ID.String()) })
	return page[:min(len(page), limit)], nil
}

func (f *fakeRoles) Update(_ context.Context, role domain.Role, expectedUpdatedAt time.Time) error {
	if !f.byID[role.ID.String()].UpdatedAt.Equal(expectedUpdatedAt) {
		return application.ErrRoleConflict
	}
	f.byID[role.ID.String()] = role
	f.writes++
	return nil
}

func TestListRolesPagesInOrder(t *testing.T) {
	t.Parallel()

	roles := newFakeRoles()
	apis := billingAPIs(t)
	createSupport(t, roles, apis)
	in := supportInput()
	in.Name = "Financeiro"
	if _, err := application.NewCreateRole(roles, apis, &fakeRoleIDs{ids: []string{financeID}}, fakeClock{fixedTime}).Execute(t.Context(), in); err != nil {
		t.Fatalf("CreateRole: %v", err)
	}

	list := application.NewListRoles(roles)
	first, err := list.Execute(t.Context(), application.ListRolesInput{TenantID: tenantA, Limit: 1})
	if err != nil || len(first.Roles) != 1 || first.Next != supportID {
		t.Fatalf("primeira página = %+v, %v", first, err)
	}
	second, err := list.Execute(t.Context(), application.ListRolesInput{TenantID: tenantA, After: first.Next})
	if err != nil || len(second.Roles) != 1 || second.Roles[0].ID != financeID || second.Next != "" {
		t.Errorf("segunda página = %+v, %v", second, err)
	}
	if _, err := list.Execute(t.Context(), application.ListRolesInput{TenantID: tenantA, After: "x"}); !errors.Is(err, application.ErrInvalidPagination) {
		t.Errorf("cursor inválido = %v, quer ErrInvalidPagination", err)
	}
}

func TestUpdateRoleChangesTheRole(t *testing.T) {
	t.Parallel()

	roles := newFakeRoles()
	apis := billingAPIs(t)
	createSupport(t, roles, apis)
	got, err := application.NewUpdateRole(roles, apis, fakeClock{later}).Execute(t.Context(), application.UpdateRoleInput{
		TenantID: tenantA, ID: supportID, Name: "Atendimento",
		Permissions: []application.RolePermissionInput{{APIID: billingID, Permission: "invoices:write"}},
	})
	if err != nil || got.Name != "Atendimento" || got.Permissions[0].Permission != "invoices:write" || !got.UpdatedAt.Equal(later) {
		t.Errorf("Execute = %+v, %v", got, err)
	}
}

func TestUpdateRoleWithoutChangeDoesNotWrite(t *testing.T) {
	t.Parallel()

	roles := newFakeRoles()
	apis := billingAPIs(t)
	createSupport(t, roles, apis)
	in := application.UpdateRoleInput{TenantID: tenantA, ID: supportID, Name: "Suporte", Permissions: readInvoices()}
	if _, err := application.NewUpdateRole(roles, apis, fakeClock{later}).Execute(t.Context(), in); err != nil || roles.writes != 1 {
		t.Errorf("Execute = %v com %d gravações, quer só a da criação", err, roles.writes)
	}
}

func TestUpdateRoleFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   application.UpdateRoleInput
		want error
	}{
		{application.UpdateRoleInput{TenantID: "acme", ID: supportID, Name: "X"}, application.ErrTenantNotFound},
		{application.UpdateRoleInput{TenantID: tenantA, ID: "x", Name: "X"}, application.ErrRoleNotFound},
		{application.UpdateRoleInput{TenantID: tenantA, ID: financeID, Name: "X"}, application.ErrRoleNotFound},
		{application.UpdateRoleInput{TenantID: tenantA, ID: supportID, Name: " "}, domain.ErrNameRequired},
	}
	for _, tt := range tests {
		roles := newFakeRoles()
		apis := billingAPIs(t)
		createSupport(t, roles, apis)
		if _, err := application.NewUpdateRole(roles, apis, fakeClock{later}).Execute(t.Context(), tt.in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", tt.in, err, tt.want)
		}
	}
}

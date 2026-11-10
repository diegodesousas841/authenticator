package application_test

import (
	"cmp"
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

// later é o instante de uma mudança depois da criação.
var later = fixedTime.Add(time.Hour)

func (f *fakeAPIs) List(_ context.Context, _ domain.TenantID, after domain.APIID, limit int) ([]domain.API, error) {
	var page []domain.API
	for _, api := range f.byID {
		if api.ID.String() > after.String() {
			page = append(page, api)
		}
	}
	slices.SortFunc(page, func(a, b domain.API) int { return cmp.Compare(a.ID.String(), b.ID.String()) })
	return page[:min(len(page), limit)], nil
}

func (f *fakeAPIs) Update(_ context.Context, api domain.API, expectedUpdatedAt time.Time) error {
	if f.updateErr != nil {
		return f.updateErr
	}
	stored, ok := f.byID[api.ID.String()]
	if !ok {
		return application.ErrAPINotFound
	}
	if !stored.UpdatedAt.Equal(expectedUpdatedAt) {
		return application.ErrAPIConflict
	}
	f.byID[api.ID.String()] = api
	f.writes++
	return nil
}

func TestListAPIsPagesInOrder(t *testing.T) {
	t.Parallel()

	apis := newFakeAPIs()
	uc := application.NewCreateAPI(apis, &fakeAPIIDs{ids: []string{billingID, paymentsID}}, fakeClock{fixedTime})
	for _, audience := range []string{billingAudience, "https://payments.acme.com"} {
		in := billingInput()
		in.Audience = audience
		if _, err := uc.Execute(t.Context(), in); err != nil {
			t.Fatalf("CreateAPI: %v", err)
		}
	}

	list := application.NewListAPIs(apis)
	first, err := list.Execute(t.Context(), application.ListAPIsInput{TenantID: tenantA, Limit: 1})
	if err != nil || len(first.APIs) != 1 || first.APIs[0].ID != billingID || first.Next != billingID {
		t.Fatalf("primeira página = %+v, %v", first, err)
	}
	second, err := list.Execute(t.Context(), application.ListAPIsInput{TenantID: tenantA, After: first.Next, Limit: 1})
	if err != nil || len(second.APIs) != 1 || second.APIs[0].ID != paymentsID || second.Next != "" {
		t.Errorf("segunda página = %+v, %v", second, err)
	}
}

func TestListAPIsRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   application.ListAPIsInput
		want error
	}{
		{application.ListAPIsInput{TenantID: "acme"}, application.ErrTenantNotFound},
		{application.ListAPIsInput{TenantID: tenantA, After: "billing"}, application.ErrInvalidPagination},
		{application.ListAPIsInput{TenantID: tenantA, Limit: -1}, application.ErrInvalidPagination},
	}
	for _, tt := range tests {
		if _, err := application.NewListAPIs(newFakeAPIs()).Execute(t.Context(), tt.in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", tt.in, err, tt.want)
		}
	}
}

func TestAddPermissionsGrowsTheAPI(t *testing.T) {
	t.Parallel()

	apis := newFakeAPIs()
	createBilling(t, apis)
	got, err := application.NewAddPermissions(apis, fakeClock{later}).Execute(t.Context(), application.AddPermissionsInput{
		TenantID: tenantA, ID: billingID, Permissions: []string{"credit_notes:read"},
	})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	want := []string{"credit_notes:read", "invoices:read", "invoices:write"}
	if !reflect.DeepEqual(got.Permissions, want) || !got.UpdatedAt.Equal(later) {
		t.Errorf("Execute = %+v, quer as permissões %v em %s", got, want, later)
	}
}

func TestAddPermissionsFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   application.AddPermissionsInput
		want error
	}{
		{application.AddPermissionsInput{TenantID: "acme", ID: billingID}, application.ErrTenantNotFound},
		{application.AddPermissionsInput{TenantID: tenantA, ID: "billing"}, application.ErrAPINotFound},
		{application.AddPermissionsInput{TenantID: tenantA, ID: missingID}, application.ErrAPINotFound},
		{application.AddPermissionsInput{TenantID: tenantA, ID: billingID, Permissions: []string{"x"}}, domain.ErrInvalidPermission},
		{application.AddPermissionsInput{TenantID: tenantA, ID: billingID, Permissions: []string{"invoices:read"}}, domain.ErrPermissionTaken},
	}
	for _, tt := range tests {
		apis := newFakeAPIs()
		createBilling(t, apis)
		writes := apis.writes
		if _, err := application.NewAddPermissions(apis, fakeClock{later}).Execute(t.Context(), tt.in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", tt.in, err, tt.want)
		}
		if apis.writes != writes {
			t.Errorf("Execute(%+v) gravou", tt.in)
		}
	}
}

func TestAddPermissionsReportsConflict(t *testing.T) {
	t.Parallel()

	apis := newFakeAPIs()
	createBilling(t, apis)
	apis.updateErr = application.ErrAPIConflict
	_, err := application.NewAddPermissions(apis, fakeClock{later}).Execute(t.Context(), application.AddPermissionsInput{
		TenantID: tenantA, ID: billingID, Permissions: []string{"credit_notes:read"},
	})
	if !errors.Is(err, application.ErrAPIConflict) {
		t.Errorf("Execute = %v, quer ErrAPIConflict", err)
	}
}

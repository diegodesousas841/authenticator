package application_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
)

func billingInput() application.CreateAPIInput {
	return application.CreateAPIInput{
		TenantID: tenantA, Audience: billingAudience, Name: "Faturamento",
		Permissions: []string{"invoices:write", "invoices:read"},
	}
}

func createBilling(t *testing.T, apis *fakeAPIs) application.APIOutput {
	t.Helper()

	ids := &fakeAPIIDs{ids: []string{billingID}}
	out, err := application.NewCreateAPI(apis, ids, fakeClock{fixedTime}).Execute(t.Context(), billingInput())
	if err != nil {
		t.Fatalf("CreateAPI: %v", err)
	}
	return out
}

func TestCreateAPIStoresTheAPI(t *testing.T) {
	t.Parallel()

	apis := newFakeAPIs()
	got := createBilling(t, apis)
	want := application.APIOutput{
		ID: billingID, TenantID: tenantA, Audience: billingAudience, Name: "Faturamento",
		Permissions: []string{"invoices:read", "invoices:write"}, CreatedAt: fixedTime, UpdatedAt: fixedTime,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Execute = %+v, quer %+v", got, want)
	}
	if apis.writes != 1 {
		t.Errorf("gravações = %d, quer 1", apis.writes)
	}
}

func TestCreateAPIRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		change func(*application.CreateAPIInput)
		want   error
	}{
		{func(in *application.CreateAPIInput) { in.TenantID = "acme" }, application.ErrTenantNotFound},
		{func(in *application.CreateAPIInput) { in.TenantID = unknownTenant }, application.ErrTenantNotFound},
		{func(in *application.CreateAPIInput) { in.Audience = "billing" }, domain.ErrInvalidAudience},
		{func(in *application.CreateAPIInput) { in.Name = " " }, domain.ErrNameRequired},
		{func(in *application.CreateAPIInput) { in.Permissions = []string{"invoices"} }, domain.ErrInvalidPermission},
	}
	for _, tt := range tests {
		in := billingInput()
		tt.change(&in)
		apis := newFakeAPIs()
		uc := application.NewCreateAPI(apis, &fakeAPIIDs{ids: []string{billingID}}, fakeClock{fixedTime})
		if _, err := uc.Execute(t.Context(), in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", in, err, tt.want)
		}
		if apis.writes != 0 {
			t.Errorf("Execute(%+v) gravou com entrada inválida", in)
		}
	}
}

func TestCreateAPIRejectsTakenAudience(t *testing.T) {
	t.Parallel()

	apis := newFakeAPIs()
	createBilling(t, apis)
	uc := application.NewCreateAPI(apis, &fakeAPIIDs{ids: []string{paymentsID}}, fakeClock{fixedTime})
	if _, err := uc.Execute(t.Context(), billingInput()); !errors.Is(err, application.ErrAudienceTaken) {
		t.Errorf("Execute = %v, quer ErrAudienceTaken", err)
	}
}

func TestCreateAPIReportsIDFailure(t *testing.T) {
	t.Parallel()

	uc := application.NewCreateAPI(newFakeAPIs(), &fakeAPIIDs{err: errBoom}, fakeClock{fixedTime})
	if _, err := uc.Execute(t.Context(), billingInput()); !errors.Is(err, errBoom) {
		t.Errorf("Execute = %v, quer errBoom", err)
	}
}

func TestGetAPIReadsTheAPI(t *testing.T) {
	t.Parallel()

	apis := newFakeAPIs()
	want := createBilling(t, apis)
	got, err := application.NewGetAPI(apis).Execute(t.Context(), application.GetAPIInput{TenantID: tenantA, ID: billingID})
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("Execute = %+v, %v; quer %+v", got, err, want)
	}
}

func TestGetAPIFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   application.GetAPIInput
		want error
	}{
		{application.GetAPIInput{TenantID: "acme", ID: billingID}, application.ErrTenantNotFound},
		{application.GetAPIInput{TenantID: tenantA, ID: "billing"}, application.ErrAPINotFound},
		{application.GetAPIInput{TenantID: tenantA, ID: missingID}, application.ErrAPINotFound},
	}
	for _, tt := range tests {
		if _, err := application.NewGetAPI(newFakeAPIs()).Execute(t.Context(), tt.in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", tt.in, err, tt.want)
		}
	}
}

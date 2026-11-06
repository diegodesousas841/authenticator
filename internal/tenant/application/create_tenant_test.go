package application_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/tenant/application"
	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

func TestCreateTenantCreatesActiveTenant(t *testing.T) {
	t.Parallel()

	tenants := newFakeTenants()
	uc := application.NewCreateTenant(tenants, &fakeIDs{ids: []string{acmeID}}, fakeClock{fixedTime})

	out, err := uc.Execute(t.Context(), application.CreateTenantInput{Slug: "acme", Name: " Acme "})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	want := application.TenantOutput{
		ID: acmeID, Slug: "acme", Name: "Acme", Status: "active", CreatedAt: fixedTime, UpdatedAt: fixedTime,
	}
	if out != want {
		t.Errorf("Execute = %+v, quer %+v", out, want)
	}
	if _, ok := tenants.byID[acmeID]; !ok {
		t.Error("tenant não foi gravado")
	}
}

func TestCreateTenantRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   application.CreateTenantInput
		want error
	}{
		{application.CreateTenantInput{Slug: "Acme", Name: "Acme"}, domain.ErrInvalidSlug},
		{application.CreateTenantInput{Slug: "acme", Name: " "}, domain.ErrNameRequired},
	}
	for _, tt := range tests {
		tenants := newFakeTenants()
		uc := application.NewCreateTenant(tenants, &fakeIDs{ids: []string{acmeID}}, fakeClock{fixedTime})
		if _, err := uc.Execute(t.Context(), tt.in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", tt.in, err, tt.want)
		}
		if tenants.writes != 0 {
			t.Errorf("Execute(%+v) gravou com entrada inválida", tt.in)
		}
	}
}

func TestCreateTenantRejectsTakenSlug(t *testing.T) {
	t.Parallel()

	tenants := newFakeTenants(tenant(t, otherID, "acme", "Acme"))
	uc := application.NewCreateTenant(tenants, &fakeIDs{ids: []string{acmeID}}, fakeClock{fixedTime})

	_, err := uc.Execute(t.Context(), application.CreateTenantInput{Slug: "acme", Name: "Outra Acme"})
	if !errors.Is(err, application.ErrSlugTaken) {
		t.Errorf("Execute = %v, quer ErrSlugTaken", err)
	}
}

func TestCreateTenantFailsWhenIDGenerationFails(t *testing.T) {
	t.Parallel()

	tenants := newFakeTenants()
	uc := application.NewCreateTenant(tenants, &fakeIDs{err: errBoom}, fakeClock{fixedTime})

	if _, err := uc.Execute(t.Context(), application.CreateTenantInput{Slug: "acme", Name: "Acme"}); !errors.Is(err, errBoom) {
		t.Errorf("Execute = %v, quer o erro do gerador", err)
	}
	if tenants.writes != 0 {
		t.Error("gravou sem ID")
	}
}

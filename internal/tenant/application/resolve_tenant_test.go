package application_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/tenant/application"
)

func TestResolveTenantReturnsIDOfActiveTenant(t *testing.T) {
	t.Parallel()

	uc := application.NewResolveTenant(newFakeTenants(tenant(t, acmeID, "acme", "Acme")))
	out, err := uc.Execute(t.Context(), application.ResolveTenantInput{Slug: "acme"})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out != (application.ResolveTenantOutput{ID: acmeID, Slug: "acme"}) {
		t.Errorf("Execute = %+v, quer o ID do acme", out)
	}
}

func TestResolveTenantFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		slug string
		want error
	}{
		{"beta", application.ErrTenantNotFound},
		// Um slug inválido nunca existiu: para quem resolve a URL, é um tenant
		// que não existe.
		{"Not A Slug", application.ErrTenantNotFound},
		{"gama", application.ErrTenantDisabled},
	}
	uc := application.NewResolveTenant(newFakeTenants(
		tenant(t, acmeID, "acme", "Acme"),
		disabled(tenant(t, otherID, "gama", "Gama")),
	))
	for _, tt := range tests {
		if _, err := uc.Execute(t.Context(), application.ResolveTenantInput{Slug: tt.slug}); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%q) = %v, quer %v", tt.slug, err, tt.want)
		}
	}
}

package application_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/tenant/application"
	"github.com/diegodesousas841/authenticator/internal/tenant/domain"
)

func TestGetTenantReturnsTenant(t *testing.T) {
	t.Parallel()

	uc := application.NewGetTenant(newFakeTenants(tenant(t, acmeID, "acme", "Acme")))
	out, err := uc.Execute(t.Context(), application.GetTenantInput{ID: acmeID})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if out.ID != acmeID || out.Slug != "acme" || out.Status != "active" {
		t.Errorf("Execute = %+v, quer o tenant acme ativo", out)
	}
}

func TestGetTenantFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		id   string
		want error
	}{
		{otherID, application.ErrTenantNotFound},
		{"acme", domain.ErrInvalidID},
	}
	uc := application.NewGetTenant(newFakeTenants(tenant(t, acmeID, "acme", "Acme")))
	for _, tt := range tests {
		if _, err := uc.Execute(t.Context(), application.GetTenantInput{ID: tt.id}); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%q) = %v, quer %v", tt.id, err, tt.want)
		}
	}
}

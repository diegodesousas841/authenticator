package application_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/tenant/application"
)

func TestListTenantsPagesBySlug(t *testing.T) {
	t.Parallel()

	tenants := newFakeTenants(
		tenant(t, acmeID, "acme", "Acme"),
		tenant(t, otherID, "beta", "Beta"),
		tenant(t, "3a2b1c0d-9e8f-4a7b-8c6d-5e4f3a2b1c03", "gama", "Gama"),
	)
	uc := application.NewListTenants(tenants)

	first, err := uc.Execute(t.Context(), application.ListTenantsInput{Limit: 2})
	if err != nil {
		t.Fatalf("primeira página: %v", err)
	}
	if got := slugs(first.Tenants); len(got) != 2 || got[0] != "acme" || got[1] != "beta" || first.Next != "beta" {
		t.Errorf("primeira página = %v, Next %q; quer [acme beta], Next beta", got, first.Next)
	}

	last, err := uc.Execute(t.Context(), application.ListTenantsInput{After: first.Next, Limit: 2})
	if err != nil {
		t.Fatalf("última página: %v", err)
	}
	if got := slugs(last.Tenants); len(got) != 1 || got[0] != "gama" || last.Next != "" {
		t.Errorf("última página = %v, Next %q; quer [gama], sem Next", got, last.Next)
	}
}

func TestListTenantsAppliesDefaultAndMaxLimit(t *testing.T) {
	t.Parallel()

	tests := []struct{ limit, want int }{
		{0, application.DefaultTenantLimit},
		{application.MaxTenantLimit + 1, application.MaxTenantLimit},
	}
	for _, tt := range tests {
		tenants := newFakeTenants()
		if _, err := application.NewListTenants(tenants).Execute(t.Context(), application.ListTenantsInput{Limit: tt.limit}); err != nil {
			t.Fatalf("Execute(Limit %d): %v", tt.limit, err)
		}
		// Um a mais, para saber se existe a próxima página.
		if tenants.lastLimit != tt.want+1 {
			t.Errorf("Limit %d pediu %d ao repositório, quer %d", tt.limit, tenants.lastLimit, tt.want+1)
		}
	}
}

func TestListTenantsRejectsInvalidPagination(t *testing.T) {
	t.Parallel()

	for _, in := range []application.ListTenantsInput{{Limit: -1}, {After: "Not A Slug"}} {
		_, err := application.NewListTenants(newFakeTenants()).Execute(t.Context(), in)
		if !errors.Is(err, application.ErrInvalidPagination) {
			t.Errorf("Execute(%+v) = %v, quer ErrInvalidPagination", in, err)
		}
	}
}

func slugs(tenants []application.TenantOutput) []string {
	out := make([]string, 0, len(tenants))
	for _, tenant := range tenants {
		out = append(out, tenant.Slug)
	}
	return out
}

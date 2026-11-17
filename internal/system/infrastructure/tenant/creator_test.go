package tenant_test

import (
	"context"
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/system/application"
	"github.com/diegodesousas841/authenticator/internal/system/infrastructure/tenant"
	tenantapp "github.com/diegodesousas841/authenticator/internal/tenant/application"
)

type createTenant func(context.Context, tenantapp.CreateTenantInput) (tenantapp.TenantOutput, error)

func (f createTenant) Execute(ctx context.Context, in tenantapp.CreateTenantInput) (tenantapp.TenantOutput, error) {
	return f(ctx, in)
}

func TestCreateReturnsTheTenantID(t *testing.T) {
	t.Parallel()

	var got tenantapp.CreateTenantInput
	creator := tenant.NewCreator(createTenant(func(_ context.Context, in tenantapp.CreateTenantInput) (tenantapp.TenantOutput, error) {
		got = in
		return tenantapp.TenantOutput{ID: "t-1"}, nil
	}))
	id, err := creator.Create(t.Context(), "system", "Sistema")
	if err != nil || id != "t-1" || got != (tenantapp.CreateTenantInput{Slug: "system", Name: "Sistema"}) {
		t.Errorf("Create = %q, %v; pedido %+v", id, err, got)
	}
}

func TestCreateTranslatesATakenSlug(t *testing.T) {
	t.Parallel()

	creator := tenant.NewCreator(createTenant(func(context.Context, tenantapp.CreateTenantInput) (tenantapp.TenantOutput, error) {
		return tenantapp.TenantOutput{}, tenantapp.ErrSlugTaken
	}))
	if _, err := creator.Create(t.Context(), "system", "Sistema"); !errors.Is(err, application.ErrAlreadyBootstrapped) {
		t.Errorf("Create = %v, quer ErrAlreadyBootstrapped", err)
	}
}

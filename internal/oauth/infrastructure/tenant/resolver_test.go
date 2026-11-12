package tenant_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/oauth/application"
	"github.com/diegodesousas841/authenticator/internal/oauth/infrastructure/tenant"
	tenantapp "github.com/diegodesousas841/authenticator/internal/tenant/application"
)

const tenantID = "7c1d9e44-2f5b-4c8e-b1a7-3e9d5f2a6b02"

var errBoom = errors.New("falha simulada")

// resolveTenant é o caso de uso de tenant feito de uma função.
type resolveTenant func(context.Context, tenantapp.ResolveTenantInput) (tenantapp.ResolveTenantOutput, error)

func (f resolveTenant) Execute(ctx context.Context, in tenantapp.ResolveTenantInput) (tenantapp.ResolveTenantOutput, error) {
	return f(ctx, in)
}

func returning(out tenantapp.ResolveTenantOutput, err error) resolveTenant {
	return func(context.Context, tenantapp.ResolveTenantInput) (tenantapp.ResolveTenantOutput, error) {
		return out, err
	}
}

func TestResolveReturnsTheActiveTenant(t *testing.T) {
	t.Parallel()

	var got tenantapp.ResolveTenantInput
	resolver := tenant.NewResolver(resolveTenant(
		func(_ context.Context, in tenantapp.ResolveTenantInput) (tenantapp.ResolveTenantOutput, error) {
			got = in
			return tenantapp.ResolveTenantOutput{ID: tenantID, Slug: "acme"}, nil
		}))

	out, err := resolver.Resolve(context.Background(), "acme")
	if err != nil || out.ID.String() != tenantID || out.Slug != "acme" {
		t.Errorf("Resolve = %+v, %v, quer o tenant %s", out, err, tenantID)
	}
	if got.Slug != "acme" {
		t.Errorf("Slug = %q, quer acme", got.Slug)
	}
}

func TestResolveTranslatesMissingAndDisabledTenantsToNotFound(t *testing.T) {
	t.Parallel()

	for _, cause := range []error{tenantapp.ErrTenantNotFound, tenantapp.ErrTenantDisabled} {
		resolver := tenant.NewResolver(returning(tenantapp.ResolveTenantOutput{}, fmt.Errorf("contexto: %w", cause)))
		if _, err := resolver.Resolve(context.Background(), "acme"); !errors.Is(err, application.ErrTenantNotFound) {
			t.Errorf("Resolve com %v = %v, quer ErrTenantNotFound", cause, err)
		}
	}
}

func TestResolvePropagatesOtherErrors(t *testing.T) {
	t.Parallel()

	resolver := tenant.NewResolver(returning(tenantapp.ResolveTenantOutput{}, errBoom))
	_, err := resolver.Resolve(context.Background(), "acme")
	if !errors.Is(err, errBoom) || errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("Resolve = %v, quer errBoom, sem ErrTenantNotFound", err)
	}
}

func TestResolveRejectsAMalformedTenantID(t *testing.T) {
	t.Parallel()

	resolver := tenant.NewResolver(returning(tenantapp.ResolveTenantOutput{ID: "acme", Slug: "acme"}, nil))
	if _, err := resolver.Resolve(context.Background(), "acme"); err == nil {
		t.Error("Resolve aceitou um ID de tenant malformado")
	}
}

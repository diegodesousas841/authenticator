package postgres_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
	accesspg "github.com/diegodesousas841/authenticator/internal/access/infrastructure/postgres"
)

const billingAudience = "https://billing.acme.com"

func TestAPIsCreateAndFind(t *testing.T) {
	t.Parallel()

	apis := accesspg.NewAPIs(migratedAppPool(t))
	api := newAPI(t, tenantA, billingID, billingAudience)
	if err := apis.Create(t.Context(), api); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got, err := apis.FindByID(t.Context(), api.TenantID, api.ID); err != nil || !reflect.DeepEqual(got, api) {
		t.Errorf("FindByID = %+v, %v; quer %+v", got, err, api)
	}
	if got, err := apis.FindByAudience(t.Context(), api.TenantID, api.Audience); err != nil || !reflect.DeepEqual(got, api) {
		t.Errorf("FindByAudience = %+v, %v; quer %+v", got, err, api)
	}
}

func TestAPIsCreateRejectsUnknownTenant(t *testing.T) {
	t.Parallel()

	apis := accesspg.NewAPIs(migratedAppPool(t))
	err := apis.Create(t.Context(), newAPI(t, unknownTenant, billingID, billingAudience))
	if !errors.Is(err, application.ErrTenantNotFound) {
		t.Errorf("Create = %v, quer ErrTenantNotFound", err)
	}
}

func TestAPIsCreateRejectsTakenAudience(t *testing.T) {
	t.Parallel()

	apis := accesspg.NewAPIs(migratedAppPool(t))
	if err := apis.Create(t.Context(), newAPI(t, tenantA, billingID, billingAudience)); err != nil {
		t.Fatalf("Create: %v", err)
	}
	err := apis.Create(t.Context(), newAPI(t, tenantA, paymentsID, billingAudience))
	if !errors.Is(err, application.ErrAudienceTaken) {
		t.Errorf("Create = %v, quer ErrAudienceTaken", err)
	}
}

// O audience é único por tenant: cada issuer tem as próprias APIs.
func TestAPIsAllowSameAudienceInAnotherTenant(t *testing.T) {
	t.Parallel()

	apis := accesspg.NewAPIs(migratedAppPool(t))
	for _, api := range []domain.API{
		newAPI(t, tenantA, billingID, billingAudience),
		newAPI(t, tenantB, paymentsID, billingAudience),
	} {
		if err := apis.Create(t.Context(), api); err != nil {
			t.Errorf("Create(%s): %v", api.TenantID, err)
		}
	}
}

func TestAPIsAreIsolatedByTenant(t *testing.T) {
	t.Parallel()

	pool := migratedAppPool(t)
	apis := accesspg.NewAPIs(pool)
	api := newAPI(t, tenantA, billingID, billingAudience)
	if err := apis.Create(t.Context(), api); err != nil {
		t.Fatalf("Create: %v", err)
	}
	other := mustTenantID(t, tenantB)
	if _, err := apis.FindByID(t.Context(), other, api.ID); !errors.Is(err, application.ErrAPINotFound) {
		t.Errorf("FindByID no tenant B = %v, quer ErrAPINotFound", err)
	}
	if _, err := apis.FindByAudience(t.Context(), other, api.Audience); !errors.Is(err, application.ErrAPINotFound) {
		t.Errorf("FindByAudience no tenant B = %v, quer ErrAPINotFound", err)
	}
	for tenant, want := range map[string]int{tenantA: 1, tenantB: 0} {
		if got := countAll(t, pool, tenant, "apis"); got != want {
			t.Errorf("apis vistas pelo tenant %s = %d, quer %d", tenant, got, want)
		}
	}
}

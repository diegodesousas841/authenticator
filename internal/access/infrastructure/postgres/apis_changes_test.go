package postgres_test

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/access/application"
	"github.com/diegodesousas841/authenticator/internal/access/domain"
	accesspg "github.com/diegodesousas841/authenticator/internal/access/infrastructure/postgres"
)

const paymentsAudience = "https://payments.acme.com"

func TestAPIsUpdateSavesPermissions(t *testing.T) {
	t.Parallel()

	apis := accesspg.NewAPIs(migratedAppPool(t))
	api := newAPI(t, tenantA, billingID, billingAudience)
	if err := apis.Create(t.Context(), api); err != nil {
		t.Fatalf("Create: %v", err)
	}
	before := api.UpdatedAt
	if err := api.AddPermissions(mustPermissions(t, "credit_notes:read"), createdAt.Add(time.Hour)); err != nil {
		t.Fatalf("AddPermissions: %v", err)
	}
	if err := apis.Update(t.Context(), api, before); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got, err := apis.FindByID(t.Context(), api.TenantID, api.ID); err != nil || !reflect.DeepEqual(got, api) {
		t.Errorf("FindByID = %+v, %v; quer %+v", got, err, api)
	}
}

func TestAPIsUpdateRejectsStaleAPI(t *testing.T) {
	t.Parallel()

	apis := accesspg.NewAPIs(migratedAppPool(t))
	api := newAPI(t, tenantA, billingID, billingAudience)
	if err := apis.Create(t.Context(), api); err != nil {
		t.Fatalf("Create: %v", err)
	}
	err := apis.Update(t.Context(), api, createdAt.Add(-time.Hour))
	if !errors.Is(err, application.ErrAPIConflict) {
		t.Errorf("Update = %v, quer ErrAPIConflict", err)
	}
}

func TestAPIsUpdateReportsUnknownAPI(t *testing.T) {
	t.Parallel()

	apis := accesspg.NewAPIs(migratedAppPool(t))
	api := newAPI(t, tenantA, billingID, billingAudience)
	if err := apis.Update(t.Context(), api, api.UpdatedAt); !errors.Is(err, application.ErrAPINotFound) {
		t.Errorf("Update = %v, quer ErrAPINotFound", err)
	}
}

func TestAPIsListPagesByID(t *testing.T) {
	t.Parallel()

	apis := accesspg.NewAPIs(migratedAppPool(t))
	for _, api := range []domain.API{
		newAPI(t, tenantA, billingID, billingAudience),
		newAPI(t, tenantA, paymentsID, paymentsAudience),
	} {
		if err := apis.Create(t.Context(), api); err != nil {
			t.Fatalf("Create: %v", err)
		}
	}
	tenant := mustTenantID(t, tenantA)
	first, err := apis.List(t.Context(), tenant, domain.APIID{}, 1)
	if err != nil || len(first) != 1 || first[0].ID.String() != billingID {
		t.Fatalf("primeira página = %+v, %v", first, err)
	}
	second, err := apis.List(t.Context(), tenant, first[0].ID, 10)
	if err != nil || len(second) != 1 || second[0].ID.String() != paymentsID {
		t.Errorf("segunda página = %+v, %v", second, err)
	}
	if page, err := apis.List(t.Context(), mustTenantID(t, tenantB), domain.APIID{}, 10); err != nil || len(page) != 0 {
		t.Errorf("página do tenant B = %+v, %v; quer vazia", page, err)
	}
}

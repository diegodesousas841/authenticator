package postgres_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/diegodesousas841/authenticator/internal/client/domain"
	clientpg "github.com/diegodesousas841/authenticator/internal/client/infrastructure/postgres"
)

const billingAPI = "0b6f3c2e-6d0a-4a39-9d43-6a1f0e3c8aa1"

func clientScopes(t *testing.T, permissions ...string) domain.ClientScopes {
	t.Helper()

	list := make([]domain.Scope, 0, len(permissions))
	for _, permission := range permissions {
		scope, err := domain.NewScope(billingAPI, permission)
		if err != nil {
			t.Fatalf("NewScope: %v", err)
		}
		list = append(list, scope)
	}
	allowed, err := domain.NewScopes(list)
	if err != nil {
		t.Fatalf("NewScopes: %v", err)
	}
	return domain.ClientScopes{Allowed: allowed, Default: allowed[:1]}
}

func TestClientsKeepScopes(t *testing.T) {
	t.Parallel()

	clients := clientpg.NewClients(migratedAppPool(t))
	client := newClient(t, tenantA, portalID)
	client.Scopes = clientScopes(t, "invoices:read", "invoices:write")
	if err := clients.Create(t.Context(), client); err != nil {
		t.Fatalf("Create: %v", err)
	}
	if got, err := clients.FindByID(t.Context(), client.TenantID, client.ID); err != nil || !reflect.DeepEqual(got, client) {
		t.Errorf("FindByID = %+v, %v; quer %+v", got, err, client)
	}
}

func TestClientsUpdateSavesScopes(t *testing.T) {
	t.Parallel()

	clients := clientpg.NewClients(migratedAppPool(t))
	client := newClient(t, tenantA, portalID)
	if err := clients.Create(t.Context(), client); err != nil {
		t.Fatalf("Create: %v", err)
	}
	before := client.UpdatedAt
	client.UpdateScopes(clientScopes(t, "invoices:read"), createdAt.Add(time.Hour))
	if err := clients.Update(t.Context(), client, before); err != nil {
		t.Fatalf("Update: %v", err)
	}
	if got, err := clients.FindByID(t.Context(), client.TenantID, client.ID); err != nil || !reflect.DeepEqual(got, client) {
		t.Errorf("FindByID = %+v, %v; quer %+v", got, err, client)
	}
}

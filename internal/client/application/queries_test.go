package application_test

import (
	"errors"
	"testing"

	"github.com/diegodesousas841/authenticator/internal/client/application"
	"github.com/diegodesousas841/authenticator/internal/client/domain"
)

func TestGetClientReturnsClient(t *testing.T) {
	t.Parallel()

	uc := application.NewGetClient(newFakeClients(newClient(t, tenantA, portalID, "Portal")))

	out, err := uc.Execute(t.Context(), application.GetClientInput{TenantID: tenantA, ID: portalID})
	if err != nil || out.ID != portalID || out.Name != "Portal" || out.Type != "confidential" {
		t.Errorf("Execute = %+v, %v; quer o Portal", out, err)
	}
}

func TestGetClientFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   application.GetClientInput
		want error
	}{
		{application.GetClientInput{TenantID: tenantA, ID: batchID}, application.ErrClientNotFound},
		// O client existe, mas é de outro tenant.
		{application.GetClientInput{TenantID: tenantB, ID: portalID}, application.ErrClientNotFound},
		{application.GetClientInput{TenantID: tenantA, ID: "portal"}, domain.ErrInvalidClientID},
		{application.GetClientInput{TenantID: "acme", ID: portalID}, domain.ErrInvalidTenantID},
	}
	uc := application.NewGetClient(newFakeClients(newClient(t, tenantA, portalID, "Portal")))
	for _, tt := range tests {
		if _, err := uc.Execute(t.Context(), tt.in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", tt.in, err, tt.want)
		}
	}
}

func TestListClientsPagesByIDWithinTenant(t *testing.T) {
	t.Parallel()

	clients := newFakeClients(
		newClient(t, tenantA, spaID, "SPA"),
		newClient(t, tenantA, portalID, "Portal"),
		newClient(t, tenantB, batchID, "Batch da Beta"),
		newClient(t, tenantA, batchID, "Batch"),
	)
	uc := application.NewListClients(clients)

	first, err := uc.Execute(t.Context(), application.ListClientsInput{TenantID: tenantA, Limit: 2})
	if err != nil {
		t.Fatalf("primeira página: %v", err)
	}
	if got := names(first.Clients); len(got) != 2 || got[0] != "Portal" || got[1] != "Batch" || first.Next != batchID {
		t.Errorf("primeira página = %v, Next %q; quer Portal e Batch, Next %s", got, first.Next, batchID)
	}

	last, err := uc.Execute(t.Context(), application.ListClientsInput{TenantID: tenantA, After: first.Next, Limit: 2})
	if err != nil {
		t.Fatalf("última página: %v", err)
	}
	if got := names(last.Clients); len(got) != 1 || got[0] != "SPA" || last.Next != "" {
		t.Errorf("última página = %v, Next %q; quer só SPA, sem Next", got, last.Next)
	}
}

func TestListClientsAppliesDefaultAndMaxLimit(t *testing.T) {
	t.Parallel()

	tests := []struct{ limit, want int }{
		{0, application.DefaultClientLimit},
		{application.MaxClientLimit + 1, application.MaxClientLimit},
	}
	for _, tt := range tests {
		clients := newFakeClients()
		in := application.ListClientsInput{TenantID: tenantA, Limit: tt.limit}
		if _, err := application.NewListClients(clients).Execute(t.Context(), in); err != nil {
			t.Fatalf("Execute(Limit %d): %v", tt.limit, err)
		}
		// Um a mais, para saber se existe a próxima página.
		if clients.lastLimit != tt.want+1 {
			t.Errorf("Limit %d pediu %d ao repositório, quer %d", tt.limit, clients.lastLimit, tt.want+1)
		}
	}
}

func TestListClientsRejectsInvalidInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   application.ListClientsInput
		want error
	}{
		{application.ListClientsInput{TenantID: tenantA, Limit: -1}, application.ErrInvalidPagination},
		{application.ListClientsInput{TenantID: tenantA, After: "portal"}, application.ErrInvalidPagination},
		{application.ListClientsInput{TenantID: "acme"}, domain.ErrInvalidTenantID},
	}
	for _, tt := range tests {
		if _, err := application.NewListClients(newFakeClients()).Execute(t.Context(), tt.in); !errors.Is(err, tt.want) {
			t.Errorf("Execute(%+v) = %v, quer %v", tt.in, err, tt.want)
		}
	}
}

func names(clients []application.ClientOutput) []string {
	out := make([]string, 0, len(clients))
	for _, client := range clients {
		out = append(out, client.Name)
	}
	return out
}
